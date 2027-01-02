# Flodbadd Anomaly Detection – Design and Operation

This document explains the anomaly detection subsystem in Flodbadd: the algorithmic choices, the Isolation Forest crate we use, and exactly how we train, score, threshold, and diagnose sessions.

## Library

- Algorithm: Extended Isolation Forest (iForest) for outlier detection in tabular data.
- Crate: `extended-isolation-forest`, built from the fork at `github.com/edamametechnologies/extended-isolation-forest` (see `Cargo.toml`). The fork adds cancellable training (`Forest::from_slice_with_cancel`) and an optional seed (`ForestOptions::seed`).
- Why: Isolation Forest is robust, fast, and works well on-device with streaming data.

## Feature Engineering (12D)

Each session is converted into a fixed-length vector `[f64; 12]` in `flodbadd/src/analyzer.rs::compute_features()`:

1) Process Prevalence: `ln(count + 1)`, where `count` is the number of rows of the training window with the session's process name; 0 when the session has no L7 data
2) Duration: `ln(1 + seconds)`
3) Total Bytes: `ln(1 + bytes)`, inbound plus outbound
4) Total Packets: `ln(1 + packets)`, both directions
5) Segment Interarrival: `ln(1 + seconds)`, the average time between segments
6) Inbound/Outbound Ratio (numeric, as measured)
7) Average Packet Size (bytes, as measured)
8) Interarrival Regularity (0..1): 1 when the average segment interarrival equals `duration / (segments - 1)`, lower as it departs from it, 0 with fewer than two segments
9) Packet Rate: `ln(1 + packets/second)`
10) Missed Bytes: `ln(1 + bytes)`
11) Segments: `ln(1 + count)`
12) Destination Port: `ln(count + 1)`, where `count` is the number of rows of the training window with the session's destination port

Notes:
- The two categorical values (process name, destination port) are frequency-encoded, not hashed: common values cluster and rare ones isolate. A port number is a label, not a quantity, so it never enters the vector as a number.
- Heavy-tailed numerics (Duration, Bytes, Packets, Segment Interarrival, Packet Rate, Missed Bytes, Segments) are on a log scale, `ln(1 + x)`; the ratio, the average packet size and the regularity are kept as measured.
- All features are sanitized; any NaN/Inf becomes 0.0.

Standardisation:
- The vector above is what the training window stores. Before training and before every score, each feature is standardised by a robust scaler fitted on the deduplicated training rows: `(x - median) / spread`, where `spread` is 1.4826 x the median absolute deviation, IQR / 1.349 when that is zero, and 1.0 for a constant column.
- The extended forest's hyperplanes mix every feature, so the features must share a unit; on raw values the splits follow the widest-ranged columns alone.

## Training Data Pipeline

- Sliding window buffer: `recent_data` (default capacity: 800 samples).
- Deduplication: before training, duplicate feature vectors are removed.
- Downsampling per flow-signature (5‑tuple): repeated snapshots of the same `(protocol, src_ip, src_port, dst_ip, dst_port)` are downsampled (default: keep 1 out of 5). The first snapshot is always kept.
- The per-flow counters are bounded: above 200000 flow signatures the map is cleared, which only resets the sampling cadence.
- Exclusions: sessions tagged `blacklist:*` are excluded from training. Sessions the model itself tagged `anomaly:suspicious|abnormal` are not excluded: a false positive would otherwise bias the baseline for good.
- Frequency counts: the per-process and per-port counts follow the window (incremented when a row enters, decremented when it is evicted). At training time both frequency columns are recomputed from the window's final counts (`training_rows`), so a row inserted early does not keep the count of that moment. A session without L7 data scores with a process prevalence of 0; in the training matrix such rows are counted under an empty process name.
- Sanitization: all inputs are validated prior to insertion.

## Model Hyperparameters

- Trees: 100.
- Sample size: min(256, n) with a lower bound of 1, where n is the number of unique rows.
- Max tree depth: the crate's default, ceil(log2(sample size)).
- Extension level: `NUM_FEATURES - 1` (full extended iForest in 12D).
- Seed: none in production (every training draws a fresh one). Tests can fix it with `SessionAnalyzer::set_forest_seed`, called before `start()`.

Training is performed on a blocking thread (spawn_blocking): it deduplicates the window, fits the scaler, standardises the rows and grows the forest. The forest, its scaler and the standardised training matrix are installed together when ready, so scoring and thresholds never mix two fits. A training result is awaited for at most 120 seconds; on a timeout or an error the previous forest is kept.

## Scoring

- API: the session's feature vector is standardised with the current scaler, then scored with `forest.score(...)`, for all classification decisions.
- A small cache stores recent session scores keyed by UID, invalidated on session updates (a newer `last_modified`) and cleared when `analyze_sessions` installs a retrained forest.
- A periodic cleanup (at most once a minute) removes cache entries whose session was last modified more than an hour ago.

## Thresholds and Criticality

- Percentile thresholds computed from the scores of the standardised matrix the current forest was trained on:
  - Suspicious: 99.5th percentile (configurable, default 0.995)
  - Abnormal: 99.75th percentile (configurable, default 0.9975)
- A session is `abnormal` when its score is at or above the abnormal threshold, `suspicious` when at or above the suspicious one, `normal` otherwise.
- Consistency: thresholds and classification use the same forest, the same scaler and the same scoring call (`forest.score`).
- Safety floors: thresholds are bounded by reasonable minimums (0.5) to prevent over-sensitivity, and the abnormal threshold is never below the suspicious one. The initial values (0.85 suspicious, 0.90 abnormal) apply until the first percentile computation; a model that has a forest but still holds them computes its thresholds before classifying.
- Recalculation cadence: at the end of warm‑up and every 1 hour thereafter. Each scheduled recalculation retrains the forest first.

Criticality levels:
- `anomaly:normal`
- `anomaly:suspicious`
- `anomaly:abnormal`

`anomaly:normal` can carry a state: `anomaly:normal/warming_up` (see Warm-Up), `anomaly:normal/no_model` (regular operation without a trained forest; set on sessions that are not blacklisted) and `anomaly:normal/analysis_timeout` (the batch's 60-second budget was about to run out when this session was reached; a session already tagged suspicious or abnormal keeps its tag).

If the threshold boundary is crossed, we attach a diagnostic (see below). Existing non‑anomaly tags (e.g., `blacklist:*`, custom tags) are preserved. The `criticality` field is a comma-separated, sorted list of tags, for example `anomaly:suspicious/<diagnostic>,blacklist:<list name>`.

## Warm‑Up

- Purpose: accumulate baseline samples and fit an initial model/thresholds.
- Behavior:
  - Enforce a minimum warm‑up delay (60 seconds) and target duration (3 minutes), counted from the first `analyze_sessions` call.
  - Require at least 200 unique samples in the window (`WARMUP_MIN_UNIQUE_SAMPLES`); warm-up continues until they are collected.
  - Force a training on every call while no training task is pending.
  - Ensure any pending training completes.
  - Compute dynamic thresholds, then disable warm‑up.

During warm‑up, sessions are marked with `anomaly:normal/warming_up` (non‑destructive tagging).

## Diagnostics (Why a session is anomalous)

- We compute simple per‑feature statistics (mean/std‑dev) from `recent_data`.
- For numeric features with variance, we compute a z‑score; values with |z| ≥ 2.5 are marked `UnusuallyHigh` or `UnusuallyLow`.
- `SegmentInterarrival` uses a more sensitive threshold (1.5) to catch timing anomalies such as periodic beacons.
- For numeric features with ≈0 variance, any different value is marked `DeviatesFromNorm`.
- No feature is treated as categorical any more: the process and the destination port are frequency-encoded and go through the numeric checks above. The `Unusual` descriptor remains in the code for categorical features, but no feature is defined as one.
- The feature names are `ProcessPrevalence`, `Duration`, `Bytes`, `Packets`, `SegmentInterarrival`, `InOutRatio`, `AvgPacketSize`, `InterarrivalRegularity`, `PacketRate`, `MissedData`, `Segments` and `DstPort`. The statistics and the compared values are the stored feature values (log-scaled, not standardised).
- If no specific features stand out but the overall score is high, we return `OverallScoreHigh`.
- The last descriptor is `VolumeSide:Inbound`, `Outbound`, `Both` or `Neither` (`VolumeSide`): which way the session's volume is unusual against the window, from the bytes received (z ≥ 2.5, or an `InOutRatio` that far above its mean) and the bytes sent (z ≥ 1.5: an upload is called ordinary less easily). `InOutRatio` alone does not tell it: the ratio is raw, so its mean and deviation follow a few large downloads. It is left out while the window has no session that moved bytes both ways. Neither the score nor the band reads it.

The diagnostic of a suspicious or abnormal session starts with the score and both thresholds, `score=<s>;susp=<t>;abn=<u>` (four decimals each), then a space and the feature descriptors, so a consumer can grade the strength of an anomaly instead of reading one boolean. Normal sessions carry no diagnostic.

Examples:
- `anomaly:abnormal/score=<s>;susp=<t>;abn=<u> Duration:UnusuallyHigh/Bytes:UnusuallyHigh/VolumeSide:Inbound`
- `anomaly:suspicious/score=<s>;susp=<t>;abn=<u> SegmentInterarrival:UnusuallyHigh/PacketRate:UnusuallyHigh/VolumeSide:Neither`
- `anomaly:abnormal/score=<s>;susp=<t>;abn=<u> OverallScoreHigh/VolumeSide:Neither`

## Analysis Loop and Throttling

- Sessions whose `last_modified` is older than the session retention window (`CONNECTION_RETENTION_TIMEOUT`, 2 hours) are dropped from the batch.
- We avoid re‑analyzing the exact same unmodified session too frequently via `ANALYSIS_DELAY` (60 seconds).
- Re‑analysis occurs if the session changed or the quiet period elapsed, and always after a retraining or a threshold recalculation.
- When re-analysis is skipped and the incoming copy of the session carries no anomaly tag, the stored `anomaly:suspicious` or `anomaly:abnormal` level is put back on it.
- A batch has a soft budget of 60 seconds; sessions not reached in time are left for the next round.
- Only when the criticality string changes do we update `last_modified`; this allows caches and retention to expire naturally and prevents unbounded growth of anomalous lists.

## Retention and Caches

- We keep three maps: all sessions, anomalous sessions, blacklisted sessions.
- Cleanup compares `last_modified` with retention timeouts: 24 hours for anomalous sessions, 24 hours for blacklisted sessions, the session retention window (2 hours) for all sessions. A background task runs it every 10 seconds while the analyzer is running.
- Score cache (per UID) is also pruned periodically (entries older than 1 hour).
- `stop()` keeps the model, its thresholds, the warm-up state and the three maps, and a later `start()` reuses them. `clear_session_caches()` empties the maps and keeps the model; `reset()` clears everything, and the next `start()` warms up from scratch.

## Cadence and Adaptation

- Training throttling: minimum 6 hours between regular trainings (forced training can occur at warm‑up end and scheduled recalculations). A regular training also needs the window at least half full (400 samples) and no training task in progress.
- Threshold recalculation: every 1 hour. It forces a retraining, waits for it, then recomputes both thresholds, so in regular operation the forest is rebuilt from the current window every hour.
- These cadences mitigate data drift over day‑long operations without excessive CPU usage.

## Configuration and Testing Hooks

- `downsample_factor`: per‑flow sampling of training vectors (default 5). It is a field of the internal model and has no public setter.
- Warm‑up and retrain intervals are constants to keep code simple and safe; can be tuned if needed.
- `set_percentiles(suspicious, abnormal)` changes the two percentiles at run time (both in 0..1, abnormal above suspicious) and recomputes the thresholds at once when a trained model exists.
- `get_analyzer_stats()` returns the latest `AnalyzerStats` snapshot (warm-up progress, thresholds, model, session counts, performance counters, configuration). `analyze_sessions` rebuilds it at the end of every call that does not return early (an empty batch, active warm-up); before the first snapshot a minimal default is returned.
- Test helpers exist to disable warm‑up and set custom thresholds (`disable_warmup_for_testing`, `set_test_thresholds`), to train at once (`force_train_for_testing`), to read a session's score with both thresholds (`debug_score_and_thresholds`) and to make the forest reproducible (`set_forest_seed`).

## Rationale Summary

- Isolation Forest is a good fit for on‑device, low‑latency outlier detection.
- Log‑scaling heavy‑tailed features stabilizes the model across long runs.
- Standardising the features gives them one unit, so the extended forest's hyperplanes do not follow the widest-ranged columns alone; frequency encoding makes common processes and ports cluster and rare ones isolate.
- 100 trees over up to 256 points at the default depth are the paper's defaults; 25 trees capped at six splits over 128 points quantised every path length and left the thresholds in the noisiest part of the score range.
- Excluding blacklisted flows from training keeps the baseline clean; flows the model itself flagged stay in, so its own false positives cannot bias the baseline.
- Thresholds are percentiles of the scores of the matrix the forest was trained on, read through the same scoring call as classification, which eliminates inconsistent scaling.
- Per‑flow downsampling reduces duplicate snapshots from long‑lived connections.
