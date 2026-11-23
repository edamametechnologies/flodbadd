## LAN Scan Device Profiles

This document describes the device profiling mechanism used by `flodbadd` for identifying device types on a LAN based on open ports, mDNS services, vendor (OUI), hostnames, and banners. The implementation lives in `flodbadd/src/profiles.rs` and the built‑in default database is embedded from `flodbadd/src/profiles_db.bin`, an encoded copy of the published JSON that `flodbadd/src/profiles_db.rs` decodes.

### Overview

- **Goal**: Map observed network signals to a high‑level `device_type` (e.g., `Printer`, `SmartTV`).
- **Data**: A JSON document with a set of rules. Each rule declares a `device_type` and one or more boolean conditions.
- **Engine**: Evaluates conditions case‑insensitively and returns the first matching `device_type` in the JSON order. If no rule matches, the result is `"Unknown"`.
- **Updates**: Rules can be remotely updated via a cloud model file named `lanscan-profiles-db.json`.
- **Cache**: `device_type` caches its result per set of inputs (ports, mDNS services, vendor, hostname, banners). The cache is cleared when an update changes the profiles.

### JSON Schema

Top‑level structure, as embedded by `profiles_db.rs`:

```json
{
  "date": "<human readable date>",
  "profiles": [ DeviceTypeRule, ... ],
  "signature": "<hex string>"
}
```

Where each `DeviceTypeRule` is:

```json
{
  "device_type": "SmartTV",
  "conditions": [ Condition, ... ]
}
```

A `Condition` is either a `Leaf` or a `Node` (recursive):

```json
{ "Leaf": Attributes }
```

```json
{ "Node": { "type": "AND" | "OR", "sub_conditions": [ Condition, ... ] } }
```

`Attributes` fields (all optional except when noted):

- `open_ports: [u16, ...]` — All listed ports must be present (logical AND within this array).
- `mdns_services: [string, ...]` — Matches if any service type the device advertises equals or starts with any listed value (case-insensitive). The service type is the label before `_tcp`, `_udp` or `_sub`, without its underscore (`_ipps._tcp` gives `ipps`); the free-text instance name is never matched.
- `vendors: [string, ...]` — Matches if any listed value appears in the OUI vendor string as a whole word, or as consecutive whole words for a multi-word value (case-insensitive): `lg` matches `LG Electronics`, not `Belgacom`.
- `hostnames: [string, ...]` — Matches if any listed value appears in the hostname as whole words; the value's last word may be the beginning of a hostname word (case-insensitive): `xbox` matches `XboxOne-1234`.
- `banners: [string, ...]` — Matches if any observed banner contains any listed value (substring match, case‑insensitive).
- `negate: bool` — If `true`, the result of the attribute conjunction is negated.

Notes:

- Omitted or empty attribute lists are treated as "no constraint" (i.e., they do not restrict matching).
- Text matching is case-insensitive. Only `banners` use substring semantics: `vendors` and `hostnames` match whole words (a word is a run of letters and digits; the last word of a `hostnames` value may be a prefix), and `mdns_services` match service types.
- For `open_ports`, all listed ports must be present for the leaf to match (conjunctive semantics).

### Condition Semantics

- `Leaf(Attributes)` computes the conjunction of the attribute checks, then applies `negate` if present.
- `Node` combines `sub_conditions` either with `AND` (all must match) or `OR` (any may match).
- Within a `DeviceTypeRule`, the rule’s `conditions` are evaluated with an implicit OR: if any top‑level condition matches, the `device_type` is selected.
- The engine iterates rules strictly in the JSON order and returns on the first match (first‑match‑wins). Place more specific rules before generic ones.
- Avoid overlapping rules that would match the same device across multiple `device_type`s. If overlaps are unavoidable, the earlier rule wins due to ordering.
- Keep one `DeviceTypeRule` per `device_type` whenever possible. Duplicate entries for the same `device_type` are processed independently but are discouraged; prefer expressing alternatives inside a single rule using `Node` with `AND`/`OR`.

### Validation and Overlap Checks

- In this repository, `tests/fixtures/device_type_corpus.json` lists known devices with their expected `device_type`. The test `device_type_corpus_classifies_every_known_device` classifies them with the embedded database and, when a `threatmodels` checkout sits next to this repository, with its `lanscan-profiles-db.json`, and fails on any mismatch.
- The companion validation script (in the `threatmodels` repository) classifies its test devices the way the engine does (JSON order, first match wins) and flags test devices that match multiple `device_type`s as overlapping. Fix overlaps by:
  - Consolidating rules for the same `device_type` using `OR`/`AND` trees, or
  - Refining constraints so only one `device_type` matches for a given device, and
  - Re‑ordering rules so that more specific matches precede broader ones when appropriate.

### Matching Details (from `profiles.rs`)

- Inputs are normalized to lowercase. Ports are collected into a set for O(1) membership checks.
- `mdns_services`: each observed entry is reduced to its service types, the labels before `_tcp`, `_udp` and `_sub` without their underscore (`HP LaserJet [A1B2C3]._universal._sub._ipp._tcp.local.` gives `universal` and `ipp`); an entry that is only a bare service type (`ipp`, `_ipp`) is accepted too. A leaf value, with any leading underscore removed, matches if a service type starts with it (`ipp` matches `ipps`, `androidtvremote` matches `androidtvremote2`).
- `vendors`: a leaf value matches if its words are consecutive whole words of the observed OUI vendor (`dell` does not match `Dellking Industrial`).
- `hostnames`: a leaf value matches the same way against the observed hostname, except that its last word may be a prefix of a hostname word (`xbox` matches `XboxOne-1234` and `my-xbox.lan`, not `boxxbox`).
- `banners`: a leaf value matches if any observed banner contains the leaf string.
- A `Node` whose `type` is neither `AND` nor `OR` matches nothing.
- `classify_device` is the pure classifier over a rule list; `device_type` calls it with the current profiles and caches the result. The cache is cleared when an update changes the profiles' signature, or when a format error resets them to the built-in data.
- Unknowns: If no rule matches and there was at least one observed signal (ports or mDNS) and a non‑empty vendor, a warning is logged.

### Example Rules

Smart TV (OR over several indicators):

```json
{
  "device_type": "SmartTV",
  "conditions": [
    { "Node": { "type": "OR", "sub_conditions": [
      { "Leaf": { "open_ports": [8008, 8009, 8443, 9000] } },
      { "Leaf": { "open_ports": [3000, 3001, 18181] } },
      { "Leaf": { "mdns_services": ["androidtvremote", "googlecast", "airplay"] } },
      { "Leaf": { "vendors": ["tcl", "hisense", "vizio", "sharp", "toshiba"] } }
    ]}}
  ]
}
```

PC but not a DNS server (negate example):

```json
{
  "device_type": "PC",
  "conditions": [
    { "Node": { "type": "AND", "sub_conditions": [
      { "Leaf": { "vendors": ["dell", "lenovo", "acer", "msi", "asustek"] } },
      { "Leaf": { "open_ports": [53], "negate": true } }
    ]}}
  ]
}
```

### Authoring Guidelines

- Keep one `DeviceTypeRule` per `device_type`. Use nested `Node` constructs to express complex logic.
- Order matters: the engine is first‑match‑wins in JSON order. Put the most specific rules earlier, and avoid overlaps between different `device_type`s.
- Validate with the test set; overlaps will be reported by the validator and should be resolved before publishing.
- Prefer lower‑case strings; matching is case‑insensitive, but lower‑case improves readability.
- Use `mdns_services` with service types or their beginning (e.g., `"ipp"` matches `_ipp._tcp.local.` and `_ipps._tcp.local.`), never with words of an instance name.
- Write `vendors` values as whole words of the OUI vendor string (e.g., `"asustek"`, not `"asus"`, for `ASUSTek COMPUTER INC.`).
- Be conservative with `banners` as they vary across services and firmware.
- Use `negate` to exclude specific traits (e.g., exclude DNS port 53 when identifying general PCs).
- Validate new rules with representative scan data to avoid false positives.

