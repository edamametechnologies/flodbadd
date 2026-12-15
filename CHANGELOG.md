# Changelog

flodbadd's version follows the EDAMAME release train: it moves with every
EDAMAME release, so many patch versions carry no change of their own. Entries
are grouped by release line (minor version), newest first, and written for
crate users. Data snapshots (ASN, blacklists, whitelists, shared-infrastructure
owners, vendor and port databases, sensitive paths) are refreshed in most
releases.

## Unreleased

### Added

- Destination name measurement, off by default (`FlodbaddCapture::set_destination_name_measurement`, read at capture start). On, sessions record what the capture observed about their destination name for their destination address (`SessionInfo::dst_name_confirmation`, `NameConfirmation`): `answered` when the capture observed a DNS answer giving the address for the name, `reverse_confirmed` when the reverse lookup of the address gave the name and a forward lookup of the name returned the address, `refuted_no_such_name`, `refuted_no_records` or `refuted_other_addresses` when that forward lookup answered that the name does not exist, with no address of the address's family, or with other addresses only, `not_this_name` when the observed answers for the name gave other addresses only, `unobserved` when no answer for the name was observed, `unmeasured` while the forward lookup has not answered or the session was not measured, `no_name` without a name (`destination_name_confirmation`, `ObservedName`, `ReverseNameCheck`, `FlodbaddResolver::reverse_name_check`). Off, nothing changes: sessions read `unmeasured` and are named as before. The field is not serialized: the session encoding is unchanged and a decoded session reads `unmeasured`. Nothing decides on it. The DNS packet processor keeps the observed answers per name and address with the server of the first answer and the time the capture saw it, bounded in pairs and bytes (`ObservedAnswers`, `AnswerSource`, `DnsPacketProcessor::observed_answers`); an answer is kept only when it answers its query (its transport, the query's addresses and ports reversed, the name it asked), and counts for a session only when the capture saw it by the session's first packet. The resolver checks each reverse name with a forward lookup through the same public resolvers, apart from the reverse lookups and at most 16 at once (`FlodbaddResolver::forward_check_queue_size`); these lookups show up among the sessions as the capturing process's own port-53 sessions. Names compare in their ASCII, lowercase form (`canonical_dns_name`). A reverse name still reaches its sessions as soon as its reverse lookup answers.
- `Whitelists::match_session_with_basis`: `match_session`'s decision with what identified the session in the endpoint it matched (`MatchBasis`); `NameMatchCounts` counts the sessions matched by name by their destination name's measurement.
- Windows ETW sessions: `l7_etw::clock_conversion_anomalies` counts the events whose counter reading converts implausibly far from the present clock (`l7_etw::implausible_counter_elapsed_ms`, `QPC_AHEAD_TOLERANCE_MS`, `QPC_BEHIND_TOLERANCE_MS`), the first logged as a warning, and `l7_etw::kernel_session_clock` is the clock the kernel session reported when it opened; a session reporting another clock than the performance counter is logged once.
- File monitor, Windows: `FimConfig::layout_hash_scope` names executables written into an installer's own staging layout under a temp root; the hash worker hashes such a write and its writer's image, bounded and within a budget, and reports the measurement on the event (`FimEvent::layout_hash`). The layout folder's temp root is a Windows path: it starts with a drive letter or a UNC prefix.
- `FimEventStore::attribute_measured_actor` puts a measured actor on an event whose actor is missing or only inferred, and never replaces a measured one; `FimEventStore::supersede_actor` replaces an answer read from an older operation or from the path cache; `FimEventStore::settle_holder` and `FimEventStore::infer_writer` settle a provisional holder and name an inferred writer, never over a measured one; `FimEventStore::name_closer` names the process whose close raised an event, measured or inferred, and `FimEventStore::revise_holder` replaces a holder settled as measured that a later reading showed holding the file only through another process's object. Each clears `writer_unmeasured` when it names a writer, and so does `FimEventStore::update_process_attribution` when it fills a missing writer.
- `l7_etw::file_writer_at` and `l7_etw::file_namespace_actor_at` answer with the operation nearest before an event's time (`l7_etw::EtwActor` carries the kernel time); `l7_etw::holder_through_anothers_object` says whether a process holding a file operated on it only through another process's file object after that object's last handle closed, `l7_etw::file_closer_before` names the process that closed a file last and whether the session vouches for its close as the one that raised the event (`l7_etw::FileCloser`, `etw_fileio_payload::Closer`, `closer_at`), and `l7_etw::delivered_through_ms` is the kernel session's high-water mark (`etw_fileio_payload::DeliveryMark`, `delivered_past`); `etw_fileio_payload` decodes FileIo/Read, FileIo/QueryInfo and FileIo/FSControl (`FileIoAction::Access`) and the file key (`file_key`), reads each operation (`read_operation`) and keeps the file objects of each watched file with their users (`FileAccesses`, `HolderStanding`, `ObjectUser`).
- `own_checks`: the processes this product launched for its own checks, recorded on Windows from the launcher's handle with the kernel's creation time (`own_checks::record_launched`), each held until `own_checks::PIN_AFTER_EXIT` after it exits (`own_checks::launched_at` at an operation's kernel time, `own_checks::pending_reports`, `own_checks::mark_reported`, `own_checks::mark_held_unreported`). A check another process launched is taken over only on what the taking process measures (`own_checks::adopt_reported_with`, `own_check_verdict`, `OwnCheckFacts`, `OwnCheckCreator`, `OwnCheckVerdict`, `OwnCheckProcess`, `OwnCheckAdoption` with its pending reports): the reported creation time, the expected image, and a verified creator from the kernel's start record of that image (`process_events::exec_record`) that is this process or one the caller admits by its image. `FimConfig::own_check_file_prefixes` and `FimConfig::own_check_temp_dirs` name the probe files a shell writes and the temp directories they are judged in; on Windows, while the ETW session runs, such a file whose write the session recorded by a recorded check, at a kernel time within its window, is kept out of the store once its writer settled (`FimEventStore::exclude_own_check_files`, `fim_events::OwnCheckFileShape`, `fim_events::KernelWrite`, `OWN_CHECK_FILE_SETTLE_MS`, `OWN_CHECK_FILE_HORIZON_MS`), counted (`FimEventStore::own_check_files_excluded`) and listed for incremental readers (`FimEventStore::excluded_since`; `FimEventStore::remove_excluded_events` drops them from a copy, by shape only).
- The shared-infrastructure owner keywords the whitelist matcher and learner read (an address entry never covers a named destination on such an owner's network; the learner keeps no address there) are published data, `shared-infrastructure-db.json`, with an embedded snapshot (`shared_infrastructure_db`), instead of a constant: `SharedInfrastructureJSON`, `shared_infrastructure_from_published_json`, `shared_infrastructure_owners`, `update_shared_infrastructure`. The list shipped is the constant's. It is read strictly: one entry that is not a lowercase printable ASCII keyword, or an empty list, refuses the file and the list in force stays. The capture's hourly model refresh updates it whatever whitelist is loaded, a custom one included; a change re-evaluates every session. The list in force is the model's from its start (a verified kept copy included), not only after the first update, and two refreshes on two threads never leave an older list in force. It is a file of its own because `WhitelistsJSON` refuses unknown fields, in every release, so a new field in `whitelists-db.json` would make them refuse the whole file.
- `fim::deferred_attribution_drops` counts the Windows file monitor's deferred lookups dropped because their queue was full, sensitive events apart (`DeferredAttributionDrops`).
- Whitelist learning folds rotating host names into families (`Whitelists::fold_host_families`, `HostOwnership`). Learned entries for one name each, with the same protocol and ports and the same number of labels, that differ in exactly one label become one entry when the label's owner allows it: below a shared-hosting suffix only the label's digits vary (`<digits:1-N>`, N the longest run observed), below one registrable domain one label varies between the members' common prefix and suffix (`<chars>`), and the public suffix and the registrable domain never vary (outside a listed shared-hosting suffix, under a two-letter top-level label the last three labels never vary, whatever the lists say); the fixed part keeps at least `MIN_FAMILY_FIXED_CHARS` characters. The ownership facts are the caller's argument (`HostOwnership::from_lists`, `None` when a list is empty or holds an entry that is not a lowercase host name or label; lists refused that are not both empty are logged once per distinct content, naming the list and its entry count); without them only digit families form, never in the last two labels (three under a two-letter top-level label). A family is formed only where the policy in force reads its pattern as one, so folding a fold's output again changes nothing. With the ownership facts, a learned family the policy in force would not form is dropped (`Whitelists::drop_disallowed_families`); `Whitelists::augment_with_sessions` and `FlodbaddCapture::augment_custom_whitelists*` drop it before matching the sessions, so the names of it seen in that run are learned again under the policy and reported as added; a removal is not counted. A list that is only enforced is never augmented, so a narrower policy reaches it when it is learned again. Only entries the learner wrote fold, told apart by their description (`LEARNED_ENTRY_DESCRIPTION_PREFIX`, `LEARNED_FAMILY_DESCRIPTION_PREFIX`); patterns, addresses, network entries and entries a person wrote are kept as they are, and loading a whitelist (`set_custom_whitelists`) never folds. An entry a person copied from a learned list, or a learned entry whose name a person edited, keeps the learned description and folds. `FlodbaddCapture::augment_custom_whitelists*` still drops `process` from every entry before learning, the loaded list's included, so a process binding survives an augment through `Whitelists::augment_with_sessions` only. `FlodbaddCapture::create_custom_whitelists_with_options` takes the ownership, `FlodbaddCapture::augment_custom_whitelists_with_ownership` is the augment with it.
- Whitelist domain patterns: `<digits:1-N>` (1 to N digits) and `<chars>` (one or more ASCII letters, digits, `-` or `_`) stand for part of one label, never a dot; a pattern holds at most one, and a pattern with any other `<` or `>` matches nothing. Earlier releases compare such a pattern as a plain name, which matches no name but the pattern string itself.
- `open_files::read_open_files_fresh` returns an `OpenFilesRead`: the paths read, how many handles went unnamed (`unanswered`) and, of those, how many were not asked because the host-wide limit on name queries was reached (`capped`). `open_files::get_open_files` is the cached lookup in the same shape: a partial reading is cached with its count, so it is never served as complete. On Windows a handle's name query is waited for at most `NAME_QUERY_TIMEOUT`, one process's read at most `NAME_QUERY_PROCESS_BUDGET`, a process has at most `MAX_WAITING_NAME_QUERIES_PER_PROCESS` query waiting, and at most `MAX_NAME_QUERY_THREADS` queries are in flight or waiting on the host (`name_queries_waiting`, `name_queries_abandoned_total`, `name_queries_capped_total`). `get_open_file_paths_fresh` and `get_open_file_paths` are unchanged.

### Changed

- The documentation describes the current code: the README is the crate's front page (platform support, the kernel sensors, Cargo features, usage), and ARCHITECTURE.md, the sensor documents (ENDPOINTSECURITY.md, ETW.md, EBPF.md), L7.md, ANALYZER.md, WHITELISTS.md, CDN.md, PROFILES.md and GAPS.md are brought up to date.
- `tools/doc_sync_check.py`, run in CI, fails when a document cites a path, `make` target, Cargo feature or Rust name that no longer exists.
- The Lima `make` targets run from the checkout's own path.
- `Whitelists::augment_with_sessions` takes the host ownership facts (`Option<&HostOwnership>`) and folds host families, the base's learned entries with the new ones. It reads the base under the policy first (a learned family the policy would not form is dropped before the sessions are matched), and `AugmentOutcome::added` is read against that base: a dropped family whose names the run did not meet leaves `added` empty, so a caller that counts runs without change compares the endpoints it stored with the result. `WhitelistsJSON::compare_whitelist` and `WhitelistsJSON::entries_not_in` count an entry whose names a family pattern of an old entry matches (written or learned), with the same ports, protocol, process and `unresolved_only`, as nothing new.
- Whitelist domain names, and compare's process and protocol, ignore ASCII case only, as the matcher compares them (`single_domain_matches`, `WhitelistsJSON::compare_whitelist`, `WhitelistsJSON::entries_not_in`): other characters are compared as written.
- `FlodbaddCapture::create_custom_whitelists` and `FlodbaddCapture::augment_custom_whitelists` keep their signatures and now fold learned names into digit families (no ownership facts: never in the last two labels, three under a two-letter top-level label).
- `FlodbaddCapture::augment_custom_whitelists*` matches every egress session the capture holds against the loaded whitelist read under the policy in force, as `Whitelists::augment_with_sessions` matches its base, instead of learning from the exceptions of the live list: the names of a learned family the policy drops are learned again in the run that drops it, not one run later, and the returned percentage of changes is read against the loaded list as the policy reads it, so those names count. Sessions the capture has not yet evaluated are matched too; nothing is matched while no whitelist is enforced. The egress sessions are copied before they are matched, so no part of the session map stays locked meanwhile.
- Whitelist factorizing: when it merges an entry a person wrote with a learned entry, the merged entry keeps the person's description, none included.
- Whitelist factorizing never merges an entry without names that holds no address (a network entry, by its AS fields, or an entry for every address) with entries that hold addresses: the merged entry held the addresses and allowed only them.
- `etw_fileio_payload::FileObjectPaths::opened` takes the kernel time of the open (`at_us`, Unix microseconds) and ignores an open older than what the table read since of its address (a later open, or its close); `FileObjectPaths::renamed` takes the renaming object, the requesting pid and the time of the write the request carried, and returns the renames it gave up to make room (`None` for two spellings of one name); `FileObjectPaths::renamed_unkept` takes a rename the table does not keep (an object whose file it cannot tell, whose open the session did not see, opened out of the watched roots, or named without the file's key) and leaves the object naming no file from the request on, except between two spellings of one name or out of the roots both ways, and returns the name the request gives the file; `FileObjectPaths::witness` takes the operation's kernel time and a check that an object of the file from before the rename is still open, and reports the renames an operation shows done or refused and those the table gave up (`RenameOutcome`, `RenameDecision`); `FileObjectPaths::name_at` and `released_at` give the name an operation at a kernel time gives its file (`ObjectName`); `freed` and `delete_on_close_owner` take the kernel time of the close; `deletes_on_close` takes the opener as the session knew it at the open (`DeleteOnCloseOpener`) and the open's time.
- `etw_fileio_payload::carry_write_record` takes the rename's time and the renamer, carries the renamer's write nearest before the request only, and returns its time; `withdraw_carried_write` and `PathActorRecords::withdraw` take it back. `FileAccesses::learn` takes the naming operation's kernel time; `FileAccesses::rename_asked` and `FileAccesses::rename_resolved` follow, in the access record, a rename the file-object table keeps, and `FileAccesses::uncertain` takes an operation whose file cannot be told (`ObjectName::Uncertain`); `PathAccesses::take_file` takes the rename's time. `FileAccessTable::unsure_drops` counts the operations not taken because their file could not be told; `etw_fileio_payload::holds_file_from_before` (`PathAccesses::holds_key_from_before`) says whether an object of a file from before a rename was still open at a moment.

### Fixed

- `FlodbaddCapture::augment_custom_whitelists*` kept one of two entries of the loaded `custom_whitelist` that differed only in their `domains`, `ips` or `ports` (it compared `domain`, `ip` and `port` alone), so the sessions the dropped entry allowed no longer conformed to the result; it now compares every field that changes what an entry allows, as `Whitelists::merge_custom_whitelists` does. It also dropped the other whitelists of a loaded custom list, so a result whose `custom_whitelist` extends one of them could not be loaded again; they are now kept as they are, and the percentage of changes still counts `custom_whitelist` only.
- Windows ETW sessions: event times are converted from the performance counter against the system clock as it reads when the event is delivered (`PROCESS_TRACE_MODE_RAW_TIMESTAMP`, `l7_etw::qpc_to_filetime_now`), no longer from the session's start. After the system clock was adjusted (time synchronization slews and steps it), every converted time was off by the adjustment, and once they ran more than 50 ms ahead of the clock the file monitor refused each event's own record as later than its notification: creates and deletes, and most modifies, kept no writer. Measured with a 300 ms adjustment: no event named before the change, every event named after it.
- Windows ETW session: an operation through a file object the session saw opened on a path it does not record goes into the FileIo access record by the file key it carries only when the file that key names is shown to exist at that moment, an object of it with that key open (`etw_fileio_payload::FileObjectPaths::opened_elsewhere`, `etw_fileio_payload::ObjectName::Elsewhere`, `etw_fileio_payload::FileAccesses::observe_elsewhere`, `etw_fileio_payload::PathAccesses::key_alive_at`, `ObjectRecord::key`). The kernel reuses a key as soon as its file is gone: a service writing and deleting small files of its own outside the watch roots took keys a browser's profile files had a moment before, or got next, and its close was named as the writer of a store write that no record explained. A watched file opened under another of its names while it is held open stays its own. The objects the session saw opened on such a path are known against the roots in force at their open, and forgotten when the roots change (`etw_fileio_payload::FileObjectPaths::follow_roots`, `fim_attribution::roots_version`): a browser that opened its databases while the file monitor was off keeps its operations and its closes in the record once the monitor starts.
- Windows file monitor: a process that holds a file through another process's file object, as an antivirus engine's filter does when it scans a file just written, is no longer named as its measured writer. While the ETW session runs, a holder is reported as inferred (`writer_inferred`) only when every operation the session saw it make on the file went through an object another process used first, after that object's last handle closed; a holder that opened the file, holds a handle to it or was never seen stays the measured writer, whatever the order of the holder list. The holders are settled once the ETW session has delivered past the event (its high-water mark, looked at every second), or at 8 s with what is there, and a holder settled as measured is read again at 8 s. When nobody holds the file that way and no write was recorded within the delivery window, the process whose close raised the notification is named: as the measured writer when its close is the last operation on the file through a handle and the only close since the write record that answered the event, which it then replaces; as inferred otherwise. A sensitive write with no writer or an inferred one reads the ETW write table again, and the table's record replaces the inferred writer; an answer read from a record is final only once the session has delivered past the event, so a write's own record read more than two seconds after it still replaces the previous writer's.
- Windows file monitor: the deferred lookups wait in queues ordered by when each is due, one for sensitive events and one for the rest, so taking the next one no longer scans every pending lookup and a burst of temp events never drops a sensitive event's lookup; dropped lookups are counted.
- Windows ETW session: the FileIo access record is bounded: at most `etw_fileio_payload::FILE_ACCESS_MAX_PATHS` (4,096) files, those that are not sensitive dropped first, a sensitive one kept as a mark that reads as forgotten (`HolderStanding::Forgotten`: its holders are guesses, never measured writers); 8,192 named keys; objects kept 40 s after their last operation instead of 120 s; a key whose address the kernel reused for a new file no longer carries the gone file's objects to it. A build-like churn in `%TEMP%` grew it to about 180 MB in 150 s. The ETW attribution tables and the record allocate for what they hold. The drops are counted (`l7_etw::file_access_evictions`, `FileAccessTable::stats`) and carried with the monitor's status (`fim::FimAttributionCounters`, `fim::attribution_counters`). A sensitive file is never dropped within `etw_fileio_payload::SENSITIVE_FILE_PIN` (10 s) of its last operation, so a burst of other files cannot make the record forget a store before its writer is settled; paths the file monitor excludes are not recorded (`etw_fileio_payload::access_class`, `AccessClass`; `FileAccesses::bounded` takes the classifier; both predicates read one normalization of the path, `sensitive_paths::is_fim_excluded_normalized`, `open_files::is_sensitive_normalized`); and when the record forgot a file around an event, an older write record that answered the event is kept as an inferred writer (`l7_etw::file_access_forgot`, `etw_fileio_payload::forgot_at`, `FimEventStore::doubt_actor`).
- `open_files::is_sensitive_path_any_case`: the sensitive-path predicate for a path a caller has lowercased.
- Windows ETW session: the FileIo access record is pruned every five seconds (`etw_fileio_payload::FILE_ACCESS_PRUNE_PERIOD`) instead of every thousand operations, which walked every file it held and cost about a twelfth of a core on a build's temp churn under a watch root.
- Windows file monitor: the ETW tables keep each operation's kernel time, so an event is attributed to the operation nearest before it, never to a later one. Every answer read when the notification was handled, from a record or from the path cache, is read again once the session has delivered the event's own record, and a nearer record replaces it: a write to a file a fraction of a second after another process's, or within ten seconds of a cached holder, is no longer credited to that process. A file saved by renaming a temp file over it is attributed to the process that wrote the temp file (`etw_fileio_payload::carry_write_record`).
- Windows file monitor: while the ETW session runs, the backfill that runs when events are read attributes only events younger than 30 s (`FIM_BACKFILL_MAX_EVENT_AGE_SECS`); it used to give older events of a path the process holding the file at that moment.
- Windows: reading the open files of a process that waits on a lock of a file it holds no longer waits until the lock is released: that handle is reported unanswered after a second, the handles read before it are named and the rest is reported unanswered. Such a process no longer stops the naming of other processes' files, and a process whose file answers each query just inside the timeout is read in a bounded time.
- Windows: open files are read from each process's own handle table instead of a system-wide snapshot of every process's handles, so a lookup costs what its process holds. On a host where another process held over a million handles, reading the open files of 25 processes took several seconds and now takes a fraction of one. A process that has exited is read as holding nothing without reading the system-wide table. The system-wide table, still read for a process whose own table cannot be, is the extended one, so on both routes handle values and process IDs above 65,535 are read in full and a process with a large handle table is no longer reported with repeated or wrong paths.
- Windows packet capture, with Npcap 1.77 or later: session times follow the system clock. A live capture asks Npcap to stamp packets with the precise system time, or else the system time, and logs at `info` the type the driver accepted. Npcap's default stamps come from a counter it synchronizes with the system clock once per capture, when the capture starts; they then drift from the system clock, by more the longer the capture stays open (by several seconds over days), and miss its adjustments, until a capture opened again starts in step. A session's age and its activity are measured against the system clock. Only Npcap 1.77 or later is asked: earlier releases cannot set a timestamp type (before 1.20), or their changelog lists wrong stamps once one is set (inaccurate while captures use different types, through 1.73; every packet with the same time, 1.74 to 1.76). With an older Npcap, the 0.96 release installed by `windows_npcap` included, captures keep the driver's clock, and the log says so. A capture that does not open with the type the driver accepted is opened again on the driver's clock, and an `info` line says so. macOS and Linux are unchanged: their captures already stamp packets with the system clock.
- Windows ETW session: a file object opened before a rename of its file names the file's new name, for its operations after the rename, once an operation through an object opened after the rename on the new name carries the file's key (the monitor's own probe of the renamed file does), and its old name again once one opened on the old name does (the rename was refused). Until one of them is seen, its operations after the rename name no file (`etw_fileio_payload::FileObjectPaths::renamed`, `FileObjectPaths::witness`, `FileObjectPaths::name_at`): the session reads a rename when it is asked, and a refused rename is logged like one that took. An operation names the name its object had when it was made, even when it is read after a later rename. A rename shows done or refused only while an object of the file from before it is still open (a key the kernel gave to another file shows nothing), and a rename never shown is given up after the file-object table's TTL or bound: the objects that followed the file name no file from then on. A file key that names another path moves nothing in the FileIo access record; a renamed file's objects move with it once the rename is shown done, none at the request (`FileAccesses::rename_asked`, `FileAccesses::rename_resolved`). An operation whose file cannot be told (a rename of it undecided or given up) is not taken: it is counted, and the access record reads the files it could have been as unsure around it, so that no closer of them is measured then and a holder of them is a guess. A rename through an object whose open the session did not see, or opened out of the watched roots, onto a watched name no longer takes that object to the new name at the request: its operations name no file from then on. The Windows file monitor inserts every event without a writer as unmeasured (`FimEvent::writer_unmeasured`), and only a writer named clears it: a lookup that finds no record, no holder and no closer, a modification the file system notifies with a delete of the file among them, no longer reads as measured with nobody named. A deleted file's operations read after its key went to another file stay with the deleted file, and nothing of a delete outlives its file. A rename carries only the renamer's own write to the new name, and takes it back when the rename is shown refused. The close of an object opened with `FILE_DELETE_ON_CLOSE` records its opener as the file's remover at the close, past the attribution tables' TTL, as the process the session knew at the open and only while the pid is still that process's. A modify notified with a rename or a delete is named after the close that raised it where the record used to lose that close.

## 2.3 (2.3.0 to 2.3.3, 2026-11-01 to 2026-11-22)

### Added

- New `store_writers` module: for every file under the store roots a file monitor publishes (`StoreSpec`, `store_writers::configure`), it records each process that operated on the file (pid and kernel start time, the operations as `store_writers::ops` bits, first and last time, a count), the creation it observed and the file's identity (`FileId`). It is fed by Endpoint Security on macOS (truncations, links, clones and exchanges in a subscription of their own while stores are published), fanotify on Linux (a store root created after the monitor started is awaited) and the ETW FileIo session on Windows; readers wait for and take changes (`wait_dirty`, `take_dirty`), read rows from a cut (`rows_since`) and check what the sensor and each store vouch for (`sensor()`, `StoreWriterSensor::delivers_everything`, `store_coverage`), and the record is bounded (`MAX_FILES`, `MAX_WRITERS_PER_FILE`, `MAX_SPANS_PER_FILE`), returns what it evicts (`evicted_rows`, `tombstones`) and never opens a file.
- File monitor stores: `FimWatchRoots::stores` is a third class of watch roots, given to the kernel-time sensors whatever the other roots are; a store root that no other root covers is watched for the record only and adds no file event (`FimWatchRoots::store_only_roots`, `fim_attribution::is_record_only`), and `FimWatchRoots::with_unresolved_stores(reason)` reports stores that could not be resolved. Each publication has a generation (returned by `store_writers::configure` and `fim_attribution::set_roots`, withdrawn by `clear_if` / `clear_roots_if`), so a watcher that stops leaves the roots and stores of a watcher started after it in place.
- Linux file-creation attribution: the fanotify writer table runs a second group in FID mode that marks a directory as soon as it is created and attributes the files created in it to their creator; a write that no mark caught is attributed to the creator of the nearest directory created within 15 s and reported as inferred (`fim_fanotify::get_inferred_creator_attribution`). It needs a kernel with FID mode and `CAP_DAC_READ_SEARCH`; without them it stays off (`creation_marks_total`, `creation_mark_failures` and `creation_unresolved_total` say why) and the writer table works as before.
- Process events carry the process's kernel start time (`ProcessEvent::process_start_ms`, also read for a live pid by `process_events::process_start_ms`) and, for Windows process starts, whether the creating process is the parent the payload names (`ProcessEvent::creator_verified`, `etw_process_payload::creator_is_parent`); a start read after its event is kept only within a tolerance of the event's timestamp (`process_events::start_matching_event`, `set_start_event_tolerance_ms`, one second by default). On macOS, Endpoint Security now reports the processes already running when it subscribes as `ProcessEventKind::Running` events, exit events carry the signing facts of the kernel message, and repeated task-access events with the same requester, target and access mode are reported once per minute; the process-event ring grows from 8,192 to 16,384 events (`PROCESS_EVENT_RING_MAX`).
- `sensitive_paths::refresh_catalog_snapshots()` puts the catalog the model holds (the embedded one, or the last good download) in force in every synchronous snapshot, and `sensitive_paths::update` calls it whatever the download's outcome, so path classification uses the full catalog rather than the smaller compile-time list. A process that classifies paths from the snapshots calls it before its first classification.

### Changed

- Session analyzer: each training window fits a robust scaler (median and MAD) applied before training and scoring, duration-like and count features use a log scale, the destination port is frequency-encoded like the process, and the isolation forest grows 100 trees on up to 256 points; the suspicious and abnormal thresholds are percentiles of the same standardised data that scoring sees, so anomaly scores differ from earlier versions. `SessionAnalyzer::set_forest_seed` fixes the forest's seed for reproducible tests.
- Embedded data snapshots decode on demand: `obfuscated_cloud_model_fallback!` now declares a function (`pub fn name: bytes`), and the snapshots are read through `blacklists_json()`, `port_vulns_json()`, `device_profiles_json()`, `sensitive_paths_json()`, `vendor_vulns_json()` and `whitelists_json()` (pass `&blacklists_json()` where you passed `&BLACKLISTS`). The decoded JSON is no longer kept in memory after it is parsed; the vendor-vulnerability snapshot alone is about 75 MB.
- Sessions keep each resolved name with its own source (`SessionInfo::record_resolved_names`): a different name from a source ranked the same or higher replaces the current one together with its source (a reverse lookup never replaces a name from a DNS answer or a ClientHello), the same name from a better source raises the source (TLS ClientHello over DNS answer over reverse lookup, `DomainResolutionType::source_rank`), and either change moves `last_modified`.
- Open-file lists: a caller installs lock-file names (`open_files::set_ownership_lock_file_names`), the lists keep those files beside the sensitive ones, and a session records the lock files its process and a same-image parent hold when it is resolved (`retain_ownership_lock_files`, `add_same_image_parent_lock_files`, read back with `get_retained_open_file_paths`; on Windows the holders come from the Restart Manager, `open_files::lock_file_holders`, at most once per process per minute). The process taking the measurement is credited with no open files (`open_files::is_measuring_process`, `session_open_file_paths`, `session_retained_open_file_paths`), so what the file monitor and the scans open no longer appears as files held by its own sessions.
- Performance: the FIM store selects its newest matching events and its latest timestamp without copying itself (`FimEventStore::recent_matching`, `latest_timestamp`) and lists uids with modification times for incremental readers (`uids_and_modified`, `events_by_uids`); the Linux credential-open watch prefixes are resolved from one listing per directory; the device-type cache is cleared only when the profiles change; a refused device merge is logged once, at debug; `l7_etw` reports whether its session started as soon as the start completes.
- Build and test: the Linux test and benchmark `make` targets pass the caller's rustup toolchain to the root cargo (`ROOT_CARGO_ENV`), so they run on images without a default toolchain; `serde_json` is built with `float_roundtrip`, so a float read from JSON is the float that was written.
- Data snapshots refreshed. The ASN databases stay at their 2026-11-01 data: `update-asn.sh` keeps the current databases when a download renames AS owners, because whitelist endpoints match `as_owner` exactly.

### Fixed

- Windows: a write is no longer credited to another file when the kernel reuses a file-object address. The table that names a write's file (`etw_fileio_payload::FileObjectPaths`) keeps only paths under watch roots, holds up to 65,536 objects, evicts the oldest when full, and every open replaces the entry for its address.
- Kernel sensors: a macOS file monitor started again runs on Endpoint Security, because the sink is released when the watcher that installed it stops (`fim_es::install` takes the watcher's generation, `fim_es::uninstall_if`); and on macOS a process resolved from the process listing is re-read from the Endpoint Security record when it executed a new image after being listed.
- Security improvements.

### Removed

- `credential_opens::needs_mark` (use `credential_opens::mark_action`), and the embedded-snapshot statics `BLACKLISTS`, `PORT_VULNS`, `DEVICE_PROFILES`, `SENSITIVE_PATHS_DB`, `VENDOR_VULNS` and `WHITELISTS` (use the functions listed under Changed).

## 2.2 (2.2.0 to 2.2.3, 2026-10-23 to 2026-10-29)

### Added

- `process_events::since(since_ms, limit)` returns the events delivered at or after a timestamp, oldest first, with the timestamp of the oldest event the ring still holds, so a consumer in another process can read what it has not seen and tell when it missed events; `None` means the ring was busy and the call can be repeated.
- FIM delivery probe: with `FimConfig::delivery_probe_dir` set (default `None`), the watcher creates a file there every `PROBE_INTERVAL_SECS` (30 s) on the same event source as its roots, and `FimWatcher::delivery_status()` (`FimDeliveryStatus`, `FimDeliveryVerdict`) reports whether the events come back; a probe unseen for `PROBE_ALLOWANCE_SECS` (45 s) means events are not arriving. Probe files never reach the event store; code that builds `FimConfig` with a struct literal must add the field.
- `DeviceInfo::release_addresses_of_other_nics`: after every merge, a record drops an IPv4 address that another interface's record (a different burned-in MAC) holds as its primary.

### Changed

- The file monitor no longer reports a directory's own modify event (its timestamp moving because an entry inside it changed); the entry's own event carries the change and its writer.
- `tokio` 1.53.3.
- Data snapshots refreshed.

### Fixed

- macOS: a session resolved between a process's fork and its exec is re-read when the Endpoint Security table records a newer image (`l7_es::exec_newer_than`, `l7_es::l7_for_pid`), so it carries the executed image instead of the parent's; Linux and Windows resolutions are served from cache as before.

## 2.1 (2.1.0 to 2.1.1, 2026-10-19 to 2026-10-22)

### Added

- `credential_opens::isolated_table_for_tests()` gives a test a credential-open table of its own to record into and read from.

### Changed

- The file monitor registers its watch roots in one batch, so on macOS the FSEvents stream starts once instead of once per root; when the batch fails to start, no root is reported as watched.
- Data snapshots refreshed.

### Fixed

- Security improvements.

## 2.0 (2.0.0 to 2.0.9, 2026-09-19 to 2026-10-19)

### Added

- New `credential_opens` module: the kernel sensors record which process opened a credential file listed in the sensitive-paths catalog, so the read is still known after the file is closed (`credential_opens::start`, `credential_opens::recent_for_pid`; bounded by `MAX_PIDS` and `MAX_PATHS_PER_PID`, entries expire after the catalog's TTL, settings read through `sensitive_paths::credential_opens_params`). The sources are a second Endpoint Security client on macOS (the `endpointsecurity` build now uses the macOS 13 API level, which Endpoint Security already required), fanotify marks on Linux (`ebpf` builds, as root) and the ETW FileIo session on Windows.
- Process events: `ProcessEventKind::Running` reports the processes already running when the Windows ETW session starts (with a parent only when it is verified to be older), `ProcessEvent::task_access_mask` carries the raw access request behind `task_access_mode` (Windows and Linux; `None` on macOS), and `process_events::latest_exec_image(pid)` finds a pid's latest exec in the ring without copying it. Exhaustive matches on `ProcessEventKind` need the new variant.
- Windows ETW: file deletes and renames name the process that performed them (decoded by the new `etw_fileio_payload` module, tested on every host; new `etw_file_deletes` example), and `l7_etw::shutdown()` stops the trace sessions, which otherwise outlive the process. It runs from the CRT exit hook; a host that ends with `std::process::exit` must call it itself.
- FIM watch roots by origin: `FimWatchRoots { operator, defaults }` with `FimWatcher::start_with_roots` keeps every event under an operator root, while the default roots (`fim::default_watch_roots`, `default_watch_roots_for_home`) that the catalog lists in `watch_roots_early_drop` keep only the events the catalog classifies; `FimWatcher::start` still treats every path as an operator root. Events say how their writer was found (`FimEvent::writer_inferred`: inferred from a process holding the directory, not measured; `FimEvent::writer_unmeasured`: none found while the macOS Endpoint Security client was expected but not yet subscribed; both `false` in older serialized events), the roots refused for recursive watching come from the catalog (`sensitive_paths::fim_forbidden_watch_roots`), and a catalog pattern ending in `$` matches only at the end of a path (`sensitive_paths::catalog_pattern_matches`).

### Changed

- `FlodbaddCapture::restart` returns `Result<CaptureRestart>` (`Restarted`, `NotCapturing`, `NoInterfaces`, `SameInterfaces { addresses_refreshed }`; check `CaptureRestart::restarted()` before reporting a restart), and when the interfaces keep their names but change addresses it refreshes the host's own addresses in place, so session direction stays right without a restart. `FlodbaddCapture::clear_sessions` empties the session lists without stopping the capture, and `SessionAnalyzer::clear_session_caches` drops per-session caches but keeps the model.
- Whitelists: a destination with a name (DNS answer or TLS SNI) matches entries with domains by name only, an address-only entry does not cover a named destination on shared CDN or cloud infrastructure, and the new entry field `unresolved_only` matches only unnamed destinations; learning (create, augment) writes entries of these kinds, and `Whitelists::augment_with_sessions` and `Whitelists::match_session` work on a caller-held list. `whitelists::parse_custom_whitelists` validates a custom whitelist (unknown fields refused, every `extends` parent must exist) and `set_custom_whitelists` keeps the active list when it fails; `set_whitelist` with an unknown name returns an error naming the available lists and still enforces the name as an empty list; `get_whitelist_exceptions` never returns a conforming session; new helpers `CUSTOM_WHITELIST_NAME`, `whitelist_names`, `is_egress_session`, `is_identifying_domain`, `is_shared_infrastructure_owner`.
- Sessions and attribution: a flow keeps the client and server orientation its first packet gave it (a pure SYN always opens its own session), and a TLS ClientHello seen after the handshake or split across TCP segments (`sni::client_hello_record_len`, bounded reassembly) names the session by its SNI, which a resolver answer does not replace. A socket or cached resolution attributes a session only when its local address and port are one end of that session (new `l7_endpoints` module), so a session whose only evidence is a matching port stays unattributed; Linux eBPF sessions carry the image from `/proc/<pid>/exe` instead of the thread name, Windows processes known by a bare image name get the full path from the kernel's image load, and `\??\`-prefixed command lines read as Win32 paths.
- macOS: `FlodbaddL7Es::get_init_status()` returns a `String` and reports `Pending` until the Endpoint Security client subscribes (`l7_es::es_expected()`); a failed client creation is retried with backoff, a file monitor that started on FSEvents switches to Endpoint Security once it is up, and command lines are parsed exactly from `KERN_PROCARGS2` (new `process_args` module), including for processes that rewrite their title.
- LAN devices: each open port expires on its own clock (`PortInfo::last_confirmed`), ports retracted by a refusal or by expiry are remembered (`DeviceInfo::retracted_ports`) so an older report cannot bring them back, and future timestamps from peers are clamped. Device merges never fold records with disjoint burned-in MACs on a shared hostname (`DeviceInfo::has_universal_mac_conflict`), `merge_vec_tracked` reports which record absorbed each device, and device-profile rules match mDNS service types and whole words (`profiles::classify_device`).
- Performance: `open_files::get_open_file_paths` answers from a per-pid cache checked against the process's descriptor table and Windows reads one shared handle snapshot, with `get_open_file_paths_fresh`, `get_sensitive_open_file_paths_fresh` and `begin_fresh_open_files_scan` for callers that need the current state; the L7 resolver re-enumerates the OS far less often (a shared socket snapshot on macOS, rounds spaced at least 250 ms apart, no re-probing of resolutions that gave up); the FIM store prunes in amortized passes (`FimEventStore::insert_batch`); at most `MAX_CONCURRENT_REVERSE_LOOKUPS` (16) reverse lookups are in flight; lsof attribution gives up after 2 s.
- Build, dependencies and tests: `hickory-resolver` 0.26 with the same servers, timeouts and TCP retry as before; `zip` 9 for the Windows Npcap SDK; the unused `eui48` dependency is removed. `make linux_test` also runs the root-only fanotify end-to-end tests, `tests/ebpf_test.sh` exits 1 when eBPF does not work and 2 without a verdict, and the `process_events_monitor` example gains `--show-requester`, `--shutdown`, `--hard-exit`, `--chain` and `--dump`. Data snapshots refreshed.

### Fixed

- Windows: the file monitor and the open-file enumeration no longer keep a handle on a file in a way that blocks the program writing, replacing or renaming it (no exclusive probe, short-name paths resolved without opening the file), so builds and installers run normally while monitoring is on. The Npcap silent install runs once per process, in a temporary directory of its own that is removed on every exit.
- Kernel sensors: macOS exec events name the creating process as the parent, Windows names a parent only when the process now holding that pid is older than the child, and Linux names the forking process rather than its thread. On Linux, fanotify writer attribution covers roots added when the file monitor restarts, keeps a reserve of marks for directories created later and frees a deleted directory's marks (`fim_fanotify::forget_directory`); the eBPF program moves a connection's rows to a bounded closed-connection map at TCP close, so the live maps hold live connections only and short-lived connections still resolve after they close.
- Network naming: mDNS derives a MAC only from an EUI-64 address, ages out address claims (`mdns_expire`), gives an address to its newest claimant and waits out its pause on an unreachable network; ASN lookups give special-purpose addresses no ASN, look NAT64 addresses up by their embedded IPv4 and cap their cache; Linux neighbour scans read `/proc/net/arp` when `ip` is missing, and their errors keep their kind; the reverse resolver stops without draining its queue.
- Security improvements.

## 1.9 (1.9.0 to 1.9.1, 2026-09-06 to 2026-09-15)

### Added

- macOS file integrity monitoring: built with the `fim` and `endpointsecurity` features, `FimWatcher` now takes its events from Endpoint Security (new `fim_es` module), so creates, writes, renames and deletions under the watch roots arrive with the writer's pid and image already attached. FSEvents remains the fallback when the Endpoint Security client is unavailable (no entitlement, not root); `FimWatcher::start` waits up to 3 seconds for the client.
- Linux file integrity monitoring: kernel-time writer attribution through fanotify (new `fim_fanotify` module, built with the `fim` and `ebpf` features). The watch roots and their subdirectories are marked, the writer's pid is read at write time and its image from `/proc` (or from the eBPF exec events once it has exited), and this table is consulted before `lsof`. Needs `CAP_SYS_ADMIN`; without fanotify the previous behaviour applies.
- Cross-process memory-access events (`ProcessEventKind::TaskAccess`) on Linux and Windows. Linux uses a kprobe on `ptrace_may_access` (ptrace attach, `process_vm_readv` / `process_vm_writev`, `/proc/<pid>/mem`), with a BPF-LSM `ptrace_access_check` hook as fallback when the kprobe cannot attach. Windows decodes `PsOpenProcess` from the `Microsoft-Windows-Kernel-Audit-API-Calls` provider in a private real-time ETW session. The new `ProcessEvent::task_access_mode` reports `1` (read) or `2` (attach / control) in the same vocabulary on macOS, Linux and Windows; on Windows it is derived from the requested access rights.
- Linux egress intent: cgroup-BPF `connect` and `sendmsg` hooks on the cgroup v2 root emit `ProcessEventKind::NetConnect` events carrying the pid, uid and destination (`ProcessEvent::net_dst`, `NetDestination`), rate-limited per process and destination and counted in `ProcessEventCountersSnapshot::net_connect`.
- New always-compiled modules: `temp_paths` (`is_temp_directory_path`, plus `is_temp_directory_path_with` for extra patterns; still re-exported from `fim_events`), `fim_attribution` (the FIM watch roots shared with the kernel sensors: `set_roots`, `clear_roots`, `is_attributable`) and `etw_process_payload` (a pure decoder for ETW Kernel-Process start payloads). `FimEventStore::has_suspicious_events_with` takes extra temp patterns.
- `DeviceInfo::expire_stale_port_evidence(max_age)` clears the open ports of a device that has produced no definite port-scan verdict within `max_age`, so its criticality falls back to `Unknown` instead of resting on old evidence.

### Changed

- API changes: `FimEvent` gains `process_pid` (the writer's pid when a kernel sensor or `lsof` supplied it) and `FimEventStore::update_process_attribution` takes it as an extra `process_pid: Option<u32>` argument; `l7_es::file_event_stats()` returns nine counters (writes added); `ProcessEvent` gains `task_access_mode`, `net_dst` and `platform_path_marked` (Windows: the image lives under an OS-owned directory; a path hint kept apart from `is_platform_binary`, which stays `None` where the kernel provides no signing fact), so code that builds `ProcessEvent` values must set them.
- Kernel-time file attribution on macOS (Endpoint Security) and Windows (ETW) is recorded only for paths under the watch roots that a running `FimWatcher` publishes through `fim_attribution`; `FimWatcher::stop` clears them, so without a watcher nothing is recorded. This removes most of the attribution work on busy machines. On Windows, NT device paths and 8.3 short names are canonicalised before the comparison, FIM event paths are reported in their long form while the file exists, and `win_path_normalize::normalize_win_path` expands 8.3 short-name components, so one file keeps one path.
- File writer attribution records the process that writes: on macOS the Endpoint Security client subscribes to `NOTIFY_WRITE` and records the writer at its first write, and records both the source and the destination of a rename; on Windows the ETW table records a process when it creates, truncates or writes a file. `backfill_missing_process_attribution` also resolves events in temporary directories, from the kernel sensor tables only. The new `etw_file_writers` example checks the Windows table.
- Documentation: EBPF.md, ENDPOINTSECURITY.md and ETW.md are rewritten around what each kernel sensor delivers, ARCHITECTURE.md gains a kernel-sensors section, and L7.md and GAPS.md are updated.
- Fewer false alarms.
- Data snapshots refreshed (ASN, blacklists, sensitive paths).

### Fixed

- Windows ETW process records: processes started after the session began now carry their image name and full path (decoded by layout in `etw_process_payload`, with the path taken from the command line or from the live process), and the parent image is resolved from the process that currently owns the parent pid, so pid reuse no longer yields a wrong parent.
- Linux DNS eBPF: the loader raises `RLIMIT_MEMLOCK` before loading, as the L7 loader already did, so DNS attribution loads on kernels before 5.11 and in containers with a low memlock limit; environmental load failures are logged as warnings.
- MAC vendor lookup (`oui::get_mac_address_vendor`) resolves 28-bit and 36-bit assignments (MA-M, MA-S) to their own vendor, instead of reusing the vendor of whichever address under the same 24-bit prefix was resolved first; it now takes three hash lookups instead of a scan of the embedded table.
- Security improvements.

### Removed

- The `oui` crate dependency (the vendor lookup now indexes the embedded table itself) and the `users` dependency (replaced by `uzers`).

## 1.8 (1.8.0 to 1.8.5, 2026-08-15 to 2026-09-04)

### Added

- Process-event stream (new `process_events` module): kernel-delivered exec, fork and exit events from Endpoint Security on macOS, ETW on Windows and eBPF tracepoints on Linux, plus task-port access on macOS (`GET_TASK`, `GET_TASK_READ`), kept in a bounded ring (`PROCESS_EVENT_RING_MAX`, 8192 events) and read with `process_events::recent` and `process_events::counters`. Command lines are kept only as a SHA-256 digest and a length (`argv_sha256`, `argv_len`), and macOS events carry the signing id, team id and platform-binary flag from the exec message; `l7_es::EsProcessInfo` gains `signing_id` and `team_id`. Monitoring only and fail-open: sensor threads never block on the ring. The `process_events_monitor` example prints per-second counters and can spawn a burst of children (`--storm N`).
- Process attribution is retried for long-lived sessions whose first resolution failed: `FlodbaddL7::rearm_failed_resolution` re-queues them every 15 seconds for up to 8 rounds by default (`L7_REQUEUE_INTERVAL_SECS`, `MAX_L7_REQUEUE_ROUNDS` environment overrides), which mainly helps connected UDP flows on macOS and Windows. `L7Resolution` gains `requeue_rounds`.
- `lock-diagnostics` Cargo feature, off by default: forwards to `undeadlock/diagnostics` for lock hold-time and contention instrumentation in release builds.

### Changed

- Windows Npcap: the SDK (build time) and the installer (runtime) are fetched from npcap.com first, with archived copies as fallbacks; `NPCAP_SDK_URL` and `NPCAP_INSTALLER_URL` point them at a local mirror, and the build script and the runtime share one SDK resolver (`fetch_npcap_sdk_zip`). When no SDK source answers, the build now fails in about 2 minutes instead of about 27.
- Windows: `FlodbaddCapture::check_pcap_installation()` attempts a silent Npcap install once per process when Npcap is missing, before reporting it absent.
- Session table: when it exceeds `MAX_TRACKED_SESSIONS` (100,000) and inactive sessions cannot cover the overflow, the oldest active sessions are evicted as well, so the cap always holds. `get_sessions` and `get_current_sessions` apply the session filter before cloning, which saves allocations.
- FIM: `FimWatcher::start` refuses a recursive watch on a filesystem root or a top-level system directory. In CI mode the workspace comes from `GITHUB_WORKSPACE`, `CI_PROJECT_DIR` or `BUILD_SOURCESDIRECTORY`, else the current directory, and is watched only when it is an existing directory at least two levels below the root (`fim::is_acceptable_workspace_root`). This prevents unbounded memory growth when a daemon starts with `/` as its working directory.
- `is_reverse_dns_pattern` moves to the new `dns_patterns` module; `sni` re-exports it, so existing imports keep working.
- Fewer false alarms.
- Data snapshots refreshed (ASN, blacklists, sensitive paths).

### Fixed

- Linux eBPF: the L7 loader raises `RLIMIT_MEMLOCK` before loading, so eBPF loads on kernels before 5.11 and in containers with a low memlock limit; environmental load failures are logged as warnings and capture falls back to the non-eBPF path.
- Merging LAN device records now bounds the stored IPv6 addresses as the ingest paths already did, so hosts that rotate privacy addresses no longer grow their record without limit.
- macOS Endpoint Security: fixed a deadlock in the process table on fork and exec that could stop the event stream.
- Security improvements.

## 1.7 (1.7.0 to 1.7.3, 2026-07-14 to 2026-08-06)

### Added

- `platform_certs` Cargo feature, on by default: outbound HTTPS (model updates such as whitelists and blacklists, and the Windows Npcap installer download) trusts the operating system's certificate store, including enterprise TLS-inspection proxies. No effect on Android. `threatmodels_rs` is now pulled with its default features off so that this flag controls it.
- `DeviceInfo::reconcile_open_ports_after_scan(open_this_scan, definitely_closed)` updates a device's open ports after a local scan: ports found open are kept, only ports the target actively refused are removed, a port that timed out is carried forward, and the per-port `dismissed` flag survives.
- Open-port sanity bounds: `DeviceInfo::strip_anomalous_open_ports` and `strip_anomalous_open_ports_with_limit` clear a port list longer than a ceiling, and `max_reasonable_open_ports_for_probed` picks the ceiling from the scan breadth (`MAX_REASONABLE_OPEN_PORTS` = 256, or `MAX_REASONABLE_OPEN_PORTS_DEEP` = 1024 when more than `DEEP_PROBE_BREADTH_THRESHOLD` = 8192 ports were probed).
- `DeviceInfo::last_port_scan` (time of the last definite port-scan verdict; `None` when loading older serialized records), `DeviceInfo::retain_fresh_mdns_services(max_age)`, and the identity predicates `device_info::is_identity_bearing_mac` and `ip::is_identity_bearing_ipv4`.

### Changed

- `port_vulns::get_device_criticality` now takes a `DeviceCriticalityInputs` (non-dismissed open ports, the vendor's known-vulnerability count, and whether any scan returned a verdict) instead of a port slice. The rating is the strongest tier any single signal supports (`CRITICALITY_HIGH_PORT_VULN_COUNT`, `CRITICALITY_HIGH_VULNERABLE_PORTS`, `CRITICALITY_MEDIUM_OPEN_PORTS`, `CRITICALITY_MEDIUM_VENDOR_VULNS`), and a device with no ports, no scan evidence and no significant vendor history is rated `Unknown` rather than `Low`.
- LAN device merging keeps distinct hosts apart: multicast and nil MACs, and unspecified, broadcast, loopback, multicast, reserved and IPv4 link-local addresses, no longer count as device identity, and records whose universally administered MACs are disjoint are not merged.
- FIM process-attribution backfill (`backfill_missing_process_attribution`) probes each path once for all of its events, makes at most `FIM_BACKFILL_TIER3_PROBE_LIMIT` (4) live OS probes per pass and remembers a miss for 60 seconds, so bursts of file renames no longer stall file-event reads. The new `FimEventStore::get_recent_sensitive_events_missing_process_attribution` selects its candidates.
- Packet capture: a capture task backs off between errors and stops after 100 consecutive failures or when its packet stream ends (for example when the interface goes away); read timeouts are not counted as errors.
- mDNS: a MAC address extracted from an instance name is logged once per new address, at debug level, instead of on every refresh.
- Data snapshots refreshed (ASN, blacklists).

### Fixed

- Devices with the same open ports but different vendors no longer share a cached criticality: the cache key covers every input.
- Vendor vulnerability lookup resolves vendor names that have a comma before the company suffix (for example "Apple, Inc.").

## 1.6 (1.6.0 to 1.6.1, 2026-07-02 to 2026-07-08)

### Changed

- Data snapshots refreshed (ASN, blacklists).
- Dependencies updated (patch releases).

## 1.5 (1.5.0, 2026-06-29)

### Changed

- Data snapshots refreshed (ASN, blacklists).
- Dependencies updated (patch releases).

## 1.4 (1.4.0 to 1.4.7, 2026-06-08 to 2026-06-29)

### Added

- New opt-in `appstore` Cargo feature, for macOS and iOS builds distributed through Apple's App Store only. It turns on sysinfo's `apple-app-store` restriction, under which sysinfo lists no processes and `SessionL7` carries no process lineage (parent and grandparent pid, `run_time`). Other builds leave it off and keep full lineage.

### Changed

- Linux packet capture turns libpcap immediate mode off and uses an 8 MiB capture buffer, so the kernel delivers packets in batches. This lowers capture CPU on busy interfaces; the 100 ms read timeout still bounds delivery latency. macOS and Windows keep immediate mode.
- The sensitive-path data (embedded snapshot and compiled-in fallback) now covers AI coding-agent instruction and configuration files, so open-file and FIM results mark them as sensitive.
- Data snapshots refreshed.

### Fixed

- Security improvements.

## 1.3 (1.3.0 to 1.3.24, 2026-05-01 to 2026-06-05)

### Added

- Incremental FIM reads: `FimWatcher::get_events(incremental)` returns either all events or only those added or changed since the previous call, like `FlodbaddCapture::get_sessions(incremental)`. It relies on the new `FimEvent.last_modified` and `FimEventStore::get_events_modified_since`; later enrichment (process attribution, content hash via `FimEventStore::update_content_hash`) bumps `last_modified`. `FimWatcher::fetch_cursor` exposes the cursor.
- New `win_path_normalize` module (`normalize_win_path`) that reduces the different shapes of a Windows path (`\\?\`, `\??\`, `\Device\HarddiskVolumeN\`, mixed separators, case) to one comparable form; on other platforms it only normalizes separators and case. On Windows, FIM uses it to match ETW file records to watcher events, and with `etw` the ETW process table is seeded from the processes already running at start (the `etw` feature now enables sysinfo).
- The sensitive-paths data model carries per-platform FIM watch roots (`WatchRootsJSON`, `SensitivePathsDB::watch_roots_for_platform`) and FIM path exclusions (`sensitive_paths::is_fim_excluded_path`). `fim::default_sensitive_watch_paths_for_home` now takes its list from that data, and the FIM watcher drops events on excluded paths.

### Changed

- Session retention: `CONNECTION_RETENTION_TIMEOUT` drops from 8 hours to 2 hours, which bounds the tracked session count, `get_sessions()` payloads and memory. Sessions that are whitelist `NonConforming` or carry a `blacklist:` tag are kept for the new `CONNECTION_VIOLATION_RETENTION_TIMEOUT` (1 week), and benign sessions are evicted before them when `MAX_TRACKED_SESSIONS` is reached.
- The embedded fallback data (`blacklists_db::BLACKLISTS`, `whitelists_db::WHITELISTS`, `port_vulns_db::PORT_VULNS`, `vendor_vulns_db::VENDOR_VULNS`, `profiles_db::DEVICE_PROFILES`, `sensitive_paths_db::SENSITIVE_PATHS_DB`) is stored compressed in `.bin` files and decoded once on first access; its footprint in the binary drops from about 76.5 MB to about 17.8 MB. These statics are now `Lazy<String>` instead of `&'static str`: pass `&BLACKLISTS` where a `&str` is expected.
- FIM computes content hashes only for sensitive paths: `FimEvent.hash` is `None` for other events, which still record their size. On Windows, events are recorded first and hashed in the background with a handle that allows sharing, so the watcher no longer blocks programs that write, rename or delete files exclusively, such as installers and build tools.
- FIM's periodic attribution catch-up (`backfill_missing_process_attribution`) only processes sensitive events; other events keep the attribution found when they arrived. This cuts the cost of the live process lookups it runs.
- With `etw`, the kernel trace no longer subscribes to file read/write completion events, which were discarded anyway. This removed roughly 6 to 7 MB/s of kernel-to-user event traffic measured on a busy Windows host; FIM attribution is unchanged.
- Generated whitelists: `Whitelists::new_from_sessions*` copies each destination's ASN (number, country, owner) onto its endpoint, and `Whitelists::factorize_whitelist` groups IP-only endpoints with the same protocol, ASN and process into one entry, so whitelists learned over repeated runs converge instead of adding one entry per IP address.
- sysinfo is built without its default features (`system` and `user` only).
- Data snapshots refreshed.

### Fixed

- macOS: sessions of short-lived processes are attributed even when the socket scan finds the PID but sysinfo's process list does not have the process, using libproc's process identity (new `l7_macos::process_identity`).
- Fixed panics when capture, FIM or the Endpoint Security / ETW attribution tables run within the first minute after system boot (mainly on Windows), and when whitelist recomputation found a poisoned lock.
- Neighbor discovery (`ip neigh` on Linux, `ndp` / `arp` on macOS) now times out after 10 seconds and kills a hung subprocess instead of freezing the LAN scan.

## 1.2 (1.2.0 to 1.2.3, 2026-04-09 to 2026-04-28)

### Added

- Windows FIM process attribution. With the `etw` feature and Administrator rights, ETW file-create events feed a file-to-process table (`l7_etw::get_file_attribution`) that FIM queries first; otherwise FIM falls back to a short-lived cache and to the Restart Manager API, which needs no elevation. `backfill_missing_process_attribution` now works on Windows too.
- DNS traffic is now tracked as sessions as well as parsed for passive name resolution: `packets::ParsedPacket` has a new `DnsSessionPacket(SessionPacketData, DnsPacketData)` variant, returned for DNS over UDP and TCP. Exhaustive `match`es on `ParsedPacket` must handle it.
- `fim::default_temp_watch_paths()` and `fim::default_sensitive_watch_paths_for_home(home)` return the default FIM watch roots, so every caller monitors the same set.
- `FimWatcher::store_arc()` returns an `Arc<FimEventStore>`, so callers can release an outer lock before slow work on the events.

### Changed

- Background tasks (capture, L7, DNS, resolver) now stop through `tokio::sync::watch` channels instead of polled flags. This removes ten or more timer wake-ups per second per capturing interface and makes stopping immediate. `task::TaskHandle.stop_flag: Arc<AtomicBool>` is replaced by `stop_tx: Arc<watch::Sender<bool>>`.
- MAC vendor lookups are cached per 3-byte OUI prefix, so repeat vendors no longer trigger a scan of the OUI database.
- Data snapshots refreshed.

### Fixed

- Concurrent session updates: callers waiting for an update in progress no longer spin the CPU, and the in-progress state is released even when the updating future is cancelled or panics, so updates cannot stay stuck.
- Windows builds with recent MSVC toolchains: the `zip` dependency is built with only its `deflate` feature, which drops the zstd code that failed to compile.

## 1.1 (1.1.0 to 1.1.5, 2026-03-15 to 2026-04-09)

### Added

- New `fim` feature: file integrity monitoring on macOS, Linux and Windows. `fim::FimWatcher::start(paths, FimConfig)` watches the given paths (`fim::default_watch_paths(FimMode::CI | FimMode::Desktop)` provides defaults) and hashes file contents with BLAKE3 up to `FIM_HASH_SIZE_THRESHOLD` (10 MB). Events go to a `fim_events::FimEventStore` bounded at `FIM_MAX_EVENTS` (10,000) and `FIM_EVENT_RETENTION_TIMEOUT` (8 hours), and are flagged and labelled as sensitive from the sensitive-paths data.
- FIM process attribution: `FimEvent` carries the process that touched the file and its parent when they can be found (`process_name`, `process_path`, `parent_process_name`, `parent_process_path`). Sources are, in order, Endpoint Security file events on macOS, a short-lived cache and a live open-file lookup. `fim::backfill_missing_process_attribution`, `FimEventStore::get_recent_events_missing_process_attribution` and `FimEventStore::update_process_attribution` fill it in afterwards.
- New `endpointsecurity` feature (macOS): an Endpoint Security client (`l7_es`) keeps a live process table from kernel fork, exec and exit events (path, arguments, working directory, parent and grandparent, code-signing flags) and a bounded file-to-process table for FIM. It needs root and the `com.apple.developer.endpoint-security.client` entitlement (or SIP disabled for development); without them `l7_es::is_available()` returns false and attribution falls back to libproc and sysinfo.
- New `etw` feature (Windows, experimental): an ETW kernel trace (`l7_etw`) with process and connection tables. It needs Administrator rights and the exclusive NT Kernel Logger session. For network attribution the default `GetExtendedTcpTable` path resolves just as well, so the feature stays off by default.
- macOS: native socket-to-process mapping through libproc (`l7_macos::scan_process_sockets`, `scan_all_process_sockets`, `lookup_session_pid`, `quick_lookup_session_pid`). `L7ResolutionSource` gains `EndpointSecurity`, `Etw` and `MacosLibproc`; exhaustive `match`es must handle them.
- `FlodbaddL7::add_connection_to_resolver_ex(connection, eager)`: with `eager`, the kernel-backed sources (eBPF, ETW, Endpoint Security with libproc) are queried inline so short-lived processes are resolved before they exit. `add_connection_to_resolver` keeps the eager behaviour; batch backfill skips it.
- Grandparent lineage in `SessionL7`: `grandparent_pid`, `grandparent_process_name`, `grandparent_process_path`, `grandparent_cmd`, `grandparent_script_path`. `spawned_from_tmp` also considers the grandparent.
- New `sensitive_paths` module: an updatable data model of sensitive path patterns and labels (`sensitive_paths::update(branch, force)`, `classify_sensitive_path_labels`) used by `open_files::is_sensitive_path`. `open_files::sensitive_patterns()` now returns `Vec<String>` instead of `Vec<&'static str>`.
- Also added: `arp::arp_resolve_batch` and `mdns::mdns_resolve_batch`; `ModelStats.per_flow_downsample_map_size`; `error::FlodbaddError` and the `l7_trait::L7Backend` trait, defined as a first step and not yet used by existing functions.

### Changed

- The number of tracked sessions is capped at `MAX_TRACKED_SESSIONS` (100,000); beyond it the oldest inactive sessions are evicted.
- `SessionL7` and `SessionInfo` no longer fill missing non-optional fields with defaults when deserialized (the lineage strings and command vectors, `spawned_from_tmp`, `src_domain_type`, `dst_domain_type`): JSON without them now fails to deserialize.
- Build and test: `make macos_test` builds with `endpointsecurity,fim` and ad-hoc signs the test binaries with the Endpoint Security entitlement (`make macos_codesign_es`); `make windows_test` runs with `etw,fim` (`windows_test_no_etw` without ETW); new L7 and FIM attribution benchmark targets (`*_benchmark`, `*_benchmark_no_*`, `macos_fim_benchmark`). New documents `ENDPOINTSECURITY.md`, `ETW.md` and `L7.md`. `serial_test` is now a dev-dependency only.
- Data snapshots refreshed.

### Fixed

- Sessions read from the analyzer's caches (`get_blacklisted_sessions`, `get_anomalous_sessions`, `get_session_by_uid`, ...) now report their current activity status instead of the status they had when cached (new `SessionInfo::refresh_status_from_activity` and `with_refreshed_status`).
- Fixed possible panics in the analyzer's training path and in L7 cache resolution under concurrent access, and stopping L7 now returns promptly instead of waiting out a long sleep.

## 1.0 (1.0.0 to 1.0.9, 2026-01-24 to 2026-03-05)

### Added

- New `open_files` module: the open file paths of a process on Linux (`/proc`), macOS (libproc) and Windows (`open_files::get_open_file_paths(pid)`), reduced to at most `MAX_OPEN_FILES` (100) entries by folding paths into directory wildcards, while sensitive files (credentials, keys) are always kept individually (`aggregate_open_files`, `is_sensitive_path`, `get_sensitive_open_file_paths`).
- Process lineage in `SessionL7`: `parent_pid`, `parent_process_name`, `parent_process_path`, `parent_cmd`, `parent_script_path` (the script an interpreter parent runs) and `spawned_from_tmp` (the process or its parent runs from a writable temporary directory). The `L7_DETAIL_*` constants in `sessions` name the matching process-behaviour details for consumers that annotate a session's criticality.
- L7 periodically rescans the open files of resolved processes for sensitive files, and keeps sensitive files seen earlier in the session (`open_files::merge_sensitive_open_files`).
- Linux with `ebpf`: sessions are resolved from the eBPF table first and then completed from `/proc` (command line, working directory, executable path, parent, open files), so short-lived processes get full metadata.

### Changed

- `SessionL7.open_files` is now a `Vec<String>` of paths instead of an `Option<u64>` count.
- `FlodbaddCapture::get_sessions`, `get_current_sessions`, `get_blacklisted_sessions`, `get_whitelist_exceptions`, `get_whitelist_conformance` and `get_blacklisted_status` skip the session recomputation when the previous one finished less than 5 seconds ago. Whitelist and blacklist changes reset that cooldown, and the new `FlodbaddCapture::invalidate_update_cooldown()` resets it explicitly.
- `SessionL7.cpu_usage` is now the average CPU usage over the process lifetime (accumulated CPU time over run time, in percent times 100), instead of sysinfo's instantaneous value, which read 0 when processes were refreshed often.
- `AnalysisResult.anomalous_count` and `blacklisted_count` now count all tracked sessions across batches; the new `batch_anomalous_count` and `batch_blacklisted_count` count the current batch.
- The anomaly model encodes a session's process by its prevalence in the training window instead of a hash of its name; criticality details name this feature `ProcessPrevalence` (was `Process`).
- L7 caches (server-port, ephemeral-port, session-to-process) now share a 5-minute expiry.
- Less lock contention: analyzer cache cleanup runs in a background task at a bounded rate, the blacklist and port/vendor vulnerability lookups use plain maps, and long whitelist and blacklist recomputations yield to the Tokio runtime, so they no longer starve other tasks on machines with few cores.
- Data snapshots refreshed.

### Fixed

- L7 resolution no longer holds its map lock across `await` points, which could stall or deadlock callers (seen on Linux).
- Anomaly analyzer: a failed or timed-out retrain keeps the previous model instead of dropping it; cached scores are cleared after a retrain; percentiles set with `SessionAnalyzer::set_percentiles` survive retrains; a session whose re-analysis times out keeps its earlier anomaly classification.

## Before 1.0

### 2026-01-23

- Incremental Fetch: fixed `get_sessions()`, `get_current_sessions()`, `get_blacklisted_sessions()`, and `get_whitelist_exceptions()` to always update the fetch timestamp after returning results. Previously, the timestamp was only updated on full fetches (`incremental=false`), causing the same sessions to be returned repeatedly on incremental fetches. Now sessions are only returned once unless they are modified again, reducing redundant data transfer and memory churn.

### 2026-01-22

- Memory: added `MAX_HISTORY_LENGTH = 1000` cap on TCP history string in `packets.rs` to prevent unbounded memory growth on long-lived high-traffic connections.
- Memory: added bounded DNS caches in `dns.rs` with `DNS_CACHE_MAX_ENTRIES = 50,000` and LRU eviction (oldest 10% evicted when over capacity).
- Memory: added bounded reverse DNS cache in `resolver.rs` with `REVERSE_DNS_CACHE_MAX_ENTRIES = 50,000` and LRU eviction.
- Memory: added `RESOLVER_QUEUE_MAX_SIZE = 10,000` limit on resolver queue in `resolver.rs`.
- Docs: added Memory Management section to `ARCHITECTURE.md` documenting retention policies and bounded data structures.
- Docs: created `GAPS.md` to track known limitations and planned improvements.

### 2025-08-18

- Port vulns: replaced hot-path reads of `VULNS.data` with lock-free `ArcSwap` pointers for `port_vulns`, `http_ports`, and `https_ports`; writer atomically publishes new maps on update; readers bypass the `RwLock` entirely.
- Contention: eliminated "Read lock ... took too long to acquire" warnings during updates under high concurrency.
- Initialization: added `ensure_port_vulns_initialized()` so tests and early helper calls populate the `ArcSwap` pointers deterministically.
- Caches: preserved existing caches but removed dependency on model reads when they miss; helpers now use the lock-free maps for misses.
- Dependency: added `arc-swap = "1.6"` to `flodbadd`.

### 2025-08-18 ([#2](https://github.com/edamametechnologies/flodbadd/pull/2))

- Add a method to create an empty whitelist

### 2025-08-17

Analyzer/Tests overhaul for long-run stability and improved detection quality:

- Analyzer: align threshold computation with classification API; exclude blacklisted/anomalous from training; avoid refreshing `last_modified` unless criticality changes; change downsampling to flow-signature (keep first snapshot); reduce training/threshold recalc to 6h.
- Analyzer: feature scaling tuned — `Bytes` linear, `Duration`/`Packets` linear; lower z-threshold for `SegmentInterarrival` (1.5) to improve beacon sensitivity.
- Tests: added `tests/common.rs` helpers (baseline percentile calibration, score band checks, diagnostics assertions) and expanded diagnostics checks (exfil/scan/dns/beacons).
- Analyzer: increased model dimensionality from 10D → 12D by adding `Segments` and `DstPort` features; updated `FEATURE_DEFS`, sanitization, and scoring to match.
- Docs: updated `ANALYZER.md` to reflect 12D feature vector, per-flow downsampling, and diagnostic details; clarified timing features.
- Tests: calibrated `test_basic_anomaly_detection_debug` thresholds from baseline to remain stable without the heuristic; all anomaly tests passing.

### 2025-08-16

- Capture: enforce single-worker recomputation in `update_sessions_internal` and wait on in-flight updates to complete before returning, ensuring consistent reads for `get_blacklisted_sessions`/`get_sessions` after rule changes.
- Capture: tighten end-of-iteration handling to avoid briefly clearing the in-progress flag between queued passes (removes visibility gap under load).
- IP: harden IPv6 LAN cache initialisation by skipping invalid prefix 0 entries (prevents misclassification of all IPv6 as local on some Windows/container setups).

### 2025-08-15 ([#1](https://github.com/edamametechnologies/flodbadd/pull/1))

- Add Group by IP instead of port when factorizing the whitelist.
- Add port handling in WhitelistEndpoint to improve clarity and support for single values and ranges.
- Add whitelist comparison functionality by adding a method to calculate differences between old and new whitelists.
- Add Changelog.md
- Add support for pull request workflows.
