<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX20 — Sustainable local evidence retention

## UX20-A — Verified sealed-generation age assessment (candidate)

UX19 local-drive scope closeout is accepted: the target run completed 286 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED and all 682 distinct CTest/preset executions; installed manager equality and live systemd runtime passed. Maintainer reports all nine hosted checks on `153ffb5`, GUI verification and merge of PR #282. This is inherited evidence, not UX20 qualification.

UX20 targets the qualified local native and direct storage mechanisms only. Network-backed storage remains deferred and refused. The M6.7 single-store retention contract is not the configured multi-volume retention authority: split storage currently requires `StoragePolicy::retention_ms == 0`. Existing generations bind raw heads, projections and cumulative receipt identity; deleting raw files directly would break sealed verification, search and replay. Direct drivers additionally retain native authority references to immutable objects. Neither deleting a directory nor applying the single-store cleanup API is valid reclamation.

### First implementation boundary

`VolumeEventStore::assess_retention_age` is a serialized trusted-owner, read-only assessment of exactly one zero-based generation ordinal. It verifies the current manifest and catalog, refuses active, unconfigured, unsealed, unbound or missing generations, pending publication, queued handoff and known sealed/receipt faults. It opens the requested sealed pair with the existing native/direct binding and verification path, checks the committed raw head, complete projection and seal, and rechecks both locations and the manifest before returning. It does not recover or create missing evidence. The scan is bounded by the existing per-generation record limit; no full-history scan or persistent per-generation allocation is introduced. It does not attest unrelated generations or audit the complete receipt trie.

The trusted caller supplies a single nonzero receiver-clock snapshot in milliseconds within the signed 64-bit storage timestamp range and independent raw and indexed age intervals. Zero disables that role; empty generations never report elapsed ages. A future received timestamp refuses the entire assessment. The youngest record determines each role's age (including nonmonotonic receive times); the elapsed age comparison is inclusive at the threshold, without unsigned cutoff underflow. Source-event times are not used. Results identify the manifest, pair, seal and ordinal and report count, receiver-time range and independent elapsed-age flags. They are observations, not deletion authorization, a durable plan, a hold check or a capacity estimate. No settings, IPC, automatic scheduling, persistent format, policy defaults, or existing writer paths change. Retention remains disabled in production.

### Remaining UX20 implementation sequence

| Increment | Scope and acceptance boundary |
| --- | --- |
| UX20-A | Verified age assessment and negative controls, no deletion. |
| UX20-B | Durable per-role retention state and immutable receipt identity/conflict verification independent of expired raw, including migration and restart. Define holds, protected references and trusted policy/clock authority. |
| UX20-C | Independently verifiable indexed evidence and truthful raw-expired/query states; preserve global IDs, exact retries, detection and historical searches. |
| UX20-D | Crash-safe, bounded, descriptor-relative reclamation of eligible raw and indexed objects (including direct native authority), durable intent/completion, fault injection, no accidental data removal. |
| UX20-E | Manager scheduling, independent role age/capacity controls, pressure/rollover integration, Settings, status/audit and safe defaults. |
| UX20-F | Actual local driver matrix and sustained authenticated operational qualification with pressure, restart, protected evidence, concurrent ingress, and physical endurance tracked separately. |

The sequence is proposed; later increments may be split to preserve narrow review and qualification. No network storage is required. Age alone is insufficient for reclamation: preserve active writes, pending index, protected evidence, deduplication and conflict semantics; refuse uncertain state and do not infer expiry from missing objects. A subsequent design must bound persistent metadata and explicitly distinguish unavailable/corrupt data from authorized expiry. No retention success or threat closure is asserted by UX20-A.

### Verification

Extend `knetsentry_split_storage_contract` with nonmonotonic receiver times, independent age boundaries, disabled age, empty/active/invalid ordinal, future clock and underflow controls, absent raw refusal, queued handoff, unchanged search/receipt behavior and restart. Extend the existing native filesystem matrix (seed, detached refusal and remount) and configured direct-volume fixture (including actual direct-driver runs) with age assessment and missing/substitute-media refusal. Inherited local and network-refusal regressions remain mandatory. The runner requires both new markers from each full preset, using same-run evidence without an additional CTest. The additional structural verifier yields 130 verifiers and 287 full acceptance gates (288 with optional synthetic GUI), 682 CTest/preset executions, maximum one per named test/preset. Target Ubuntu 26.04 acceptance and hosted checks are required; no new GUI behavior or physical test is introduced.

Security mapping: TB-07, TH-033/034/035, TV-25/26/30, KS-NET-041 (existing requirements unchanged). No new network or privilege boundary. No raw evidence is logged or exported by this API. The actual deletion, hold and sustainable operation threats remain open.
