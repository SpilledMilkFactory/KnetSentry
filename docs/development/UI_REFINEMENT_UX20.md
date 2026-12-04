<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX20 — Sustainable local evidence retention

## UX20-A — Verified sealed-generation age assessment (accepted)

UX19 local-drive scope closeout is accepted: the target run completed 286 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED and all 682 distinct CTest/preset executions; installed manager equality and live systemd runtime passed. Maintainer reports all nine hosted checks on `153ffb5`, GUI verification and merge of PR #282. This is inherited evidence, not UX20 qualification.

UX20 targets the qualified local native and direct storage mechanisms only. Network-backed storage remains deferred and refused. The M6.7 single-store retention contract is not the configured multi-volume retention authority: split storage currently requires `StoragePolicy::retention_ms == 0`. Existing generations bind raw heads, projections and cumulative receipt identity; deleting raw files directly would break sealed verification, search and replay. Direct drivers additionally retain native authority references to immutable objects. Neither deleting a directory nor applying the single-store cleanup API is valid reclamation.

### First implementation boundary

`VolumeEventStore::assess_retention_age` is a serialized trusted-owner, read-only assessment of exactly one zero-based generation ordinal. It verifies the current manifest and catalog, refuses active, unconfigured, unsealed, unbound or missing generations, pending publication, queued handoff and known sealed/receipt faults. It opens the requested sealed pair with the existing native/direct binding and verification path, checks the committed raw head, complete projection and seal, and rechecks both locations and the manifest before returning. It does not recover or create missing evidence. The scan is bounded by the existing per-generation record limit; no full-history scan or persistent per-generation allocation is introduced. It does not attest unrelated generations or audit the complete receipt trie.

The trusted caller supplies a single nonzero receiver-clock snapshot in milliseconds within the signed 64-bit storage timestamp range and independent raw and indexed age intervals. Zero disables that role; empty generations never report elapsed ages. A future received timestamp refuses the entire assessment. The youngest record determines each role's age (including nonmonotonic receive times); the elapsed age comparison is inclusive at the threshold, without unsigned cutoff underflow. Source-event times are not used. Results identify the manifest, pair, seal and ordinal and report count, receiver-time range and independent elapsed-age flags. They are observations, not deletion authorization, a durable plan, a hold check or a capacity estimate. No settings, IPC, automatic scheduling, persistent format, policy defaults, or existing writer paths change. Retention remains disabled in production.

### Remaining UX20 implementation sequence

| Increment | Scope and acceptance boundary |
| --- | --- |
| UX20-A | Verified age assessment and negative controls, no deletion. |
| UX20-B.1 | Catalog-bound receipt content commitments for newly sealed generations, with V1 read and interrupted-publication compatibility. Read-only comparison only. |
| UX20-B.2+ | Verified backfill of existing V1 receipt commitments; durable per-role retention state, holds, protected references and trusted policy/clock authority. |
| UX20-C | Independently verifiable indexed evidence and truthful raw-expired/query states; preserve global IDs, exact retries, detection and historical searches. |
| UX20-D | Crash-safe, bounded, descriptor-relative reclamation of eligible raw and indexed objects (including direct native authority), durable intent/completion, fault injection, no accidental data removal. |
| UX20-E | Manager scheduling, independent role age/capacity controls, pressure/rollover integration, Settings, status/audit and safe defaults. |
| UX20-F | Actual local driver matrix and sustained authenticated operational qualification with pressure, restart, protected evidence, concurrent ingress, and physical endurance tracked separately. |

The sequence is proposed; later increments may be split to preserve narrow review and qualification. No network storage is required. Age alone is insufficient for reclamation: preserve active writes, pending index, protected evidence, deduplication and conflict semantics; refuse uncertain state and do not infer expiry from missing objects. A subsequent design must bound persistent metadata and explicitly distinguish unavailable/corrupt data from authorized expiry. No retention success or threat closure is asserted by UX20-A.

### Verification

Extend `knetsentry_split_storage_contract` with nonmonotonic receiver times, independent age boundaries, disabled age, empty/active/invalid ordinal, future clock and underflow controls, absent raw refusal, queued handoff, unchanged search/receipt behavior and restart. Extend the existing native filesystem matrix (seed, detached refusal and remount) and configured direct-volume fixture (including actual direct-driver runs) with age assessment and missing/substitute-media refusal. Inherited local and network-refusal regressions remain mandatory. The runner requires both new markers from each full preset, using same-run evidence without an additional CTest. The additional structural verifier yields 130 verifiers and 287 full acceptance gates (288 with optional synthetic GUI), 682 CTest/preset executions, maximum one per named test/preset. Target Ubuntu 26.04 acceptance and hosted checks were required; no new GUI behavior or physical test was introduced.

Security mapping: TB-07, TH-033/034/035, TV-25/26/30, KS-NET-041 (existing requirements unchanged). No new network or privilege boundary. No raw evidence is logged or exported by this API. The actual deletion, hold and sustainable operation threats remain open.

## UX20-B.1 — Durable sealed receipt content commitments (candidate)

UX20-A target acceptance completed at 2026-12-04T03:06:27Z: 287 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 682 distinct CTest/preset executions, installed manager refresh/equality and live systemd passed. Maintainer reports all nine hosted checks on `2077320`, GUI review and merge. These are inherited results, not qualification of this candidate.

The existing compressed receipt trie indexes SHA-256 of the endpoint identity and cursor, mapping to a globally assigned event ID. Exact retry versus conflict still requires the raw pair. UX20-B.1 introduces `KNETSENTRY-RECEIPT-NODE-2` **leaf** encoding with a domain-separated SHA-256 commitment over length-framed complete binding, unit, numeric journal mode and canonical row. Receiver time is deliberately omitted (existing retry equivalence ignores it); source timestamps inside the row remain covered. Branches and original V1 leaf encodings are unchanged. No plaintext row, unit or binding is persisted in the trie; digests remain sensitive correlation metadata and are not an anonymization guarantee.

Newly sealed configured generations and previously unsealed generations migrated by the existing seal/receipt migration derive commitments only from verified raw records and the complete verified index. The cumulative root remains bound to the generation catalog and committed manifest. Publication uses the existing immutable object and linked manifest protocol. Old committed V1 leaves remain readable; mixed trees are valid. During interrupted publication recovery, derive the expected encoding from the candidate leaf shape but rederive content commitments from verified raw, check global IDs and compare the reconstructed entire root/count before accepting the pending manifest. Older binaries cannot read V2 leaves; do not downgrade a store after publishing them. Backfill of existing committed V1 leaves is a separate increment, not a silent rewrite.

`inspect_sealed_receipt` is a bounded, read-only **comparison** of a supplied valid input against the committed sealed prefix, not an ingestion interface. It returns original global ID and match flag for V2, no value for invalid, absent, unsupported V1 or unavailable/uncertain authority. NotFound refers solely to sealed prefix, never to active evidence. It refuses known sealed/receipt faults, handoff or pending manifest and validates content-addressed trie nodes along the lookup path. It can compare without reading the underlying raw/index pair if the owner is otherwise eligible; this does not assert media availability, authorize expiry or prove the entire history. Missing media is not expiration. Production append/ACK, search and recovery still require their existing raw evidence checks; the proof has no durability flag and is not wired into admission or IPC. No change to retention defaults or evidence deletion.

Verification extends existing split-storage runtime cases: independent comparison with raw temporarily absent, receiver-time variation, content and binding conflicts, invalid input, known fault/handoff, missing referenced leaf, restart, exact predecessor V1 pending manifest recovery and mixed V1/V2 leaves. Existing direct-volume and actual native driver fixtures check V2 proof; no duplicate CTest executions. Full runner inventory remains 287 gates (288 with optional synthetic GUI), 130 structural verifiers, 682 distinct test/preset executions, maximum one execution each. TB-07, TH-033/034/035, TV-25/26/30 and KS-NET-041 remain applicable; no new privilege or monitoring authorization, no threat closure. Protected references, durable expiry states, backfill and raw-independent indexed integrity remain unimplemented; production retention is disabled.
