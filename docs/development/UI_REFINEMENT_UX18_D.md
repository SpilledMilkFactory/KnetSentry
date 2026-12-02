<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX18-D — Linked publication recovery and queued primary handoff (scoped candidate)

UX18-C maintainer acceptance: 266 local gates, zero failures, skips or blocked checks; 30m53s, nine hosted checks on `a81dbe9`, and manual review/merge reported.

## Linked publication recovery

An existing `head.pending` is recoverable only if the committed head and entire raw record sequence validate and the candidate is exactly the canonical one-record extension. An existing `projection.sqlite3.pending` must pass normal schema, pair, integrity and raw evidence correspondence checks and preserve every committed projection ID while adding exactly one ID. Unexpected names and non-extending candidates are refused, not deleted. The candidate file and directory are synchronized using the validated location, and publication is completed by rename without allocating another image. Existing file ownership, mode, mount identity, record bounds and exclusive lock requirements apply. Queries do not finalize pending files; startup and the serialized storage owner's recovery/capacity and index paths can complete verified work. When a raw record is already present but the head has not been linked, recovery may consume the ordinary reserved capacity to finish that commitment. No new raw record can use that exception. A completely exhausted device that cannot allocate the head or publish a rename may still require capacity restoration. No false durable receipt is emitted.

The indexing scheduler may make one verified retry of the same global event ID following uncertain I/O. It must first revalidate/recover storage; it never redirects an uncertain raw receipt to another generation. Exact durable index retries are valid. Ambiguous manifest state remains fail-closed. Startup/capacity recovery does not constitute a separately journaled durable indexing event for every recovered row.

## Session-local deferred primary selection

The serialized local manager retains one pending rotation request when unresolved projections prevent a raw-only or combined switch. A later authorized request supersedes it; the preserved role is resolved again at execution, not from a stale snapshot. The normal scheduler attempts completion after the backlog drains and records the existing typed rotation success only after committed activation. VOLUMES can now report PENDING or REFUSED with the actual committed slots. A refused result is not a successful switch. The desktop uses these verified replies and does not optimistically check the new Primary. The queue is session-local and deliberately not replayed after a manager restart; continuous ingestion or persistent unavailable storage can prevent the backlog from draining. The committed manifest remains authoritative across restarts.

## Qualification

The inherited native test adds a test-only linker wrapper around renameat, exercising actual linked pending head and projection files, live and restart recovery, exact receipt retry, non-extending candidate refusal, and continued indexing. The old write wrapper remains. A test-only fstatvfs wrapper constrains reported available blocks to one and verifies that an existing head can use the reserve while new raw admission remains refused. Focused optimized strict GCC 14 and Clang ASan/UBSan native runs passed under a non-root identity. Strict GCC syntax checks of changed native service translation units and decoder test passed. The existing parser regression now verifies PENDING/REFUSED status replies. The new executable fixture seeds six raw records and tests a queued raw request, superseding combined request, authoritative slot state, historical queries and one completed rotation audit. The private mount fixture creates two new 32 MiB ext4 images under a private mount namespace, never formats a physical device, drops privileges for the native regression, injects ENOSPC at the test write boundary, verifies actual distinct device identity, same-device skipping, positive raw and indexed rollover, historical retry/query and restart, and unmounts before cleanup. It requires util-linux and e2fsprogs on the qualification host. The full target matrix, actual manager fixture and distinct-device fixture have not run here; the implementation container lacks the target stack and mount namespace permission. No production fault switches are introduced.

Retain 682 configured CTests and the five-execution cap; expect 124 structural verifiers and 269 full automated gates. Physical full-drive and removable media qualification remain tracked separately.

## Remaining mandatory UX18 work

This increment does not complete UX18. Actual authenticated ingress during live handoff, ordinary desktop ingress composition, persistent raw-head exhaustion when even the reserve cannot be used, complete initial-establishment recovery, direct-layout rotation, startup with unavailable unused paths, starvation-resistant and restart-durable pending handoff, positive true capacity-pressure qualification, and a lossless rollover event journal remain open. Current desktop notifications still observe committed slot changes by polling. UX19 filesystem eligibility expansion and UX20 sustainable retention remain separate. No evidence migration or automatic deletion is introduced.

## Maintainer acceptance and continuation

UX18-D accepted and merged: 269 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 26m56s; nine hosted checks on `aa30487`. See [UX18-E](UI_REFINEMENT_UX18_E.md) for subsequent durable handoff and recovery changes; earlier limitations above describe UX18-D.
