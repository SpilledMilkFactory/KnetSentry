<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX18-C — Pending projection relocation and write exhaustion (accepted within scope)

Maintainer acceptance (2026-12-02 UTC): 266 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 30m53s; nine hosted checks on `a81dbe9`; manual review and merge reported. The remaining objectives continue in [UX18-D](UI_REFINEMENT_UX18_D.md).

UX18-B was accepted on 2026-12-02 UTC: 265 local gates, zero failures, skips or blocked checks; 26m49s, nine hosted checks on `a8eb166`, and maintainer-reported GUI review and merge.

## Implementation

A configured active volume generation with pending records supports an index-only change. The manager reads and verifies the previous projection and committed raw evidence, builds a complete projection in a new private child directory, validates all rows with the normal projection verifier, and synchronizes the replacement file and directory. The raw path, pair, generation ordinal and global IDs do not change. The previous index image remains intact. Manifest replacement is authoritative; an uncertain publication poisons the current owner. On restart a pending manifest may represent either a verified generation extension or a verified active index replacement. The latter requires unchanged history, raw identity and pair, a different configured index slot, an old projection with pending work, and a complete verified replacement. Ambiguous or corrupt state is refused. No automated deletion is introduced.

Native index publication capacity failure can trigger circular selection of a distinct eligible device and the same projection relocation operation. The manager pending-index scheduler allows this path and records a successful change after verification; capacity refusal without a durable index result retains the backlog and throttles retries to five seconds. Ingress compares the complete active entry rather than only its pair identity. Existing desktop status polling observes committed slot changes; no new GUI layout or notification journal is introduced.

Pre-publication ENOSPC/EDQUOT from temporary creation, write, file sync or link failure is classified as capacity pressure. Once publication succeeds, uncertain rename/directory-sync failures are not treated as safe overflow retry signals. Following an append capacity error the original receipt is probed first. A recovered original receipt is acknowledged only through normal durable retry handling. Only proven absence permits selection of a different device. A raw head that cannot be recovered remains unavailable, not silently duplicated on a new volume.

## Qualification

Extend the existing split-storage native CTest using a test-only linker wrapper around `write` (no production fault switch). Inject ENOSPC for an index write, candidate rebuild, raw record and raw head. Verify same-device refusal, unchanged old image/manifest on failure, independent index relocation, stable identities, exact retry, corruption refusal, recovery of a prepared manifest, and subsequent admission/indexing. The separate physical tests remain in the private maintainer ledger. The existing 682 configured CTests and cumulative five-execution cap are retained. Expect 123 structural verifiers and 266 full automated gates.

Focused strict GCC 14 and Clang ASan/UBSan executions passed under a non-root identity. Changed manager IPC and ingress translation units passed strict GCC syntax checks. Complete target-host builds, actual manager scheduler behavior and positive distinct-device capacity rollover remain pending.

## Remaining mandatory UX18 work

The candidate does not establish complete UX18 acceptance. Actual authenticated ingress during handoff, positive automatic capacity-driven relocation across separate devices (including an automatable isolated fixture), raw head recovery when the original device stays exhausted, post-link index/head pending recovery, automatic completion of raw-only or combined manual requests with unresolved projections, direct-layout rotation, interrupted initial establishment, startup with unavailable unused paths and lossless rollover event history remain open. Old relocated projection images and unpublished child directories remain on disk; their safe cleanup/retention is not implemented. The current volume manifest is corruption-checked, not authenticated anti-rollback storage. Physical full-drive, reboot and removable-media trials supplement automated tests and are not substituted for unfinished implementation. UX19 filesystem eligibility expansion and UX20 sustainable evidence retention remain separate.
