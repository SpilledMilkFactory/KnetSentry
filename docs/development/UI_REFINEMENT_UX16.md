<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX16 — Numbered storage pools and primary preferences

UX15 was accepted with 258 PASS and no failed, skipped or blocked gates.
UX16 adds independent numbered raw and indexed directory pools, a single shared
editor per role, selectable wrapped icons, and a persisted preferred primary per role.
Slot 0 is the default, and the legacy KSP1 configuration maps to slot 0. The
private `locations.v1` file can also contain KSP2: a count and that many paths
for each role followed by two zero-based primary indices. Empty paths are
permitted; nonzero preferred slots must be configured. Clearing a preferred
slot resets the preference to 0. Configuration is atomically replaced. Bounds
are 128 slots per role and bounded absolute paths, with duplicate/nested paths
refused across both pools. This is a resource bound, not a claim that 128
volumes have been endurance-qualified.

The preferred-primary checkbox is not an active writer selector. Selecting or
adding an icon never changes the manager's slot-0 configuration. The existing
single-pair manager is unchanged. Existing slot-0 editing behavior is retained.
Additional locations do not create evidence stores or capture evidence. No
success notification about switching is generated. This limitation is visible
in Settings.

Capacity samples are associated with the slot and selection generation, use the
existing bounded asynchronous worker, and sample configured locations serially.
Selected slots are prioritized at cycle start. The refresh interval is a delay
between cycles, not a guaranteed per-slot latency for large pools. The existing
MB/GB format and thresholds are preserved. Low, critical, full, unavailable,
and recovery transitions enter the existing opt-in eight-entry session history;
no paths or evidence are included. Existing filesystem writer eligibility is
unchanged. Storage preferences and icon states do not expire.

## Remaining operational rollover requirements

The intended operational primary is unique for each evidence type. Following a
full primary, search subsequent configured slots in ascending order, wrapping
from the final slot to 0 and skipping unavailable/full/incompatible destinations
and those on the same exhausted filesystem. A manual primary selection should
request the same handoff as automatic rollover. Confirm active primary only
when the manager durably commits the handoff. Distinguish pending, completed,
failed and exhausted-pool states in the user interface and notification history.

A lossless handoff requires a manager-owned volume manifest, globally unique
receipt/evidence identities, independent raw and index volume addressing,
durable rotation intent and completion, draining or replaying in-flight writes,
exact retry protection across volumes, crash recovery, and cross-volume queries
of previous evidence. The current paired store cannot accomplish this merely by
restarting at another path. Never redirect acknowledged evidence, erase prior
volumes or claim success before durable publication. If all locations are full,
refuse new admission with existing backpressure and explicit status. No automatic
rollover, raw deletion or cross-volume investigation is implemented in this candidate.

## Qualification

Extend the existing native and rendered storage tests, require the dedicated
UX16 source verifier, preserve the five-execution cap and all inherited native
and operational tests. Positive native preference tests do not establish live
rollover. Ubuntu desktop rendering, multi-slot capacity updates, physical
filesystem qualification and hosted checks remain required. Future rollover
must exercise independent raw/index switches, exact retry after handoff,
interrupted writes, restart, missing old media, wraparound, no spare capacity,
and historical queries across volumes before acceptance of that functionality.

## UX16.1 corrective qualification

Initial target acceptance on 2026-12-01 UTC completed with 10 PASS, 1 FAIL,
2 SKIPPED and 0 BLOCKED (7m59s). Analysis and sanitizer compilation and CTest
suites passed; the Analysis suite produced both UX16 markers. Clazy then
rejected the rendered test's range loop over the temporary `QList` returned
by `QQuickItem::childItems()` (`clazy-range-loop-detach`, treated as an error).
The remaining qualification was not executed.

UX16.1 retains a const local copy of the child list and uses const iteration.
The visual traversal, all test assertions and runtime storage behavior are
unchanged. The existing UX16 structural verifier also checks the corrected
iteration form and rejects the original direct range loop during preflight.
No warning suppression or change to compiler policy is introduced.
Repeat the full 259-gate local qualification and nine hosted checks on the
combined revision. UX16-A/B/C remain the scope; operational handoff, rollover
and cross-volume investigation (UX16-D/E/F/G) remain outstanding.

## UX16.2 corrective qualification

The UX16.1 target run on 2026-12-01 UTC completed with 14 PASS, 1 FAIL,
1 SKIPPED and 0 BLOCKED (11m20s). Analysis, sanitizer and Clazy builds and
CTest suites passed, followed by the Release build. Strict QML analysis
reported duplicate `row` and `glyph` identifiers in StoragePanel.qml.
The remaining qualification was not executed.

UX16.2 uses `rawRow`, `rawGlyph`, `indexRow` and `indexGlyph` and updates
all corresponding delegate bindings. The inherited tooltip contract checks
both role-specific hover/focus bindings. The UX16 preflight checks unique
ID declarations in this component. This targeted source guard supplements,
not replaces, the mandatory strict QML diagnostic gate. Object names,
layout, storage configuration, notification behavior and writer scope are
unchanged. Repeat the full 259-gate acceptance and nine hosted checks.
Operational handoff and rollover remain outside UX16-A/B/C.

## Acceptance

Final UX16.2 qualification on 2026-12-01 UTC passed all 259 local gates
(25m55s), with no failures, skips or blocked checks. All nine hosted checks
passed on `92d2452` and the maintainer reviewed the rendered storage controls.
UX16-A/B/C are accepted within scope. UX17 follows as presentation polish;
UX16-D/E/F/G remain outstanding.
