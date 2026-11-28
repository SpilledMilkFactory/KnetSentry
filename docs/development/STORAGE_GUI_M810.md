<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# M8.10 — Storage location selection and health management GUI

Issue #149; bounded desktop preview and administrator-review draft candidate.
M6.10 is a native split-store foundation, not an operational manager storage
configuration API. This increment does not introduce privileged activation,
manager-authorized change submission or migration.

## Settings workflow

Open Settings (Ctrl+7), then Storage locations — desktop preview. Explicitly
refresh visible local mounts, choose a mount or enter an absolute directory,
and browse immediate child directories. Select the browsed path independently
for raw evidence and indexed evidence, or type each candidate directly. The
root mount can be browsed but cannot be selected as a storage directory.
Only ext4, XFS, Btrfs and F2FS are eligible for desktop preview; these match the
shared production filesystem-class policy in [M6.10](SPLIT_STORAGE_M610.md).
Overlay, network filesystems, tmpfs and automounts are not eligible. This is
mounted filesystem metadata, not a physical-drive inventory or SMART health.
Unmounted drives are not enumerated or mounted.

Inspect each candidate explicitly for total and available bytes, a read-only
mount flag, whether the directory is mode 0700 and owned by the desktop UID,
free-inode availability and a 1 MiB reserve hint. The available-byte snapshot
is not a reservation; the manager's actual permissions, mount namespace,
quota, selected locations, integrity and health remain unavailable. No claim
of storage suitability or approved mount identity follows from the preview.
Snapshots expire independently after 30 seconds; editing a path invalidates
its preview and the request draft. No polling is performed. Clearing or leaving
Settings drops choices, previews and drafts and cancels pending inspection.

Prepare an **unsubmitted** administrator-review draft to display the two
independent candidate paths. Equal and lexically nested directories, relative
paths, traversal, control characters and overlong paths are refused. For safe
plain-text selection the GUI preview also excludes angle brackets and ampersands
and non-ASCII paths; this is a narrower preview subset, not a new native
storage policy. Drafting is deliberately possible for a syntactically valid
path inaccessible to the desktop UID, because service-owned storage must not
be made desktop-readable merely to request review. A draft is not a validated
pair, may still refer to an alias or an unsupported volume, and is never
submitted, persisted, copied automatically or used as a command. The analyst
may manually communicate the draft to an authorized administrator through a
trusted private channel. No actual location change or service authorization
is available yet. Keep issue #149 open for that missing functionality.

## Isolation and bounds

The GUI launches only its own fixed read-only worker executable mode via
QProcess with a three-second deadline; one operation at a time. Private paths
are transferred over stdin, not process arguments, diagnostics or external
notifications. The worker refuses UID 0. The worker reads at most 1 MiB of
mountinfo (4096 mount records), exposes at most 64 choices and scans at most
4096 immediate directory entries. Unknown entry types, symlinks and nested
mount points are not offered as child choices. Excessive inventories refuse
rather than silently truncate. The GUI bounds worker output and discards
canceled results. The model stays busy until the worker terminal callback
has drained output and published or discarded the response, including after
cancellation. Process state alone is not a completion signal. A kernel I/O stall can delay child termination; no further
operation is allowed while the child is active. There is no shell, network
connection, mount action, privilege elevation, file creation or evidence
access. Known unsupported mount ancestors are refused before probing;
filesystem/mount changes during resolution may cause failure or delayed I/O,
not evidence writes. This preview is not the M6.10 unique-mount approval
or a race-proof sandbox for arbitrary filesystem reads.

The worker resolves the selected mount using mountinfo and checks the actual
ordinary statx mount ID and filesystem magic on opened descriptors. It uses
openat2 without symlinks or magic links and forbids relative crossings from
the selected mount root. It rechecks mount selection and directory identity
before returning metadata. It never opens evidence files, instantiates the
split writer or grants authority. Existing M6.10 unique mount ID, boot ID,
private service ownership, descriptor-relative writes, locking, raw-first
commitment, reserve, durability and failure rules remain unchanged; only the
production filesystem-class allowlist is shared.

## Qualification

`knetsentry_storage_preview_contract` is a native parser and policy regression
in all five desktop-enabled presets. `knetsentry_gui_storage_preview_runtime`
uses a disposable ordinary-user fixture and actual offscreen rendered controls
in the four non-sanitized desktop presets. It tests actual eligible capacity
where available, or fail-closed unsupported filesystem behavior (not a positive
capacity pass), bounded browsing, independent candidate inspection, refusal of
symlinks/traversal/missing paths, overlap refusal, draft creation/invalidation,
explicit clear, navigation and canceled-result clearing, and no changes to
fixture storage or workspace preferences. Both native candidates are checked
independently, and rendered raw/index requests are alternated to verify that
one role does not overwrite the other. A new inspection after cancellation
must work without stale results. The local runner repeats the rendered
integration three times early. The prior M8.9 performance and all other gates
remain mandatory. Expected: 597 configured CTests, 81 structural verifiers,
182 consolidated gates with GUI review (181 without). Actual Qt compilation,
strict QML analysis, target tests and human visual qualification remain required.

### Initial qualification and corrective follow-up

The initial Ubuntu 26.04 Analysis build completed with zero unexpected
compiler diagnostics. 92 of 93 configured CTests passed, including the native
preview contract, M6.10 split-storage and M8.9 GUI performance integration.
Native eligible-filesystem capacity inspection passed, but the rendered
fixture failed at `index-preview`. The report ended with four passed gates,
one failed gate and one skipped remaining-qualification gate. The original
composite assertion does not establish the exact failing internal condition.

The correction removes the process-state/result-publication readiness gap,
keeps canceled workers busy until terminal handling, waits for actual model
completion, checks both native candidates independently and separates field,
control, submission, completion and preview assertions. Fixed diagnostic
outcome codes identify transport, validation and cancellation states without
including paths or raw worker output. No retry, timeout extension, filesystem
policy change or new authority is introduced. Target Qt execution of the
corrected revision remains required.

For visual review the local runner prints two empty disposable candidate
directories and checks that they remain empty. Use those paths; do not modify
ordinary mounted locations. Verify the Settings controls and readable
capacity hints, two independent candidate inputs, draft label, clearing and
keyboard focus under light/dark appearance. Do not select or modify actual
security evidence. Actual operational storage health, service-authorized
preflight/change submission, stable cross-boot approval, production relocation,
capacity forecasting and SMART/device diagnostics remain outstanding.
