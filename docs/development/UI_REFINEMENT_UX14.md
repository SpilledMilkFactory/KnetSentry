<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX14 — Automatic personal storage configuration

UX13.1 was accepted on December 1, 2026: 256 PASS, 0 FAIL, 0 SKIPPED,
0 BLOCKED, nine hosted checks and maintainer-reported manual review and merge.
UX14 supersedes its administrator approval workflow for the ordinary desktop-owned
manager. Storage under the desktop user's existing OS identity is a personal
preference, not a separate authorization ceremony.

Choose a raw directory and an indexed directory using the existing native folder
choosers, or type a path and finish editing. Each accepted path is saved immediately
in the private KSP1 record; either field can be saved independently. Erasing a field
removes its saved selection. An invalid replacement is shown in red and does not
silently retain the previous saved selection. A path that was saved but is temporarily
unavailable on restart remains saved. The icons indicate empty (grey), valid (green)
or invalid (red); validation in progress is neutral. There is no periodic expiration,
capacity snapshot, separate Save, Check again, Reset or administrator review draft.
A startup-only validation checks restored locations; navigating between sections
never invalidates them. A real storage failure is reported by the manager, not an
arbitrary time-based icon change. The directory chooser remains native-preferred.

New personal stores use `.knetsentry-raw` and `.knetsentry-index` private directories
inside the selected paths. Existing direct-layout pairs are reopened in place. The
manager opens or initializes the pair under its ordinary non-root UID, with no
approval file, sudo, privileged helper or pre-provisioned audit directory. Its
private audit sessions live under the desktop user's XDG data directory. A running
owned manager gracefully restarts when a committed selection changes; a manually
stopped manager stays stopped until started. A missing selection leaves the manager
lifecycle-only. A refused full pair fails without an alternate evidence location.
There is no automatic migration or deletion of previously stored evidence.

The native store retains exclusive locks, private files, bounded validation,
symlink and alias refusal, filesystem and live mount identity checks, durable
commitments, paired evidence integrity and SQLite publication safeguards. The
ordinary user must have read/write/search access to both selected directories.
Production storage still requires ext4, XFS, Btrfs or F2FS; the broader native
read-only filesystem preview API is retained for diagnostics and qualification,
not exposed as the storage selection workflow. A filesystem at the same configured
path is re-inspected when opened; this is not the previous root-published persistent
pair pinning mechanism. The separately configured legacy manager CLI approval mode
remains available for explicit service deployments, but is not involved in personal
storage. The installed systemd service and monitoring authorization are unchanged.

## Verification

Retain the existing 682 configured CTests and five-execution cumulative cap per
named test/preset. Expect 116 structural verifiers and 257 full acceptance gates.
The native configuration and split-store regressions cover independent saved fields,
private child creation, raw receipt, SQLite publication, reopening and partial-pair
refusal. The rendered fixture checks automatic persistence, stable icon state,
navigation and clearing; the isolated executable fixture removes its legacy approval
before testing ordinary desktop activation, automatic clear/reapply and new personal
store initialization. Test-only privileged network fixtures do not imply a root
requirement for ordinary storage selection. Full target compilation, rendered and
isolated execution, manual review and hosted CI remain required.

Sustainable raw expiration, independent post-expiration querying, automatic live
ingress, detection/alert composition and full network-wide packet acquisition remain
outstanding. UX14 does not claim these are operational or introduce evidence deletion.

## UX14.1 corrective qualification

Maintainer acceptance: 257 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; nine hosted checks
on `7a702a0`, manual review and merge reported. UX15 adds capacity information
without restoring the removed preview workflow.

The initial UX14 host run recorded 252 PASS, 1 FAIL, 2 SKIPPED, 0 BLOCKED.
The isolated desktop-owned storage scenario failed after the UX12 rendered event
timeline passed. The UX14 test incorrectly addressed the raw path as a SectionPage
property alias; it is a named child of StoragePanel. Use the current page's child
lookup, re-resolve after event processing, verify the lifecycle-only restart and
restored query connection, and emit bounded fixed failure-stage diagnostics. The
original fixture suppressed the desktop output, so additional runtime failures
cannot be excluded until the corrected target qualification completes.

The Storage description now explicitly distinguishes active writer support
(ext4, XFS, Btrfs, F2FS) from the retained read-only inspection recognition of
NTFS/NTFS3, NTFS-3G/FUSE block volumes, FAT32, exFAT, NFS/NFS4 and SMB/CIFS/Samba.
Already mounted automount locations remain conditional on filesystem eligibility.
The extra formats require actual writer implementation and qualification; this
correction does not expand the writer allowlist or restore the preview workflow.
The 116 source verifiers, 682 configured CTests, five-execution cap and expected
257 full qualification gates remain unchanged.
