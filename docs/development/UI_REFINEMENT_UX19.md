<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX19 — Expanded operational filesystem compatibility

Status: initial native compatibility and corrective increments accepted; UX19.1 kernel NTFS3 development candidate. NTFS-3G and legacy kernel NTFS operational support remain outstanding. UX18 accepted/merged on maintainer confirmation of 276 automated gates, nine hosted checks on `fc32a16` and GUI review. Existing history-dependent strict checks and physical qualification obligations remain. See [UX18-H](UI_REFINEMENT_UX18_H.md).

## Scope and finite roadmap

| Packet | Scope |
| --- | --- |
| UX19 initial | Existing native ext4/XFS/Btrfs/F2FS backend qualification and mounted native automount inspection |
| UX19.1 | NTFS3, NTFS-3G and applicable FUSE block volumes: secure compatible publication and ownership backend |
| UX19.2 | FAT32/exFAT: secure alternate storage design for missing POSIX primitives |
| UX19.3 | NFS/NFS4 and SMB/CIFS/Samba: durability, locking, reconnect and final compatibility matrix |

The initial increment retained the original native allowlist; the subsequent UX19.1 candidate extends it only for kernel NTFS3 as described below. No additional filesystem is eligible for evidence writes merely because its name or magic is recognized. Generic FUSE, unresolved autofs, tmpfs and overlay are not production destinations. Future packets must preserve existing integrity, private access, publication and receipt semantics or explicitly refuse incompatible configurations. A filesystem driver and its mount options matter; no guarantee covers all versions/options or arbitrary network servers. UX20 retention and reclamation are separate.

## Mounted native automount inspection

Mountinfo parsing now retains and validates numeric parent mount IDs and rejects duplicate mount IDs. Selection accepts an already-mounted native descendant beneath an autofs ancestor only if its mount ancestry includes that trigger. Exactly two same-path entries may be accepted when one is an autofs trigger and the other is its direct native child. Other ambiguous overmounts, remote ancestors, unresolved triggers and inconsistent ancestry are refused. Existing descriptor-based mount ID/magic validation, symlink refusal, no-cross-mount descent and revalidation are retained. No automount activation, privilege escalation, new mount operation or network connection is deliberately initiated by the preview worker. Kernel mount changes between metadata observation and open remain a race; descriptor revalidation refuses a substituted destination, not a guarantee that a racing automount can never be triggered by the OS. The regression uses synthetic mount tables, not a running autofs daemon.

## Native inode accounting

Btrfs dynamically allocates inode metadata rather than reporting a fixed inode inventory. The shared capacity predicate treats all-zero inode totals/free/available on verified Btrfs as unspecified, not as proof of free inodes. Known exhausted fixed inode inventories and other filesystem types with no available inodes remain refused. Byte capacity, actual allocation and publication errors, filesystem identity, permissions, exclusive ownership, raw emergency reserve, fsync and evidence verification remain mandatory. The preview's inode indicator means no reported inode-capacity obstruction, not a guarantee of allocation success. No durability policy or persistent encoding changes.

## Actual native filesystem matrix

The administrator-only fixture requires `e2fsprogs`, `xfsprogs`, `btrfs-progs`, and `f2fs-tools`. They are local test prerequisites, not application dependencies. It creates a private mount namespace with private propagation, exclusively creates root-owned regular-file images and formats only those files (never physical block devices). It uses a 64 MiB ext4 control, and a candidate ext4 (64 MiB), XFS (512 MiB), Btrfs (512 MiB), or F2FS (256 MiB) in each independent case. Root provisions private ordinary-user storage directories; the unchanged production native owner is invoked by the test executable as the ordinary sudo caller. Each case checks real distinct device/mount identity and filesystem magic, durable raw admission, verified indexed image publication, exact retry, independent raw and indexed handoffs, unmount of the original historical filesystem, degraded restart with complete-history and ACK refusal, no underlying mountpoint modifications, remount of the original image, historical global identity/retry continuity, and return handoff. Temporary mounts, loop devices and images are cleaned up only after successful detachment. All four cases are mandatory, not silently skipped. This qualifies the native storage backend, not a new per-filesystem production-agent workload. The inherited manager and concurrent ingress fixtures remain mandatory.

No automatic mounting or formatting behavior is added to KnetSentry. A disposable clean unmount/remount is not sudden physical removal, power failure or full hardware endurance qualification. CoW, metadata exhaustion, server behavior and real hardware constraints require their applicable qualification; the emergency extent is not a universal guarantee under all allocation failures.

## Acceptance

Existing native preview and split-storage CTests must report the UX19 topology and inode markers. The full runner requires 129 structural verifiers, 682 configured CTests, 279 gates (including the read-only tool prerequisite gate and four-filesystem matrix) and the cumulative single-execution development cap per named test/preset (superseding the initial five-execution cap). The complete target matrix is required; inability to create privileged namespaces or absence of a driver is not a PASS. Earlier UX18 fixtures and security checks remain unchanged. Actual external/network media support remains explicitly outstanding under UX19.1–UX19.3; no unfinished software work is a physical-testing deferral.


## UX19 initial corrective qualification

The initial target run (2026-12-02 UTC, 38m07s) completed all seven builds and CTest configurations, then failed the M2.7 parser-only gate: unrelated installed `xfs_scrub_all.service` and `system-xfs_scrub.slice` emitted removed `CPUAccounting=` diagnostics. Summary: 260 PASS, 1 FAIL, 6 SKIPPED, 0 BLOCKED. The actual native filesystem matrix was not reached; no filesystem interoperability result is inferred. The corrective parser sets an exact private `SYSTEMD_UNIT_PATH` containing the real source unit with only its executable substituted and minimal synthetic default-dependency units. It requires exit zero and empty diagnostics, and verifies the actual parser detects an intentionally unknown first-party directive. No host unit is changed or warning filtered. This is syntax qualification, not installed dependency-graph or confinement qualification; real installed manager equality and systemd runtime remain mandatory.

The private runner moves the parser gate before compilation and limits each named CTest to exactly one execution per preset in a successful development run. Overlapping gates validate selected same-run evidence; failed attempts are never retried. A final inventory checks the 682 executions in a full run. The seven presets, 129 source verifiers, 279 success gates, privileged fixtures and all in-test scenarios remain. The prior log recorded 1,002 CTest passes including 320 repeated executions accounting for 830.83 seconds of reported test duration; the corrected target run subsequently completed in 27m10s. Targeted repetition is performed separately when a nondeterministic result is reported. Selected extended repetition/endurance tests return at final release qualification. No runtime storage or GUI code changes in this correction.

## UX19.1 — kernel NTFS3 candidate

Initial UX19 accepted: 279 PASS / 0 FAIL / 0 SKIPPED / 0 BLOCKED in 27m10s; all four actual native filesystem cases, isolated parser, final 682-test single-execution inventory, installed runtime, nine hosted checks and maintainer GUI review/merge.

The kernel NTFS3 magic `0x7366746e` is independently recognized. No generic FUSE, legacy NTFS, FAT or network writer eligibility is added. The manager uses the existing private owner, mount/directory identity, capacity, exclusive lock and manifest protocols. On NTFS3 only, a reserved `.knetsentry-stage` file is created descriptor-relative with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600. Data or a physically allocated reserve is prepared and synchronized, and the verified inode is renamed without replacement via `renameat2(RENAME_NOREPLACE)` to the new authoritative or `.pending` name. The target identity is rechecked and the directory synchronized; linked replacements use the existing pending recovery protocol. No fallback after a potentially committed rename. A valid reserved stage is not evidence and is never exposed in queries; it can be discarded only under the verified exclusive owner before a new publication. Symlink, hardlink, non-private or substituted stages fail closed. Existing native anonymous-inode path stays unchanged. No persistent manifest format changes.

The new regression uses test-only `fstatfs` injection to exercise the actual named-publication path on development storage: no false ACK on prepublication ENOSPC, orphan stage not exposed, linked head interruption and original retry, symlink/hardlink refusal. This is not actual NTFS3 qualification. The actual matrix adds a separate NTFS3 image (`mkfs.ntfs`, private mount namespace, `uid/gid`, `fmask=0177,dmask=0077`, `nodev,nosuid,noexec`, no force/hibernation override). Run `scripts/check_ux19_native_filesystems.py --ntfs3 --binary ...` as the explicitly authorized ordinary sudo caller. Its kernel mount, allocation, fsync, permission, raw/index rollover, detached-history refusal and remount tests must succeed. The test-only tool is supplied by `ntfs-3g`; it does not imply FUSE writer support. Production use remains subject to actual target qualification; use only disposable data until then. Mount-level permissions depend on the actual OS configuration; do not use `noacsrules`, world-accessible mounts, or forced dirty-volume mounts. NTFS3 volume serial/inode binding is not cryptographic hardware identity.

Legacy NTFS and NTFS-3G/FUSE remain inspection-only: generic FUSE magic is not a verified NTFS driver or persistent volume identity, and its permission, lock, durability and reconnect semantics need separate implementation and real driver qualification. This is an intermediate UX19.1 packet, not full NTFS-family acceptance. The new physical-media ledger entries do not defer any of that software work. FAT32/exFAT and network backends remain UX19.2/3.

Development runner retains 129 source verifiers, 682 configured CTests and hard one-execution cap; NTFS3 adds a distinct actual mount gate (280 full gates). Do not claim an absent driver or unsupported mount as PASS.
