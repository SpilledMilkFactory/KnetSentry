<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX10 — Explicit administrator approval and split store reopening

Accepted within implemented scope after UX9 (252 local gates, nine hosted checks and manual merge reported). See [UX11](UI_REFINEMENT_UX11.md) for subsequent split processing integration. The following describes UX10 at delivery. UX9-C durable desired paths are retained. This
increment implements a restricted native activation foundation for UX9-D/E,
not a complete program-wide storage transition. GUI submission, installed
service integration, and a stable cross-boot approval policy remain outstanding.
UX11 targets operational raw/index integration and capacity/retention; UX12
intends investigation integration. No automatic deletion or new capture authority.

## Explicit approval workflow

The desktop KSP1 preference is never consumed as authority by the manager.
An administrator must review the exact distinct paths and provision existing
empty directories owned by the intended non-root service UID, mode 0700, on
approved ext4, XFS, Btrfs or F2FS. Preview-only filesystem support is unchanged.
Use the reviewed installed binary and an authorized service identity. In the
same mount namespace in which the manager will run, use
`knetsentryd --describe-storage-pair RAW INDEX` as that identity. This prints
private KSA1 approval material, containing path and current boot/mount/device/
inode/filesystem identities. Review it offline; publish only with explicit
administrator approval as a root-owned regular single-link file, mode 0640 or
0440, readable by the intended service group, under root-owned non-writable
ancestors with no symlinks. Do not publish the file or its contents to GitHub.
The manager opens it descriptor-relative, refuses unsafe ancestry, permissions,
malformed/oversized records and duplicate/nested locations, and rechecks the
record while reading. The stored approval is intentionally boot/namespace-bound;
reboot/remount requires explicit renewed inspection and approval, not fallback.

With the service stopped, run `knetsentryd --initialize-approved-storage ABS_FILE`
once as the approved non-root identity. It creates a new split pair only in empty
approved directories. A partially initialized pair must be investigated; never
silently recreate or delete it. For existing evidence use reopen only.
Start `knetsentryd --approved-storage-file ABS_FILE --ipc-dir ABS_DIR --audit-dir ABS_DIR`
with existing distinct private IPC and fresh audit directories. This opens an
existing split store before readiness, holds exclusive ownership until exit,
records a typed `storage_activated` audit event, and refuses startup on failure.
Legacy event/alert/ingress/index/detection options cannot be mixed with this mode.
Normal desktop-owned lifecycle and installed systemd launcher remain unchanged;
no privilege escalation, service override, configuration migration or live
capture is enabled. The split store is not yet connected to receipt, indexing,
detection or IPC queries. The manager status remains lifecycle-only. Do not
infer active collection or continuously verified mount health from startup.

## Qualification and local runtime budget

Retain all 682 configured CTests and all seven distinct build configurations.
The private local runner limits each named CTest within each preset to five
executions total, including the first full-suite run; overlapping focused gates
reuse same-run successful verbose output and independently check required markers.
Separate compiled variants and privileged scenario modes are distinct evidence.
No long stress loop is required during routine local qualification. Targeted
longer diagnostic runs are separate. Hosted CI remains unchanged. Local test
runtime savings must be measured on the target, not assumed.

The extended M6.10 native test verifies canonical parsing, malformed/overlapping
approval refusal and untrusted configuration ancestry; inherited split-store
contracts cover ownership, mount mismatch, restart, integrity and no fallback.
The explicit administrator fixture exercises actual initialization, repeated manager reopening,
unsafe approval refusal, mixed mode refusal and mount-identity mismatch without
running the manager as root. The target positive workflow, reboot/refusal,
installed-service namespace and full target test matrix require qualification.
No final LIVE6 or M10 acceptance is implied.
