#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX19 initial native filesystem and read-only automount source contracts."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
checks = {
    'apps/desktop/storage_preview.cpp': ('seen_ids.insert(number).second', 'second->parent_id == first->id',
        'ancestor(mount.id)', 'selected.verify(path)', 'RESOLVE_NO_XDEV'),
    'include/knetsentry/storage/location_policy.hpp': ('inode_capacity_possible', 'BTRFS_SUPER_MAGIC',
        'total == 0 && free == 0 && available == 0', 'type == static_cast<std::uint64_t>(ntfs3_magic)'),
    'src/agent/split_event_store.cpp': ('inode_capacity_possible(approval_.filesystem_type',
        'inode_capacity_possible(static_cast<std::uint64_t>(fs.f_type)', 'O_TMPFILE', 'fsync(loc.fd())', 'publish_named', 'RENAME_NOREPLACE', 'verify_stage', 'discard_stage'),
    'tests/storage_preview_m810.cpp': ('UX19 mounted native automount topology and unresolved/ambiguous refusal: PASS',
        'UX19.1 legacy NTFS alias inspection and generic FUSE writer refusal: PASS', 'UX19.2 FAT32/exFAT direct writer boundary: PASS'),
    'tests/split_storage_m610.cpp': ('UX19 dynamic Btrfs inode accounting and fixed inventory refusal: PASS',
        'UX19.1 named staging, interruption, cleanup and alias refusal: PASS',
        'UX19.1 NTFS3 unspecified inode inventory, capacity refusal and configured rollover: PASS', 'report_exhausted_ntfs3_inodes', '--ux19-native-seed', '--ux19-native-detached', '--ux19-native-reopen', 'UX19 detached historical media refusal', '--ux19-ntfs3g-direct-refusal', '--ux19-legacy-readonly', '--ux19-fat-direct-refusal'),
    'scripts/check_ux19_native_filesystems.py': ('CLONE_NEWNS', '--make-rprivate', "image.open('xb')", 'mkfs.ext4',
        'mkfs.xfs', 'mkfs.btrfs', 'mkfs.f2fs', 'mkfs.ntfs', 'UX19.1 actual NTFS3 publication, handoffs and remount: PASS', 'user=uid', 'UX19 detached mountpoint was modified',
        'UX19 actual ext4/XFS/Btrfs/F2FS native publication, handoffs and remount matrix: PASS',
        '--ntfs3g-container', 'nodiscard', 'inner backing loop still attached', 'verify_private_backing(image, uid, gid)',
        'class LoopAttachment', 'time.monotonic()', 'self.detach_requested', '--associated',
        'require(attached == {self.device}', 'attachment.detach()', '--cleanup-selftest',
        'UX19.1 bounded loop cleanup regression: PASS',
        'UX19.1 verified inner/control/outer loop detachment and cleanup: PASS',
        'UX19.1 actual NTFS-3G backed native container, direct refusal and remount: PASS',
        '--fat-containers', 'mkfs.fat', 'mkfs.exfat', 'class FatOuter', 'expected FAT32 boot sector',
        'UX19.2 actual FAT32/exFAT native container matrix: PASS'),
    'docs/README.md': ('UI_REFINEMENT_UX19.md',),
}
for name, markers in checks.items():
    source = (ROOT/name).read_text(encoding='utf-8')
    if not all(marker in source for marker in markers):
        raise ValueError(f'UX19 missing contract: {name}')
print('UX19 native filesystem and mounted automount source contract: PASS (runtime separate)')
print('UX19.1 NTFS3 named publication source contract: PASS (runtime separate)')
print('UX19.1 legacy alias and NTFS-3G native container source contract: PASS (runtime separate)')
print('UX19.2 FAT32/exFAT native container candidate and direct refusal source contract: PASS (runtime separate)')
