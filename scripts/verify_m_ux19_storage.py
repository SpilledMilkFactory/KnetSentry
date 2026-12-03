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

for name, markers in {
    'include/knetsentry/storage/direct_object_store.hpp': ('class DirectObjectDirectory', 'class DirectObjectAuthority', 'entry_limit'),
    'src/agent/direct_object_store.cpp': ('O_CREAT | O_EXCL', 'RESOLVE_NO_XDEV', 'fsync(file.get())', 'hash(data) == ref.sha256', 'LOCK_EX | LOCK_NB'),
    'src/agent/split_event_store.cpp': ('KNETSENTRY-DIRECT-V1', 'KNETSENTRY-DIRECT-MEDIA-V1', 'verify_media(decoded)', 'decoded.predecessor == digest(committed)', 'poisoned = true'),
    'tests/split_storage_m610.cpp': ('UX19 direct immutable object preparation, fault refusal and trusted reference verification: PASS', 'UX19 direct native authority verified replacement and reopen: PASS', 'direct uncertain control directory sync'),
    'scripts/check_ux19_native_filesystems.py': ('qualify_direct_authority', '--ux19-direct-authority-seed', '--ux19-direct-authority-reopen'),
}.items():
    if not all(marker in (ROOT/name).read_text(encoding='utf-8') for marker in markers):
        raise ValueError(f'UX19 direct object component missing contract: {name}')
print('UX19 direct object and native authority component source contract: PASS (operational integration qualified separately)')

for name, markers in {
    'include/knetsentry/storage/split_event_store.hpp': ('raw_authority{}, index_authority{}', 'inspect_direct_storage_location'),
    'src/agent/split_event_store.cpp': ('validate_direct_pair', 'authority.put_raw(name, bytes, head', 'synchronize_file(impl_->raw_location, "head")', 'changed == std::vector<std::string>{"head"}', 'require(!loc.direct(), StoreStatus::IntegrityFailure)', 'initial.raw_authority.empty() && initial.index_authority.empty()'),
    'tests/split_storage_m610.cpp': ('UX19 direct split pair atomic receipt, mixed roles, projection and restart: PASS', 'direct atomic raw/head preparation failure', 'direct uncertain projection publication'),
    'scripts/check_ux19_native_filesystems.py': ('--ux19-direct-pair-seed', '--ux19-direct-pair-detached', '--ux19-direct-pair-reopen', '--ux19-direct-pair-final', 'UX19 actual direct split pair atomic receipt and projection remount: PASS'),
}.items():
    if not all(marker in (ROOT/name).read_text(encoding='utf-8') for marker in markers):
        raise ValueError(f'UX19 direct split pair missing contract: {name}')
print('UX19 scoped direct split pair source contract: PASS (configured integration qualified separately)')

fixture = (ROOT/'tests/split_storage_m610.cpp').read_text(encoding='utf-8')
if not all(marker in fixture for marker in (
    'class DirectPairFixtureMagic', 'direct_fixture_directories',
    'direct fixture native classification refusal',
    'direct fixture overlay must remain development only',
    'direct fixture native classification unchanged',
    'direct fixture classification restored',
    'UX19 direct pair portable fixture classification and production refusal: PASS',
)):
    raise ValueError('UX19 portable direct pair fixture missing contract')
print('UX19 portable direct pair fixture source contract: PASS (runtime separate)')

for name, markers in {
    'src/agent/split_event_store.cpp': ('KNETSENTRY-DIRECT-PARENT-1', 'KNETSENTRY-DIRECT-GENERATION-1', 'KNETSENTRY-DIRECT-BINDING-1', 'select_direct_parents(pool_pins)', 'direct_pin(binding)', 'create_authority', 'verified_parent_binding', 'existing_authority'),
    'apps/manager/main.cpp': ('false, std::vector<std::string>{}, true',),
    'apps/desktop/storage_preview.cpp': ('direct_writer_candidate', 'S_ISBLK(st.st_mode)', 'native || direct'),
    'tests/split_storage_m610.cpp': ('UX19 configured direct parent and generation authority, rollover, projection recovery and restart: PASS', 'no ACK or writes on direct substitute'),
    'tests/storage_preview_m810.cpp': ('UX19 configured direct desktop candidate and refusal policy: PASS',),
    'scripts/check_ux19_native_filesystems.py': ('--ux19-direct-volume-detached', '--ux19-direct-volume-reopen', 'UX19 actual configured direct volume rotation, recovery and remount: PASS'),
}.items():
    if not all(marker in (ROOT/name).read_text(encoding='utf-8') for marker in markers):
        raise ValueError(f'UX19 configured direct integration missing contract: {name}')
print('UX19 configured direct volume and Settings candidate source contract: PASS (runtime separate)')

workspace_fixture = (ROOT/'scripts/check_ux19_native_filesystems.py').read_text(encoding='utf-8')
if not all(marker in workspace_fixture for marker in (
    'def configured_native_workspace(root, uid, gid)',
    "workspace = root/'direct-native-workspace'", 'os.chown(workspace, uid, gid)',
    'st.st_uid == 0', 'stat.S_IMODE(st.st_mode) == 0o750',
    'os.access(root, os.W_OK)', 'index.rename(saved)', 'saved.rename(index)',
    'volume_control, native_raw, native_index = configured_native_workspace(root, uid, gid)',
    'UX19 configured native workspace protected wrapper and ordinary-user index substitution: PASS',
)):
    raise ValueError('UX19 configured native fixture privilege boundary missing contract')
print('UX19 configured native workspace source contract: PASS (runtime separate)')

for name, markers in {
    'src/agent/split_event_store.cpp': ('if (fd_ < 0) throw Failure{StoreStatus::Unavailable}',
        'if (fstatvfs(fd(), &fs) != 0 || fs.f_frsize == 0 || (fs.f_flag & ST_RDONLY) != 0)',
        'if (published_fd < 0) throw Failure{StoreStatus::Unavailable}', 'const Fd published(published_fd)'),
    'tests/split_storage_m610.cpp': ('report_zero_fragment_size', 'value->f_frsize = 0',
        'UX19 zero filesystem fragment size refusal before publication: PASS'),
}.items():
    if not all(marker in (ROOT/name).read_text(encoding='utf-8') for marker in markers):
        raise ValueError(f'UX19 analysis corrective missing guard: {name}')
print('UX19 explicit capacity and descriptor guard source contract: PASS (runtime separate)')

if 'std::vector<std::string> direct_volume_fixture_parents' in fixture or not all(marker in fixture for marker in (
    'const DirectVolumeFixtureParents* direct_volume_fixture_parents{}',
    'class DirectVolumeFixtureScope final', 'direct_volume_fixture_parents = &parents_',
    'direct_volume_fixture_parents = nullptr', 'direct volume fixture nested scope preserves original',
    'direct volume fixture exceptional scope reset', 'direct volume fixture normal scope reset',
    'UX19 configured direct fixture scoped classification lifetime: PASS',
)):
    raise ValueError('UX19 configured direct fixture scoped lifetime missing contract')
print('UX19 configured direct fixture scoped lifetime source contract: PASS (runtime separate)')

operational = (ROOT/'scripts/check_ux18h_concurrent_ingress.py').read_text()
qualification = (ROOT/'scripts/ux19_direct_operational_fixture.py').read_text()
if not all(marker in qualification for marker in (
    "DRIVERS = ('ntfs3g', 'vfat', 'exfat')", "DIRECT_ROLES = ('raw0', 'index1')",
    'CLONE_NEWNS', '--make-rprivate', 'LoopAttachment', 'associated_loops(images[role])',
    'verify_private_backing(image, uid, gid)', 'os.O_NOFOLLOW', 'os.O_EXCL',
    'KNETSENTRY-DIRECT-RAW-V2', 'KNETSENTRY-DIRECT-BINDING-1', 'UX19 direct object digest',
    'UX19 unresolved direct authority', 'UX19 actual FAT32 boot sector',
    'UX19 direct operational independent authority verifier selftest: PASS',
    '--storage-preview-worker', '--self-test-owned-volumes',
    'UX19 invalid unbound preview-to-startup destination refusal',
    'UX19 actual direct rendered Settings handoffs, history, restart and committed authorities: PASS',
    'UX19 actual direct raw filesystem pressure below configured reserve: PASS',
    'UX19 verified direct operational loop detachment and cleanup: PASS',
)) or not all(marker in operational for marker in (
    '--direct-filesystem', '--reference-selftest', 'CLONE_NEWNET', 'db.deserialize',
    'PRAGMA trusted_schema=OFF', 'PRAGMA query_only=ON', 'raw head reconciliation',
    'complete endpoint/cursor reconciliation', 'manager page/raw/index ID reconciliation',
    'UX19 bounded read-only serialized projection verifier: PASS',
    'UX19 actual manager SIGKILL and committed lost ACK recovery: PASS',
    'UX19 no writes to substituted direct parent', 'UX19 original direct projection preserved after reconstruction',
    'UX19 actual {driver} direct operational closure candidate: PASS',
)):
    raise ValueError('UX19 direct final operational qualification missing contract')
print('UX19 direct final operational source contract: PASS (actual driver/desktop/manager execution separate)')

if not all(marker in operational for marker in (
    'KNETSENTRY-VOLUMES-V3', 'allow_bootstrap=False', 'UX19 V3 bootstrap shape',
    'UX19 V3 parent pin scope', 'UX19 V3 parent pin classification',
    'def committed_raw_files', 'allow_bootstrap=bootstrap_allowed',
    'bootstrap_allowed = False', 'def bootstrap_catalog_selftest',
    'bootstrap_catalog_selftest()', 'UX19 V3 zero committed receipts',
    'UX19 V3 first two committed receipts',
    'UX19 bound V3 bootstrap and strict V5 catalog verifier: PASS',
)):
    raise ValueError('UX19 direct operational bootstrap catalog missing contract')
print('UX19 direct operational bootstrap catalog source contract: PASS (runtime separate)')


for name, markers in {
    'include/knetsentry/storage/network_mount_policy.hpp': ('network_mount_profile', 'options_limit = 16384',
        'token_limit = 256', 'local_lock', 'nobrl', 'nonstrictsync', 'seal', 'NetworkProfile::Unsafe'),
    'apps/desktop/storage_preview.cpp': ('operation == "network-profile"', 'select_mount(read_mounts(), path, true)',
        'mount.super_options', 'const Selected selected(path, true)', '!writer || !knetsentry::storage::network_filesystem'),
    'tests/storage_preview_m810.cpp': ('UX19.3 bounded network mount profiles, mounted automount metadata and writer refusal: PASS',
        'metadata_refuses', 'NetworkProfile::Unsupported', 'NetworkProfile::Unsafe'),
    'scripts/ux19_network_capability.py': ('--disposable-test-share', 'ai != bi', 'O_EXCL', 'os.fsync',
        'fcntl.lockf', 'pass_fds=(fd,)', 'verify_named', 'UX19.3 local capability probe controls (not network qualification): PASS'),
}.items():
    if not all(marker in (ROOT/name).read_text(encoding='utf-8') for marker in markers):
        raise ValueError(f'UX19.3 network capability boundary missing contract: {name}')
print('UX19.3 network mount screening and capability probe source contract: PASS (actual server qualification outstanding)')

for name, markers in {
    'include/knetsentry/storage/direct_object_store.hpp': ('struct NfsQualification', 'class NetworkOwnerClaim', 'std::optional<NfsQualification>'),
    'src/agent/direct_object_store.cpp': ('NetworkProfile nfs_profile', 'result == NetworkProfile::Nfs4',
        'require_empty_claim_directory', 'ks-owner-v1', 'flock(file.get(), LOCK_EX | LOCK_NB)',
        'pread(file.get()', 'remote_failed = true', 'fs.f_type != NFS_SUPER_MAGIC'),
    'src/agent/split_event_store.cpp': ('nfs->initialize_claim == initialize', 'expected_binding.empty()', 'media(remote, expected'),
    'tests/split_storage_m610.cpp': ('network_owner_claim_contract', 'uncertain claim never taken over',
        'nonempty claim directory refusal', '--ux19-nfs-seed', '--ux19-nfs-reopen', '--ux19-nfs-foreign',
        '--ux19-nfs-detached', 'NFS atomic raw reference commitment'),
    'scripts/check_ux19_nfs.py': ('CLONE_NEWNS | os.CLONE_NEWNET', '--make-rprivate', 'Root_Squash',
        'Clients = 10.231.41.2, 10.231.42.2', "'--net'", 'distinct client namespaces', 'local_lock=none',
        'self.uncertain = True', 'refusing cleanup', 'associated_loops(image)', 'separate native authority filesystem',
        'independent server-side committed object reconciliation', 'clean restart: PASS', '4.1', '4.2'),
}.items():
    if not all(marker in (ROOT/name).read_text(encoding='utf-8') for marker in markers):
        raise ValueError(f'UX19.3-B scoped NFS qualification missing contract: {name}')
print('UX19.3-B scoped NFSv4 native authority and isolated two-client fixture source contract: PASS (actual server execution separate)')

for name, markers in {
    'scripts/check_ux19_nfs.py': ('child_stages', 'command start:', 'command exit:', 'uncertain_status=2',
        'primary fixture failure:', 'NFS client {index} negotiated mount: PASS',
        'UX19.3 NFS fixture named failure and uncertain peer outcome controls: PASS'),
    'scripts/ux19_network_capability.py': ('class CapabilityRefusal', 'class CapabilityUncertain',
        'network metadata classification:', 'sys.exit(2)', 'stderr=None',
        'UX19.3 capability fixed diagnostics and uncertain peer controls: PASS'),
}.items():
    if not all(marker in (ROOT/name).read_text(encoding='utf-8') for marker in markers):
        raise ValueError(f'UX19.3-B NFS fixture diagnostic boundary missing contract: {name}')
print('UX19.3-B NFS fixture named diagnostics and uncertain peer source contract: PASS')
