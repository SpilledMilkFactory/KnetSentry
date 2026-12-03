#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Qualify actual native filesystem publication in a private mount namespace."""
import argparse
import os
from pathlib import Path
import pwd
import shutil
import stat
import subprocess
import tempfile
import time

ENV = {'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'}
FILESYSTEMS = {
    'ext4': (64, ('/usr/sbin/mkfs.ext4', '-q', '-F')),
    'xfs': (512, ('/usr/sbin/mkfs.xfs', '-f')),
    'btrfs': (512, ('/usr/sbin/mkfs.btrfs', '-f')),
    'f2fs': (256, ('/usr/sbin/mkfs.f2fs', '-f')),
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


NTFS3 = (128, ('/usr/sbin/mkfs.ntfs', '-F', '-Q'))
FAT_CONTAINERS = {
    'vfat': (256, ('/usr/sbin/mkfs.fat', '-F', '32', '-s', '1')),
    'exfat': (256, ('/usr/sbin/mkfs.exfat',)),
}


def prerequisites(ntfs3=False, ntfs3g=False, fat=False):
    tools = [command[0] for _, command in FILESYSTEMS.values()]
    if ntfs3 or ntfs3g:
        tools.append(NTFS3[1][0])
    if ntfs3g:
        tools.append('/usr/bin/ntfs-3g')
        require(Path('/dev/fuse').is_char_device(), 'UX19.1 FUSE device required')
    if fat:
        tools.extend(command[0] for _, command in FAT_CONTAINERS.values())
    tools.extend(('/usr/bin/mount', '/usr/bin/umount', '/usr/sbin/losetup'))
    missing = [tool for tool in tools if not os.access(tool, os.X_OK)]
    require(not missing, 'UX19 missing fixture tools: ' + ', '.join(missing) +
            '; install e2fsprogs xfsprogs btrfs-progs f2fs-tools and (for NTFS3) ntfs-3g, (for FAT) dosfstools exfatprogs explicitly')
    print('UX19 native filesystem fixture tools: PASS')
    if ntfs3:
        print('UX19.1 NTFS3 fixture tools: PASS')
    if ntfs3g:
        print('UX19.1 NTFS-3G container fixture tools: PASS')
    if fat:
        print('UX19.2 FAT32/exFAT container fixture tools: PASS')


def run(*command, timeout=60, **kwargs):
    return subprocess.run(command, env=ENV, check=True, timeout=timeout, **kwargs)


def loop_name(device):
    return device.startswith('/dev/loop') and device[9:].isascii() and device[9:].isdigit()


def associated_loops(image, timeout=5):
    # Association by backing file, not global device existence. A detached
    # loop number may immediately be reused by an unrelated process.
    require(stat.S_ISREG(image.lstat().st_mode), 'UX19 expected regular backing image')
    result = run('/usr/sbin/losetup', '--list', '--noheadings', '--raw', '--output', 'NAME',
                 '--associated', str(image), capture_output=True, text=True, timeout=timeout)
    names = result.stdout.split()
    require(not result.stderr.strip() and all(loop_name(name) for name in names) and
            len(names) == len(set(names)), 'UX19 invalid loop association diagnostics')
    return set(names)


class LoopAttachment:
    """Track only our recorded backing-file association; never detach all loops."""
    def __init__(self, image, device):
        require(loop_name(device), 'UX19 unexpected loop device')
        self.image = image
        self.device = device
        self.detach_requested = False

    def detach(self, *, wait_seconds=30):
        deadline = time.monotonic() + wait_seconds
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, f'UX19 loop detach deadline: {self.device} ({self.image})')
            attached = associated_loops(self.image, timeout=min(5, remaining))
            if not attached:
                return
            require(attached == {self.device}, f'UX19 unexpected backing loop association: {self.image}')
            if not self.detach_requested:
                # Linux loop detach can be deferred (autoclear). Request once,
                # then observe completion; do not repeatedly detach a number.
                self.detach_requested = True
                run('/usr/sbin/losetup', '-d', self.device,
                    timeout=min(5, max(0.001, deadline - time.monotonic())))
            else:
                remaining = deadline - time.monotonic()
                require(remaining > 0, f'UX19 loop detach deadline: {self.device} ({self.image})')
                time.sleep(min(0.2, remaining))


def cleanup_selftest():
    """Deterministic command-level tests; no real loop devices or privileges."""
    from unittest.mock import patch

    def scenario(observations, expected_detaches, *, failure=None, command_failure=False):
        elapsed = 0.0
        detach_calls = []
        observations = iter(observations)
        last = None

        def fake_associations(image, timeout=5):
            nonlocal last
            require(image == Path('/fixture/image') and 0 < timeout <= 5, 'selftest association arguments')
            last = next(observations, last)
            if isinstance(last, Exception):
                raise last
            return last

        def fake_run(*args, **kwargs):
            require(args == ('/usr/sbin/losetup', '-d', '/dev/loop7'), 'selftest unrelated detach')
            detach_calls.append(args)
            if command_failure:
                raise subprocess.CalledProcessError(1, args)

        def fake_sleep(seconds):
            nonlocal elapsed
            require(0 < seconds <= 0.2, 'selftest polling interval')
            elapsed += seconds

        attachment = LoopAttachment(Path('/fixture/image'), '/dev/loop7')
        with patch(__name__ + '.associated_loops', fake_associations), \
                patch(__name__ + '.run', fake_run), \
                patch.object(time, 'monotonic', lambda: elapsed), \
                patch.object(time, 'sleep', fake_sleep):
            try:
                attachment.detach(wait_seconds=1)
            except (RuntimeError, subprocess.SubprocessError) as error:
                require(failure is not None and failure in str(error), 'selftest unexpected failure')
            else:
                require(failure is None, 'selftest expected refusal')
        require(len(detach_calls) == expected_detaches and elapsed <= 1, 'selftest detach budget')

    scenario([{'/dev/loop7'}, {'/dev/loop7'}, {'/dev/loop7'}, set()], 1)
    scenario([set()], 0)
    scenario([{'/dev/loop8'}], 0, failure='unexpected backing loop association')
    scenario([{'/dev/loop7', '/dev/loop8'}], 0, failure='unexpected backing loop association')
    scenario([{'/dev/loop7'}, {'/dev/loop8'}], 1, failure='unexpected backing loop association')
    scenario([{'/dev/loop7'}], 1, failure='loop detach deadline')
    scenario([RuntimeError('query failed')], 0, failure='query failed')
    scenario([{'/dev/loop7'}], 1, failure='non-zero exit status', command_failure=True)
    print('UX19.1 bounded loop cleanup regression: PASS (mocked delayed, absent, foreign, timeout and command failures)')


def verify_private_backing(image, uid, gid):
    for mode, action in (('-r', 'read'), ('-w', 'write')):
        denied = subprocess.run(['/usr/bin/test', mode, str(image)], env=ENV, user=uid, group=gid,
                                extra_groups=[], timeout=10, check=False)
        require(denied.returncode == 1, f'UX19 ordinary caller can {action} backing image')


def qualify(binary, uid, gid, filesystem, *, outer=None):
    root = Path(tempfile.mkdtemp(prefix='ks-ux19-', dir='/var/tmp'))
    mounts = {name: root/name for name in ('control', 'candidate')}
    devices = {}
    images = {}
    os.chown(root, 0, gid)
    root.chmod(0o750)

    def mount(name, fs):
        options = 'rw,nodev,nosuid,noexec'
        if outer and name == 'candidate':
            options += ',nodiscard'
        if fs == 'ntfs3':
            options += f',uid={uid},gid={gid},fmask=0177,dmask=0077'
        run('/usr/bin/mount', '-t', fs, '-o', options, devices[name].device, str(mounts[name]))
        require(mounts[name].is_mount(), 'UX19 fixture mount missing')

    def native(mode):
        # Record only disposable fixture metadata. A failure can otherwise
        # conceal a driver-specific capacity or permission convention.
        print(f'UX19 {filesystem} phase: {mode}', flush=True)
        if mode != '--ux19-native-detached':
            for name in ('raw', 'index'):
                path = mounts['candidate']/name
                st = path.stat()
                space = os.statvfs(path)
                print(f'UX19 {filesystem} {name}: mode={st.st_mode & 0o7777:04o} '
                      f'uid={st.st_uid} gid={st.st_gid} f_files={space.f_files} '
                      f'f_ffree={space.f_ffree} f_favail={space.f_favail} '
                      f'f_bavail={space.f_bavail} f_frsize={space.f_frsize}', flush=True)
        subprocess.run([str(binary), mode, str(root), filesystem], env=ENV, user=uid,
                       group=gid, extra_groups=[], umask=0o077, check=True, timeout=90)

    try:
        for name, fs in (('control', 'ext4'), ('candidate', filesystem)):
            size, command = NTFS3 if fs == 'ntfs3' else FILESYSTEMS[fs]
            image = (outer.mountpoint if outer and name == 'candidate' else root)/(name + '.img')
            with image.open('xb') as stream:
                images[name] = image
                if outer and name == 'candidate':
                    # Fully allocate the fixed-size backing image before mounting
                    # it; no sparse host-file growth during native admission.
                    for _ in range(size):
                        stream.write(b'\0' * (1024 * 1024))
                    stream.flush()
                    os.fsync(stream.fileno())
                    require(os.fstat(stream.fileno()).st_blocks >= size * 2048,
                            'UX19.1 backing image allocation incomplete')
                else:
                    stream.truncate(size * 1024 * 1024)
            # Format only an exclusive newly created regular file, never a device.
            if fs == 'xfs':
                run(*command, '-d', f'file=1,name={image},size={size}m')
            elif outer and name == 'candidate':
                run(*command, '-E', 'nodiscard', str(image))
                st = image.lstat()
                require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o600 and
                        st.st_nlink == 1 and st.st_blocks >= size * 2048, 'UX19.1 format/backing image validation')
                verify_private_backing(image, uid, gid)
            else:
                run(*command, str(image))
            device = run('/usr/sbin/losetup', '--find', '--show', str(image),
                         capture_output=True, text=True).stdout.strip()
            devices[name] = LoopAttachment(image, device)
            mounts[name].mkdir(mode=0o700)
            mounts[name].chmod(0o711)
            mount(name, fs)
            if fs != 'ntfs3':
                mounts[name].chmod(0o711)
            for child in ('raw', 'index', 'state') if name == 'control' else ('raw', 'index'):
                path = mounts[name]/child
                if fs == 'ntfs3':
                    run('/usr/bin/mkdir', '-m', '700', str(path), user=uid, group=gid, extra_groups=[])
                else:
                    path.mkdir(mode=0o700)
                    os.chown(path, uid, gid)
        require(mounts['control'].stat().st_dev != mounts['candidate'].stat().st_dev,
                'UX19 distinct devices required')
        native('--ux19-native-seed')
        # Stop all native owners before a real unmount and mount of the same image.
        run('/usr/bin/umount', str(mounts['candidate']))
        require(not mounts['candidate'].is_mount(), 'UX19 unmount failed')
        if outer:
            devices['candidate'].detach()
            del devices['candidate']
            del images['candidate']  # verified detached before outer unmount
            outer.unmount()
        native('--ux19-native-detached')
        require(not any(mounts['candidate'].iterdir()), 'UX19 detached mountpoint was modified')
        if outer:
            outer.mount(0, 0)
            image = outer.mountpoint/'candidate.img'
            images['candidate'] = image
            st = image.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and
                    stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1 and
                    st.st_size == size * 1024 * 1024 and st.st_blocks >= size * 2048,
                    'UX19.1 backing image identity/size/allocation invalid')
            verify_private_backing(image, uid, gid)
            device = run('/usr/sbin/losetup', '--find', '--show', str(image),
                         capture_output=True, text=True).stdout.strip()
            devices['candidate'] = LoopAttachment(image, device)
        mount('candidate', filesystem)
        native('--ux19-native-reopen')
    finally:
        errors = []
        for name in reversed(tuple(mounts)):
            try:
                if mounts[name].is_mount():
                    run('/usr/bin/umount', str(mounts[name]))
            except (OSError, subprocess.SubprocessError) as error:
                errors.append(error)
        for name, attachment in devices.items():
            try:
                require(not mounts[name].is_mount(), 'UX19 fixture mount still present')
                attachment.detach()
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                errors.append(error)
        # Also check images for which loop setup failed before returning a name.
        for image in images.values():
            try:
                require(not associated_loops(image), 'UX19 backing image still attached')
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                errors.append(error)
        if errors or any(path.is_mount() for path in mounts.values()):
            raise RuntimeError(f'UX19 fixture cleanup failed; disposable images retained: {root}; {errors}')
        shutil.rmtree(root)



class Ntfs3gOuter:
    """Disposable real NTFS-3G mount; never used by application runtime."""
    def __init__(self, mountpoint, device):
        self.mountpoint = mountpoint
        self.device = device

    def mount(self, uid, gid):
        require(not self.mountpoint.is_mount(), 'UX19.1 outer already mounted')
        run('/usr/bin/ntfs-3g', '-o',
            f'rw,nodev,nosuid,noexec,uid={uid},gid={gid},fmask=0177,dmask=0077',
            self.device, str(self.mountpoint))
        rows = Path('/proc/self/mountinfo').read_text().splitlines()
        matches = [row.split(' - ', 1)[1].split() for row in rows
                   if ' - ' in row and row.split()[4] == str(self.mountpoint)]
        require(self.mountpoint.is_mount() and len(matches) == 1 and
                matches[0][0] == 'fuseblk' and matches[0][1] == self.device,
                'UX19.1 expected explicit NTFS-3G block mount')

    def unmount(self):
        run('/usr/bin/umount', str(self.mountpoint))
        require(not self.mountpoint.is_mount(), 'UX19.1 outer unmount failed')


def configured_native_workspace(root, uid, gid):
    """Keep root provisioning protected; let only the test user rename native leaves."""
    st = root.lstat()
    require(uid > 0 and gid > 0 and stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and
            st.st_gid == gid and stat.S_IMODE(st.st_mode) == 0o750,
            'UX19 expected protected fixture root')
    workspace = root/'direct-native-workspace'
    workspace.mkdir(mode=0o700)
    control, raw, index = (workspace/name for name in ('control', 'raw', 'index'))
    for directory in (control, raw, index):
        directory.mkdir(mode=0o700)
        os.chown(directory, uid, gid)
    # Transfer only this newly created subtree, never the image wrapper.
    os.chown(workspace, uid, gid)
    # Exercise the actual rename/substitute/restore operations as the ordinary
    # caller before any evidence exists. A leaf's mode alone is insufficient.
    probe = """
import os
from pathlib import Path
import stat
import sys
root, workspace, index = map(Path, sys.argv[1:])
if os.geteuid() == 0 or os.access(root, os.W_OK) or not os.access(workspace, os.W_OK | os.X_OK):
    raise RuntimeError('UX19 fixture privilege boundary incorrect')
for directory in (workspace, index):
    st = directory.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise RuntimeError('UX19 fixture private workspace ownership incorrect')
saved = index.with_name(index.name + '-original')
index.rename(saved)
index.mkdir(mode=0o700)
index.rmdir()
saved.rename(index)
if not index.is_dir() or any(index.iterdir()) or saved.exists():
    raise RuntimeError('UX19 native index fixture preflight did not restore empty directory')
"""
    run('/usr/bin/python3', '-I', '-B', '-c', probe, str(root), str(workspace), str(index),
        user=uid, group=gid, extra_groups=[], umask=0o077)
    print('UX19 configured native workspace protected wrapper and ordinary-user index substitution: PASS', flush=True)
    return control, raw, index


def qualify_direct_authority(binary, uid, gid, root, outer):
    # Independent native state, separate from the direct-media object directory.
    # Existing production writer refusal still applies; this is a component test.
    control = root/'direct-control'
    control.mkdir(mode=0o700)
    os.chown(control, uid, gid)
    media = outer.mountpoint/'direct-authority'
    run('/usr/bin/mkdir', '-m', '700', str(media), user=uid, group=gid, extra_groups=[])
    def phase(mode):
        subprocess.run([str(binary), mode, str(control), str(media)], env=ENV,
                       user=uid, group=gid, extra_groups=[], umask=0o077, check=True, timeout=90)
    phase('--ux19-direct-authority-seed')
    outer.unmount()
    require(not media.exists(), 'UX19 direct media unexpectedly accessible while detached')
    outer.mount(uid, gid)
    phase('--ux19-direct-authority-reopen')
    # Actual raw receipts and serialized SQLite projections on the direct
    # driver, with independently trusted native authority for each role.
    pair_control = root/'direct-pair-control'
    pair_control.mkdir(mode=0o700)
    os.chown(pair_control, uid, gid)
    raw, index = outer.mountpoint/'pair-raw', outer.mountpoint/'pair-index'
    for directory in (raw, index):
        run('/usr/bin/mkdir', '-m', '700', str(directory), user=uid, group=gid, extra_groups=[])
    def pair_phase(mode):
        subprocess.run([str(binary), mode, str(pair_control), str(raw), str(index)], env=ENV,
                       user=uid, group=gid, extra_groups=[], umask=0o077, check=True, timeout=90)
    pair_phase('--ux19-direct-pair-seed')
    outer.unmount()
    require(not raw.exists() and not index.exists(), 'UX19 direct paired media accessible while detached')
    pair_phase('--ux19-direct-pair-detached')
    require(not raw.exists() and not index.exists(), 'UX19 detached reopen modified mountpoint')
    outer.mount(uid, gid)
    pair_phase('--ux19-direct-pair-reopen')
    outer.unmount()
    require(not raw.exists() and not index.exists(), 'UX19 direct paired media accessible while detached')
    outer.mount(uid, gid)
    pair_phase('--ux19-direct-pair-final')
    print('UX19 actual direct split pair atomic receipt and projection remount: PASS', flush=True)
    # Configured multi-volume owner on direct media; native spares and trusted
    # control remain outside the outer mount. No production daemon or GUI gate
    # is implied by this fixture.
    volume_control, native_raw, native_index = configured_native_workspace(root, uid, gid)
    direct_raw, direct_index = outer.mountpoint/'volume-raw', outer.mountpoint/'volume-index'
    for directory in (direct_raw, direct_index):
        run('/usr/bin/mkdir', '-m', '700', str(directory), user=uid, group=gid, extra_groups=[])
    def volume_phase(mode):
        subprocess.run([str(binary), mode, str(volume_control), str(direct_raw), str(native_raw),
                        str(direct_index), str(native_index)], env=ENV, user=uid, group=gid,
                       extra_groups=[], umask=0o077, check=True, timeout=180)
    volume_phase('--ux19-direct-volume')
    outer.unmount()
    require(not direct_raw.exists() and not direct_index.exists(), 'UX19 configured direct media accessible while detached')
    volume_phase('--ux19-direct-volume-detached')
    require(not any(outer.mountpoint.iterdir()), 'UX19 configured direct detached mountpoint modified')
    outer.mount(uid, gid)
    volume_phase('--ux19-direct-volume-reopen')
    print('UX19 actual configured direct volume rotation, recovery and remount: PASS', flush=True)


def qualify_ntfs3g_container(binary, uid, gid):
    root = Path(tempfile.mkdtemp(prefix='ks-ux19-ntfs3g-', dir='/var/tmp'))
    os.chown(root, 0, gid)
    root.chmod(0o750)
    outer_path = root/'outer'
    outer_path.mkdir(mode=0o700)
    outer_path.chmod(0o711)
    device = None
    attachment = None
    image = root/'ntfs.img'
    outer = None
    complete = False
    try:
        with image.open('xb') as stream:
            stream.truncate(256 * 1024 * 1024)
        run(*NTFS3[1], str(image))
        device = run('/usr/sbin/losetup', '--find', '--show', str(image),
                     capture_output=True, text=True).stdout.strip()
        attachment = LoopAttachment(image, device)
        outer = Ntfs3gOuter(outer_path, device)
        outer.mount(uid, gid)
        direct = outer_path/'direct'
        run('/usr/bin/mkdir', '-m', '700', str(direct), user=uid, group=gid, extra_groups=[])
        subprocess.run([str(binary), '--ux19-ntfs3g-direct-refusal', str(direct)], env=ENV,
                       user=uid, group=gid, extra_groups=[], umask=0o077, check=True, timeout=90)
        require(not any(direct.iterdir()), 'UX19.1 direct refusal modified storage')
        objects = outer_path/'direct-objects'
        run('/usr/bin/mkdir', '-m', '700', str(objects), user=uid, group=gid, extra_groups=[])
        subprocess.run([str(binary), '--ux19-direct-object', str(objects)], env=ENV,
                       user=uid, group=gid, extra_groups=[], umask=0o077, check=True, timeout=90)
        qualify_direct_authority(binary, uid, gid, root, outer)
        print('UX19 actual NTFS-3G direct object preparation and authority remount: PASS', flush=True)
        index = outer_path/'direct-index'
        run('/usr/bin/mkdir', '-m', '700', str(index), user=uid, group=gid, extra_groups=[])
        outer.unmount()
        # Linux 7.0 may register the kernel's explicitly read-only alias.
        # Never let mount dispatch to the userspace NTFS-3G helper here.
        registered = {row.split()[-1] for row in Path('/proc/filesystems').read_text().splitlines() if row.split()}
        if 'ntfs' in registered:
            run('/usr/bin/mount', '-i', '-t', 'ntfs', '-o',
                f'ro,nodev,nosuid,noexec,uid={uid},gid={gid},fmask=0177,dmask=0077', device, str(outer_path))
            require(outer_path.is_mount() and os.statvfs(outer_path).f_flag & os.ST_RDONLY,
                    'UX19.1 legacy alias must be read-only')
            subprocess.run([str(binary), '--ux19-legacy-readonly', str(direct), str(index)], env=ENV,
                           user=uid, group=gid, extra_groups=[], umask=0o077, check=True, timeout=90)
            require(not any(direct.iterdir()) and not any(index.iterdir()), 'UX19.1 legacy refusal modified storage')
            outer.unmount()
        else:
            print('UX19.1 legacy kernel ntfs alias: NOT APPLICABLE (not registered on this host)', flush=True)
        # Host image is inaccessible to the ordinary evidence writer. The
        # externally mounted ext4 filesystem supplies private POSIX leaves.
        outer.mount(0, 0)
        require(stat.S_IMODE(outer_path.stat().st_mode) == 0o700 and outer_path.stat().st_uid == 0,
                'UX19.1 backing mount must be private root-owned')
        qualify(binary, uid, gid, 'ext4', outer=outer)
        complete = True
    finally:
        # Verify that no inner loop still refers to the backing file before
        # unmounting the outer filesystem. Retain images on uncertain cleanup.
        try:
            if outer and outer_path.is_mount():
                backing = outer_path/'candidate.img'
                if backing.exists():
                    require(not associated_loops(backing), 'UX19.1 inner backing loop still attached')
                outer.unmount()
            require(not outer_path.is_mount(), 'UX19.1 outer mount still present')
            if attachment:
                attachment.detach()
            if image.exists():
                require(not associated_loops(image), 'UX19.1 outer backing loop still attached')
            if complete or device is None:
                shutil.rmtree(root)
            else:
                print('UX19.1 failed container fixture: detached disposable images retained', flush=True)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            raise RuntimeError(f'UX19.1 container cleanup uncertain; disposable images retained: {root}') from error
    print('UX19.1 verified inner/control/outer loop detachment and cleanup: PASS')
    print('UX19.1 actual NTFS-3G backed native container, direct refusal and remount: PASS')


class FatOuter:
    """Explicit kernel FAT mount for a disposable image, not a runtime backend."""
    def __init__(self, mountpoint, device, filesystem):
        require(filesystem in FAT_CONTAINERS, 'UX19.2 unsupported fixture filesystem')
        self.mountpoint = mountpoint
        self.device = device
        self.filesystem = filesystem

    def mount(self, uid, gid):
        require(not self.mountpoint.is_mount(), 'UX19.2 outer already mounted')
        run('/usr/bin/mount', '-i', '-t', self.filesystem, '-o',
            f'rw,nodev,nosuid,noexec,uid={uid},gid={gid},fmask=0177,dmask=0077',
            self.device, str(self.mountpoint))
        rows = Path('/proc/self/mountinfo').read_text().splitlines()
        matches = [row.split(' - ', 1)[1].split() for row in rows
                   if ' - ' in row and row.split()[4] == str(self.mountpoint)]
        st = self.mountpoint.stat()
        require(self.mountpoint.is_mount() and len(matches) == 1 and
                matches[0][0] == self.filesystem and matches[0][1] == self.device and
                st.st_uid == uid and st.st_gid == gid and stat.S_IMODE(st.st_mode) == 0o700 and
                not os.statvfs(self.mountpoint).f_flag & os.ST_RDONLY,
                'UX19.2 expected private writable kernel FAT mount')

    def unmount(self):
        run('/usr/bin/umount', str(self.mountpoint))
        require(not self.mountpoint.is_mount(), 'UX19.2 outer unmount failed')


def qualify_fat_container(binary, uid, gid, filesystem):
    size, formatter = FAT_CONTAINERS[filesystem]
    root = Path(tempfile.mkdtemp(prefix=f'ks-ux19-{filesystem}-', dir='/var/tmp'))
    os.chown(root, 0, gid)
    root.chmod(0o750)
    outer_path = root/'outer'
    outer_path.mkdir(mode=0o711)
    outer_path.chmod(0o711)
    image = root/'fat.img'
    attachment = None
    outer = None
    complete = False
    try:
        with image.open('xb') as stream:
            stream.truncate(size * 1024 * 1024)
        run(*formatter, str(image))
        if filesystem == 'vfat':
            with image.open('rb') as stream:
                bpb = stream.read(512)
            require(len(bpb) == 512 and bpb[17:19] == b'\0\0' and
                    bpb[22:24] == b'\0\0' and bpb[36:40] != b'\0'*4 and
                    bpb[510:512] == b'\x55\xaa', 'UX19.2 expected FAT32 boot sector')
        device = run('/usr/sbin/losetup', '--find', '--show', str(image),
                     capture_output=True, text=True).stdout.strip()
        attachment = LoopAttachment(image, device)
        outer = FatOuter(outer_path, device, filesystem)
        outer.mount(uid, gid)
        direct = outer_path/'direct'
        run('/usr/bin/mkdir', '-m', '700', str(direct), user=uid, group=gid, extra_groups=[])
        subprocess.run([str(binary), '--ux19-fat-direct-refusal', str(direct), filesystem],
                       env=ENV, user=uid, group=gid, extra_groups=[], umask=0o077, check=True, timeout=90)
        require(not any(direct.iterdir()), 'UX19.2 direct refusal modified storage')
        objects = outer_path/'direct-objects'
        run('/usr/bin/mkdir', '-m', '700', str(objects), user=uid, group=gid, extra_groups=[])
        subprocess.run([str(binary), '--ux19-direct-object', str(objects)], env=ENV,
                       user=uid, group=gid, extra_groups=[], umask=0o077, check=True, timeout=90)
        qualify_direct_authority(binary, uid, gid, root, outer)
        print(f'UX19 actual {filesystem} direct object preparation and authority remount: PASS', flush=True)
        outer.unmount()
        outer.mount(0, 0)
        # Fully allocated 64 MiB ext4 image, below the FAT32 file-size limit.
        qualify(binary, uid, gid, 'ext4', outer=outer)
        complete = True
    finally:
        try:
            if outer and outer_path.is_mount():
                backing = outer_path/'candidate.img'
                if backing.exists():
                    require(not associated_loops(backing), 'UX19.2 inner backing loop still attached')
                outer.unmount()
            require(not outer_path.is_mount(), 'UX19.2 outer mount still present')
            if attachment:
                attachment.detach()
            if image.exists():
                require(not associated_loops(image), 'UX19.2 outer backing loop still attached')
            if complete:
                shutil.rmtree(root)
            else:
                print(f'UX19.2 failed container fixture: detached images retained: {root}', flush=True)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            raise RuntimeError(f'UX19.2 cleanup uncertain; disposable images retained: {root}') from error
    print(f'UX19.2 actual {filesystem} backed native container, direct refusal and remount: PASS', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--prerequisites', action='store_true')
    parser.add_argument('--cleanup-selftest', action='store_true')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--ntfs3', action='store_true', help='qualify only the actual kernel NTFS3 driver')
    modes.add_argument('--ntfs3g-container', action='store_true', help='qualify explicitly provisioned native container on NTFS-3G')
    modes.add_argument('--fat-containers', action='store_true', help='qualify native containers on FAT32 and exFAT')
    parser.add_argument('--fat-tools', action='store_true', help='also check FAT formatter tools in prerequisite mode')
    args = parser.parse_args()
    require(not args.fat_tools or args.prerequisites, '--fat-tools requires --prerequisites')
    if args.cleanup_selftest:
        require(not (args.binary or args.prerequisites or args.ntfs3 or args.ntfs3g_container or args.fat_containers or args.fat_tools),
                'cleanup selftest is standalone')
        cleanup_selftest()
        return
    prerequisites(args.ntfs3, args.ntfs3g_container, args.fat_containers or args.fat_tools)
    if args.prerequisites:
        require(args.binary is None, 'prerequisite mode does not run binary')
        if args.ntfs3g_container or args.fat_containers or args.fat_tools:
            cleanup_selftest()
        return
    require(args.binary is not None and os.geteuid() == 0, 'explicit administrator fixture invocation required')
    binary = args.binary.resolve(strict=True)
    uid, gid = int(os.environ.get('SUDO_UID', '0')), int(os.environ.get('SUDO_GID', '0'))
    require(uid > 0 and gid > 0 and pwd.getpwuid(uid).pw_gid == gid, 'ordinary sudo caller required')
    original = os.stat('/proc/self/ns/mnt')
    os.unshare(os.CLONE_NEWNS)
    current = os.stat('/proc/self/ns/mnt')
    require((original.st_dev, original.st_ino) != (current.st_dev, current.st_ino), 'private mount namespace required')
    run('/usr/bin/mount', '--make-rprivate', '/')
    os.umask(0o077)
    if args.ntfs3g_container:
        qualify_ntfs3g_container(binary, uid, gid)
    elif args.fat_containers:
        for filesystem in FAT_CONTAINERS:
            qualify_fat_container(binary, uid, gid, filesystem)
        print('UX19.2 actual FAT32/exFAT native container matrix: PASS')
    elif args.ntfs3:
        qualify(binary, uid, gid, 'ntfs3')
        print('UX19.1 actual NTFS3 publication, handoffs and remount: PASS')
    else:
        for fs in FILESYSTEMS:
            qualify(binary, uid, gid, fs)
        print('UX19 actual ext4/XFS/Btrfs/F2FS native publication, handoffs and remount matrix: PASS')


if __name__ == '__main__':
    main()
