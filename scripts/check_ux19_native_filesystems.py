#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Qualify actual native filesystem publication in a private mount namespace."""
import argparse
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import tempfile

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


def prerequisites(ntfs3=False):
    tools = [command[0] for _, command in FILESYSTEMS.values()]
    if ntfs3:
        tools.append(NTFS3[1][0])
    tools.extend(('/usr/bin/mount', '/usr/bin/umount', '/usr/sbin/losetup'))
    missing = [tool for tool in tools if not os.access(tool, os.X_OK)]
    require(not missing, 'UX19 missing fixture tools: ' + ', '.join(missing) +
            '; install e2fsprogs xfsprogs btrfs-progs f2fs-tools and (for NTFS3) ntfs-3g explicitly')
    print('UX19 native filesystem fixture tools: PASS')
    if ntfs3:
        print('UX19.1 NTFS3 fixture tools: PASS')


def run(*command, **kwargs):
    return subprocess.run(command, env=ENV, check=True, timeout=60, **kwargs)


def qualify(binary, uid, gid, filesystem):
    root = Path(tempfile.mkdtemp(prefix='ks-ux19-', dir='/var/tmp'))
    mounts = {name: root/name for name in ('control', 'candidate')}
    devices = {}
    os.chown(root, 0, gid)
    root.chmod(0o750)

    def mount(name, fs):
        options = 'rw,nodev,nosuid,noexec'
        if fs == 'ntfs3':
            options += f',uid={uid},gid={gid},fmask=0177,dmask=0077'
        run('/usr/bin/mount', '-t', fs, '-o', options, devices[name], str(mounts[name]))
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
            image = root/(name + '.img')
            with image.open('xb') as stream:
                stream.truncate(size * 1024 * 1024)
            # Format only an exclusive newly created regular file, never a device.
            if fs == 'xfs':
                run(*command, '-d', f'file=1,name={image},size={size}m')
            else:
                run(*command, str(image))
            device = run('/usr/sbin/losetup', '--find', '--show', str(image),
                         capture_output=True, text=True).stdout.strip()
            require(device.startswith('/dev/loop') and device[9:].isdigit(), 'UX19 unexpected loop device')
            devices[name] = device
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
        native('--ux19-native-detached')
        require(not any(mounts['candidate'].iterdir()), 'UX19 detached mountpoint was modified')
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
        for name, device in devices.items():
            try:
                require(not mounts[name].is_mount(), 'UX19 fixture mount still present')
                run('/usr/sbin/losetup', '-d', device)
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                errors.append(error)
        if errors or any(path.is_mount() for path in mounts.values()):
            raise RuntimeError('UX19 fixture cleanup failed; disposable images retained')
        shutil.rmtree(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--prerequisites', action='store_true')
    parser.add_argument('--ntfs3', action='store_true', help='qualify only the actual kernel NTFS3 driver')
    args = parser.parse_args()
    prerequisites(args.ntfs3)
    if args.prerequisites:
        require(args.binary is None, 'prerequisite mode does not run binary')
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
    if args.ntfs3:
        qualify(binary, uid, gid, 'ntfs3')
        print('UX19.1 actual NTFS3 publication, handoffs and remount: PASS')
    else:
        for fs in FILESYSTEMS:
            qualify(binary, uid, gid, fs)
        print('UX19 actual ext4/XFS/Btrfs/F2FS native publication, handoffs and remount matrix: PASS')


if __name__ == '__main__':
    main()
