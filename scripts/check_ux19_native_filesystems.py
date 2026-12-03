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


def prerequisites(ntfs3=False, ntfs3g=False):
    tools = [command[0] for _, command in FILESYSTEMS.values()]
    if ntfs3 or ntfs3g:
        tools.append(NTFS3[1][0])
    if ntfs3g:
        tools.append('/usr/bin/ntfs-3g')
        require(Path('/dev/fuse').is_char_device(), 'UX19.1 FUSE device required')
    tools.extend(('/usr/bin/mount', '/usr/bin/umount', '/usr/sbin/losetup'))
    missing = [tool for tool in tools if not os.access(tool, os.X_OK)]
    require(not missing, 'UX19 missing fixture tools: ' + ', '.join(missing) +
            '; install e2fsprogs xfsprogs btrfs-progs f2fs-tools and (for NTFS3) ntfs-3g explicitly')
    print('UX19 native filesystem fixture tools: PASS')
    if ntfs3:
        print('UX19.1 NTFS3 fixture tools: PASS')
    if ntfs3g:
        print('UX19.1 NTFS-3G container fixture tools: PASS')


def run(*command, **kwargs):
    return subprocess.run(command, env=ENV, check=True, timeout=60, **kwargs)


def qualify(binary, uid, gid, filesystem, *, outer=None):
    root = Path(tempfile.mkdtemp(prefix='ks-ux19-', dir='/var/tmp'))
    mounts = {name: root/name for name in ('control', 'candidate')}
    devices = {}
    os.chown(root, 0, gid)
    root.chmod(0o750)

    def mount(name, fs):
        options = 'rw,nodev,nosuid,noexec'
        if outer and name == 'candidate':
            options += ',nodiscard'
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
            image = (outer.mountpoint if outer and name == 'candidate' else root)/(name + '.img')
            with image.open('xb') as stream:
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
                denied = subprocess.run(['/usr/bin/test', '-r', str(image)], env=ENV, user=uid, group=gid,
                                        extra_groups=[], timeout=10, check=False)
                require(denied.returncode == 1, 'UX19.1 ordinary caller can read backing image')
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
        if outer:
            run('/usr/sbin/losetup', '-d', devices['candidate'])
            del devices['candidate']
            attached = run('/usr/sbin/losetup', '-j', str(outer.mountpoint/'candidate.img'),
                           capture_output=True, text=True)
            require(not attached.stdout.strip(), 'UX19.1 inner backing loop still attached')
            outer.unmount()
        native('--ux19-native-detached')
        require(not any(mounts['candidate'].iterdir()), 'UX19 detached mountpoint was modified')
        if outer:
            outer.mount(0, 0)
            image = outer.mountpoint/'candidate.img'
            st = image.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and
                    stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1 and
                    st.st_size == size * 1024 * 1024 and st.st_blocks >= size * 2048,
                    'UX19.1 backing image identity/size/allocation invalid')
            device = run('/usr/sbin/losetup', '--find', '--show', str(image),
                         capture_output=True, text=True).stdout.strip()
            require(device.startswith('/dev/loop') and device[9:].isdigit(), 'UX19 unexpected loop device')
            devices['candidate'] = device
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


def qualify_ntfs3g_container(binary, uid, gid):
    root = Path(tempfile.mkdtemp(prefix='ks-ux19-ntfs3g-', dir='/var/tmp'))
    os.chown(root, 0, gid)
    root.chmod(0o750)
    outer_path = root/'outer'
    outer_path.mkdir(mode=0o700)
    outer_path.chmod(0o711)
    device = None
    outer = None
    complete = False
    try:
        image = root/'ntfs.img'
        with image.open('xb') as stream:
            stream.truncate(256 * 1024 * 1024)
        run(*NTFS3[1], str(image))
        device = run('/usr/sbin/losetup', '--find', '--show', str(image),
                     capture_output=True, text=True).stdout.strip()
        require(device.startswith('/dev/loop') and device[9:].isdigit(), 'UX19 unexpected loop device')
        outer = Ntfs3gOuter(outer_path, device)
        outer.mount(uid, gid)
        direct = outer_path/'direct'
        run('/usr/bin/mkdir', '-m', '700', str(direct), user=uid, group=gid, extra_groups=[])
        subprocess.run([str(binary), '--ux19-ntfs3g-direct-refusal', str(direct)], env=ENV,
                       user=uid, group=gid, extra_groups=[], umask=0o077, check=True, timeout=90)
        require(not any(direct.iterdir()), 'UX19.1 direct refusal modified storage')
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
                    result = run('/usr/sbin/losetup', '-j', str(backing), capture_output=True, text=True)
                    require(not result.stdout.strip(), 'UX19.1 inner backing loop still attached')
                outer.unmount()
            if device:
                run('/usr/sbin/losetup', '-d', device)
                attached = run('/usr/sbin/losetup', '-j', str(root/'ntfs.img'), capture_output=True, text=True)
                require(not attached.stdout.strip(), 'UX19.1 outer backing loop still attached')
            require(not outer_path.is_mount(), 'UX19.1 outer mount still present')
            if complete or device is None:
                shutil.rmtree(root)
            else:
                print('UX19.1 failed container fixture: detached disposable images retained', flush=True)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            raise RuntimeError('UX19.1 container cleanup uncertain; disposable images retained') from error
    print('UX19.1 actual NTFS-3G backed native container, direct refusal and remount: PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--prerequisites', action='store_true')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--ntfs3', action='store_true', help='qualify only the actual kernel NTFS3 driver')
    modes.add_argument('--ntfs3g-container', action='store_true', help='qualify explicitly provisioned native container on NTFS-3G')
    args = parser.parse_args()
    prerequisites(args.ntfs3, args.ntfs3g_container)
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
    if args.ntfs3g_container:
        qualify_ntfs3g_container(binary, uid, gid)
    elif args.ntfs3:
        qualify(binary, uid, gid, 'ntfs3')
        print('UX19.1 actual NTFS3 publication, handoffs and remount: PASS')
    else:
        for fs in FILESYSTEMS:
            qualify(binary, uid, gid, fs)
        print('UX19 actual ext4/XFS/Btrfs/F2FS native publication, handoffs and remount matrix: PASS')


if __name__ == '__main__':
    main()
