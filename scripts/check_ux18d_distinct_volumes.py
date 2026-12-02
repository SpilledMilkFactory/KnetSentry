#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Privileged mount fixture only: run the native rollover test as the sudo caller."""
import argparse
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    uid, gid = int(os.environ.get('SUDO_UID', '0')), int(os.environ.get('SUDO_GID', '0'))
    if os.geteuid() != 0 or uid <= 0 or gid <= 0 or pwd.getpwuid(uid).pw_gid != gid:
        raise RuntimeError('ordinary sudo caller required')
    env = {'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'}

    def run(*command):
        subprocess.run(command, env=env, check=True, timeout=30)

    # No mount operations are permitted in the original namespace.
    original = os.stat('/proc/self/ns/mnt')
    os.unshare(os.CLONE_NEWNS)
    current = os.stat('/proc/self/ns/mnt')
    if (original.st_dev, original.st_ino) == (current.st_dev, current.st_ino):
        raise RuntimeError('private mount namespace unavailable')
    run('/usr/bin/mount', '--make-rprivate', '/')
    os.umask(0o077)
    base = Path(tempfile.mkdtemp(prefix='ks-ux18d-', dir='/var/tmp'))
    mounted = []
    try:
        # The parent and the images remain root-owned. The test user can only
        # traverse the parent and write the deliberately provisioned children.
        base.chmod(0o711)
        for name, children in (('a', ('raw0', 'raw-same', 'index1', 'pressure')),
                               ('b', ('raw1', 'index0', 'index-same', 'pressure'))):
            image = base / (name + '.img')
            with image.open('xb') as stream:
                stream.truncate(32 * 1024 * 1024)
            run('/usr/sbin/mkfs.ext4', '-q', '-F', str(image))
            mountpoint = base / name
            mountpoint.mkdir(mode=0o700)
            run('/usr/bin/mount', '-t', 'ext4', '-o', 'loop,nodev,nosuid,noexec', str(image), str(mountpoint))
            mounted.append(mountpoint)
            mountpoint.chmod(0o711)
            for child in children:
                path = mountpoint / child
                path.mkdir(mode=0o700)
                os.chown(path, uid, gid)
        state = base / 'state'
        state.mkdir(mode=0o700)
        os.chown(state, uid, gid)
        subprocess.run([str(binary), '--ux18d-distinct', str(base)], env=env, user=uid,
                       group=gid, extra_groups=[], umask=0o077, check=True, timeout=60)
    finally:
        errors = []
        for mountpoint in reversed(mounted):
            try:
                run('/usr/bin/umount', str(mountpoint))
            except (subprocess.SubprocessError, OSError) as error:
                errors.append(error)
        # Never recursively clean a mountpoint if unmount failed or a mount
        # command timed out after possibly establishing a mount.
        for name in ('a', 'b'):
            path = base / name
            if path.is_mount():
                errors.append(RuntimeError('fixture mount still present'))
        if errors:
            raise RuntimeError('fixture cleanup failed; disposable images retained')
        shutil.rmtree(base)
    print('UX18-D private distinct filesystem fixture cleanup: PASS')


if __name__ == '__main__':
    main()
