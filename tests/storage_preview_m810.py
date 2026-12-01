#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Disposable desktop storage preview; no operational store or host mutation."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'scripts'))
from check_m25_audit_runtime import DROP, UID, GID
from check_m23_ipc_runtime import unprivileged


def require(value, stage):
    if not value:
        raise ValueError('M8.10 ' + stage)


MARKER = b'UX14 automatic storage persistence, stable indicators and clearing: PASS'
UX8 = b'UX8 independent storage controls, URL refusal and preview states: PASS'
UX9 = b'UX9 saved storage locations and invalid selection refusal: PASS'
UX15 = b'UX15 rendered capacity, separator and selection isolation: PASS'
UX16 = b'UX16 rendered storage slots, primary isolation and notice history: PASS'
UX17 = b'UX17 rendered frame padding and activation dismissal: PASS'


def verify_rendered_result(result):
    if result.returncode != 0 or any(result.stdout.splitlines().count(value) != 1 for value in (MARKER, UX8, UX9, UX15, UX16, UX17)):
        stages = [line for line in result.stderr.splitlines() if line.startswith(b'M8.10 storage preview self-test: FAIL ')]
        allowed = {b'ux14-layout', b'ux8-url', b'ux14-selection', b'ux14-restore',
                   b'ux14-navigation', b'ux14-refusal', b'ux14-clear', b'ux15-capacity', b'ux15-clear', b'ux16-add', b'ux16-select', b'ux16-restore', b'ux16-history', b'ux16-primary'}
        stage = stages[0].rsplit(b' ', 1)[-1] if len(stages) == 1 else b'unknown'
        outcomes = [line for line in result.stderr.splitlines() if line.startswith(b'M8.10 storage preview outcome: ')]
        codes = {b'none', b'pending', b'success', b'worker-refused', b'invalid-response', b'invalid-path',
                 b'output-limit', b'pipe-write', b'pipe-error', b'start-failed', b'deadline', b'canceled'}
        outcome = outcomes[0].rsplit(b' ', 1)[-1] if len(outcomes) == 1 else b'unknown'
        raise ValueError('M8.10 rendered fixture exit=' + str(result.returncode) + ' stage=' +
                         (stage.decode('ascii') if stage in allowed else 'unknown') + ' outcome=' +
                         (outcome.decode('ascii') if outcome in codes else 'unknown'))


def run():
    executable = str(Path(sys.argv[1]).resolve())
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='ks810-', dir='/var/tmp') as directory:
        root = Path(directory)
        if DROP:
            os.chown(root, UID, GID)
        for name in ('raw', 'index', 'raw2', 'index2', 'ipc', 'config'):
            (root / name).mkdir(mode=0o700)
            if DROP:
                os.chown(root / name, UID, GID)
        (root / 'link').symlink_to(root / 'raw', target_is_directory=True)
        env = dict(os.environ, XDG_CONFIG_HOME=str(root / 'config'), XDG_CACHE_HOME=str(root / 'cache'),
                   XDG_DATA_HOME=str(root / 'data'), XDG_STATE_HOME=str(root / 'state'))

        def worker(operation, path=None):
            return subprocess.run([executable, '--storage-preview-worker', operation],
                                  input=os.fsencode(path) if path is not None else b'',
                                  env=env, capture_output=True, timeout=5, check=False,
                                  preexec_fn=unprivileged if DROP else None)

        def verify_denial(path):
            result = worker('inspect', path)
            require(result.returncode == 1 and not result.stdout and not result.stderr, 'refusal without path disclosure')

        raw = worker('inspect', root / 'raw')
        index = worker('inspect', root / 'index')
        # On unsupported overlay/tmpfs the preview must fail closed. The
        # maintainer ext4/XFS/etc. host also exercises positive inspection.
        mounts = Path('/proc/self/mountinfo').read_text().splitlines()
        matching = []
        for line in mounts:
            left, right = line.split(' - ', 1)
            mount = left.split()[4].replace('\\040', ' ')
            if str(root) == mount or str(root).startswith(mount.rstrip('/') + '/'):
                matching.append((mount, right.split()[0]))
        require(bool(matching), 'mount inventory')
        longest = max(len(mount) for mount, _ in matching)
        selected = [kind for mount, kind in matching if len(mount) == longest]
        writer = ('ext4', 'xfs', 'btrfs', 'f2fs')
        allowed = writer + ('ntfs', 'ntfs3', 'fuseblk', 'vfat', 'msdos', 'exfat', 'nfs', 'nfs4', 'cifs', 'smb3', 'smbfs')
        expected = len(selected) == 1 and selected[0] in allowed and all(
            kind in writer or kind == 'tmpfs' or (mount == '/' and kind == 'overlay')
            for mount, kind in matching if len(mount) < longest)
        if expected:
            for result, role in ((raw, 'raw'), (index, 'index')):
                require(result.returncode == 0 and not result.stderr, 'eligible actual filesystem preview: ' + role)
                lines = result.stdout.splitlines()
                require(len(lines) == 7 and lines[0] == b'OK' and lines[6] == selected[0].encode('ascii'),
                        'numeric preview shape and filesystem identity')
                space = os.statvfs(root / role)
                require(int(lines[1]) == space.f_blocks * space.f_frsize and 0 <= int(lines[2]) <= int(lines[1]), 'capacity')
                candidate = (root / role).stat()
                private = candidate.st_uid == (UID if DROP else os.geteuid()) and candidate.st_mode & 0o7777 == 0o700
                require(lines[3] == (b'0' if space.f_flag & os.ST_RDONLY else b'1') and
                        lines[4] == (b'1' if private else b'0') and lines[5] in (b'0', b'1'), 'permission and inode hints')
            browse = worker('browse', root)
            require(browse.returncode == 0 and os.fsencode(root / 'raw') in browse.stdout.splitlines() and
                    os.fsencode(root / 'link') not in browse.stdout.splitlines(), 'directory browsing')
            print('M8.10 actual eligible local-volume capacity: PASS')
        else:
            for result in (raw, index):
                require(result.returncode == 1 and not result.stdout and not result.stderr, 'unsupported filesystem refusal')
            print('M8.10 unsupported fixture filesystem: PASS (positive capacity not exercised)')
        for role in ('raw', 'index'):
            result = worker('capacity', root / role)
            if expected and selected[0] in writer:
                lines = result.stdout.splitlines()
                space = os.statvfs(root / role)
                require(result.returncode == 0 and len(lines) == 3 and lines[0] == b'OK' and
                        int(lines[1]) == space.f_blocks * space.f_frsize and
                        0 <= int(lines[2]) <= int(lines[1]), 'UX15 capacity response')
            else:
                require(result.returncode == 1 and not result.stdout and not result.stderr, 'UX15 writer filesystem refusal')
        require(worker('capacity', root / 'link').returncode == 1, 'UX15 symlink refusal')
        for path in (root / 'link', root / 'missing', '/tmp/../raw', '/', '/proc/self', 'relative', 'a' * 4096):
            verify_denial(path)
        result = subprocess.run([executable, '--ipc-dir', str(root / 'ipc'), '--self-test-storage-preview',
                                 'available' if expected and selected[0] in writer else 'unavailable'], env=env,
                                capture_output=True, timeout=50, check=False, preexec_fn=unprivileged if DROP else None)
        verify_rendered_result(result)
        for name in ('raw', 'index', 'raw2', 'index2', 'ipc'):
            require(not any((root / name).iterdir()), 'fixture invariance')
        require(not (root / 'config' / 'knetsentry-workspace').exists(), 'workspace invariance')
        saved = root / 'config' / 'knetsentry-storage' / 'locations.v1'
        if expected and selected[0] in writer:
            require(saved.read_bytes() == b'KSP2\n2\n' + os.fsencode(root / 'raw') + b'\n' + os.fsencode(root / 'raw2') + b'\n2\n' + os.fsencode(root / 'index') + b'\n' + os.fsencode(root / 'index2') + b'\n1\n0\n', 'saved pair')
            require(saved.stat().st_mode & 0o777 == 0o600 and saved.parent.stat().st_mode & 0o777 == 0o700, 'private saved pair')
        else:
            require(saved.read_bytes() == b'KSP2\n2\n\n\n2\n\n\n0\n0\n', 'invalid pair persisted')
        require((root / 'link').is_symlink(), 'symlink invariance')
        print('M8.10 filesystem-identified preview or explicit refusal: PASS')
        print(MARKER.decode('ascii'))
        print(UX8.decode('ascii'))
        print(UX9.decode('ascii'))
        print(UX15.decode('ascii'))
        print(UX16.decode('ascii'))
        print(UX17.decode('ascii'))
        print('M8.10 read-only evidence fixture and workspace invariance: PASS')


if __name__ == '__main__':
    run()
