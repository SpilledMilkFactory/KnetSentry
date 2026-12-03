#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX19.3 first-stage disposable two-view capability probe; not writer authorization."""
import argparse
import errno
import fcntl
import os
from pathlib import Path
import secrets
import sys
import stat
import subprocess
import tempfile
from contextlib import ExitStack


PROFILES = {'NFS3_CANDIDATE': {'nfs'}, 'NFS4_CANDIDATE': {'nfs4'},
            'SMB3_CANDIDATE': {'cifs', 'smb3'}}
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


class CapabilityRefusal(RuntimeError):
    """Fixed diagnostics only; never include selected paths or mount options."""


class CapabilityUncertain(RuntimeError):
    """A peer may still be executing remote kernel I/O."""


def require(condition, message):
    if not condition:
        raise CapabilityRefusal(message)


def mount_id(fd):
    with open(f'/proc/self/fdinfo/{fd}', 'rb') as info:
        data = info.read(4097)
    require(len(data) <= 4096, 'descriptor metadata bound')
    values = [line.split()[1] for line in data.splitlines() if line.startswith(b'mnt_id:')]
    require(len(values) == 1 and values[0].isdigit(), 'descriptor mount identity')
    return int(values[0])


def mount_kind(identity):
    with open('/proc/self/mountinfo', 'rb') as info:
        data = info.read(1024 * 1024 + 1)
    require(len(data) <= 1024 * 1024 and data.endswith(b'\n'), 'mount inventory bound')
    lines = [line for line in data.splitlines() if line.split(b' ', 1)[0] == str(identity).encode()]
    require(len(lines) == 1, 'mount inventory identity')
    return lines[0].split(b' - ', 1)[1].split(b' ', 1)[0].decode('ascii')


def directory(path):
    # Do not canonicalize by following symlinks. Every component is opened
    # descriptor-relative; actual mount identity is checked after acquisition.
    require(path.startswith('/') and len(path) <= 4095 and all(
        part not in ('', '.', '..') for part in path[1:].split('/')), 'absolute canonical path required')
    fd = os.open('/', DIR_FLAGS)
    try:
        for part in path[1:].split('/'):
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def own(fd, mode, identity):
    st = os.fstat(fd)
    require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == mode and
            mount_id(fd) == identity, 'private owner/mount boundary')
    if mode == 0o600:
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'private regular object')
    else:
        require(stat.S_ISDIR(st.st_mode), 'private directory')
    return st


def empty(fd):
    with os.scandir(fd) as entries:
        return next(entries, None) is None


def exact_names(fd, expected):
    seen = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            require(entry.name in expected and entry.name not in seen, 'unexpected probe contents')
            seen.add(entry.name)
    return seen == expected


def verify_named(parent, name, fd):
    original = os.fstat(fd)
    named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    require(stat.S_ISDIR(named.st_mode) and (original.st_dev, original.st_ino) ==
            (named.st_dev, named.st_ino), 'probe directory substituted')


def profile(desktop, path):
    result = subprocess.run([str(desktop), '--storage-preview-worker', 'network-profile'],
                            input=os.fsencode(path), capture_output=True, timeout=10, check=False)
    require(result.returncode == 0, "network metadata worker failed")
    lines = result.stdout.decode('ascii').splitlines()
    require(len(result.stdout) <= 128 and len(lines) == 3 and lines[0] == 'OK', 'invalid metadata worker response')
    if lines[1] in ('UNSAFE', 'UNSUPPORTED', 'NOT_NETWORK'):
        raise CapabilityRefusal('network metadata classification: ' + lines[1])
    require(lines[1] in PROFILES and lines[2].isdigit() and len(lines[2]) <= 20 and
            int(lines[2]) > 0, 'network metadata profile refused')
    return lines[1], int(lines[2])


def write_object(fd, name, payload, identity):
    obj = os.open(name, FILE_FLAGS | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
    try:
        own(obj, 0o600, identity)
        require(os.write(obj, payload) == len(payload), 'short object write')
        os.fsync(obj)
    finally:
        os.close(obj)
    os.fsync(fd)


def read_object(fd, name, payload, identity):
    obj = os.open(name, FILE_FLAGS, dir_fd=fd)
    try:
        st = own(obj, 0o600, identity)
        require(st.st_size == len(payload) and os.read(obj, len(payload) + 1) == payload,
                'cross-view object mismatch')
    finally:
        os.close(obj)


def peer(fd, identity, payload, blocked):
    read_object(fd, 'object', payload, identity)
    try:
        unexpected = os.open('object', FILE_FLAGS | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
    except FileExistsError:
        pass
    else:
        os.close(unexpected)
        raise RuntimeError('cross-view exclusive creation violated')
    lease = os.open('lease', FILE_FLAGS, dir_fd=fd)
    try:
        own(lease, 0o600, identity)
        try:
            fcntl.lockf(lease, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 0, os.SEEK_SET)
        except OSError as error:
            require(blocked and error.errno in (errno.EACCES, errno.EAGAIN), 'peer lease unavailable')
        else:
            require(not blocked, 'cross-process lease exclusion violated')
            fcntl.lockf(lease, fcntl.LOCK_UN, 1, 0, os.SEEK_SET)
    finally:
        os.close(lease)


def run_peer(fd, identity, payload, blocked):
    # Exec a separate process; record locks belong to processes, not inherited
    # descriptors. Pass only the disposable directory descriptor and token.
    process = subprocess.Popen([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                '--peer', str(fd), str(identity), payload.decode('ascii'),
                                '1' if blocked else '0'], pass_fds=(fd,),
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=None)
    try:
        code = process.wait(timeout=15)
        if code == 2 or code < 0:
            raise CapabilityUncertain('peer reported uncertain completion')
        require(code == 0, 'peer capability refusal')
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except ProcessLookupError:
            pass
        # Hard-mounted remote I/O may remain uninterruptible even after kill.
        # Do not claim teardown or continue to cleanup in that case.
        process.poll()
        raise CapabilityUncertain('peer capability deadline; fixture retained') from None


def probe(first, second, desktop=None):
    require(os.geteuid() != 0, 'ordinary-user qualification only')
    def phase(label):
        if desktop is not None:
            print('UX19.3 capability phase: ' + label, flush=True)
    if desktop is not None:
        phase('metadata profiles')
        require(first != second, 'distinct mounted views required')
        first_profile = profile(desktop, first)
        second_profile = profile(desktop, second)
        selected = first_profile[0]
        require(second_profile[0] == selected, 'different network profiles')
    with ExitStack() as stack:
        def managed(fd):
            stack.callback(os.close, fd)
            return fd
        phase('private directory acquisition')
        a, b = managed(directory(first)), managed(directory(second))
        ai, bi = mount_id(a), mount_id(b)
        if desktop is not None:
            require(ai != bi and ai == first_profile[1] and bi == second_profile[1] and
                    mount_kind(ai) in PROFILES[selected] and mount_kind(bi) in PROFILES[selected] and
                    profile(desktop, first) == first_profile and profile(desktop, second) == second_profile,
                    'actual distinct network mount identities')
        own(a, 0o700, ai)
        own(b, 0o700, bi)
        require(empty(a) and empty(b), 'only empty dedicated disposable directories are accepted')
        name = 'ks-network-probe-' + secrets.token_hex(16)
        payload = secrets.token_hex(32).encode('ascii')
        # Never adopt an existing probe. If any later step fails, retain the
        # unique created child rather than deleting uncertain remote data.
        phase('exclusive child creation and directory synchronization')
        os.mkdir(name, 0o700, dir_fd=a)
        os.fsync(a)
        x = managed(os.open(name, DIR_FLAGS, dir_fd=a))
        y = managed(os.open(name, DIR_FLAGS, dir_fd=b))
        own(x, 0o700, ai)
        own(y, 0o700, bi)
        phase('cross-view immutable object and synchronization')
        write_object(x, 'object', payload, ai)
        read_object(y, 'object', payload, bi)
        write_object(x, 'lease', b'1', ai)
        read_object(y, 'lease', b'1', bi)
        phase('cross-process record lock exclusion and release')
        lease = os.open('lease', FILE_FLAGS, dir_fd=x)
        try:
            own(lease, 0o600, ai)
            fcntl.lockf(lease, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 0, os.SEEK_SET)
            try:
                run_peer(y, bi, payload, True)
            finally:
                fcntl.lockf(lease, fcntl.LOCK_UN, 1, 0, os.SEEK_SET)
        finally:
            os.close(lease)
        run_peer(y, bi, payload, False)
        # Reverse visibility, without replacing the original object.
        phase('reverse publication visibility')
        write_object(y, 'reverse', payload, bi)
        read_object(x, 'reverse', payload, ai)
        for object_name, content in (('object', payload), ('lease', b'1'), ('reverse', payload)):
            read_object(x, object_name, content, ai)
            read_object(y, object_name, content, bi)
        require(exact_names(x, {'object', 'lease', 'reverse'}) and
                exact_names(y, {'object', 'lease', 'reverse'}), 'unexpected probe contents')
        # Delete only the three verified names inside the newly created child.
        # Close all leases before cleanup; never recursively remove a share.
        # POSIX locks are explicitly released above.
        own(a, 0o700, ai)
        own(b, 0o700, bi)
        if desktop is not None:
            require(profile(desktop, first) == first_profile and profile(desktop, second) == second_profile,
                    'network mount changed before cleanup')
        verify_named(a, name, x)
        verify_named(b, name, y)
        phase('verified probe cleanup')
        for object_name in ('reverse', 'lease', 'object'):
            os.unlink(object_name, dir_fd=x)
        os.fsync(x)
        require(empty(x) and empty(y), 'cross-view cleanup visibility')
        verify_named(a, name, x)
        verify_named(b, name, y)
        os.rmdir(name, dir_fd=a)
        os.fsync(a)
        require(empty(a) and empty(b), 'probe cleanup incomplete')
    print('UX19.3 two-view exclusive publication, sync, record lock and cleanup: PASS', flush=True)


def diagnostic_selftest():
    from unittest.mock import Mock, patch
    for status, expected in ((0, None), (1, CapabilityRefusal), (2, CapabilityUncertain), (-9, CapabilityUncertain)):
        process = Mock()
        process.wait.return_value = status
        with patch.object(subprocess, 'Popen', return_value=process):
            try:
                run_peer(3, 4, b'a'*64, True)
            except (CapabilityRefusal, CapabilityUncertain) as error:
                require(type(error) is expected, 'incorrect peer error classification')
            else:
                require(expected is None, 'failed peer accepted')
    process = Mock()
    process.wait.side_effect = subprocess.TimeoutExpired('private test argv', 15)
    with patch.object(subprocess, 'Popen', return_value=process):
        try:
            run_peer(3, 4, b'a'*64, True)
        except CapabilityUncertain as error:
            require('private test argv' not in str(error), 'private command exposed')
            process.kill.assert_called_once()
        else:
            raise RuntimeError('timed-out peer accepted')
    for output, expected in ((b'OK\nNFS4_CANDIDATE\n42\n', None), (b'OK\nUNSAFE\n42\n', 'UNSAFE'),
                             (b'OK\nprivate-source\n42\n', 'network metadata profile refused')):
        result = subprocess.CompletedProcess([], 0, stdout=output)
        with patch.object(subprocess, 'run', return_value=result):
            try:
                require(profile('/private/desktop', '/private/share') == ('NFS4_CANDIDATE', 42), 'wrong profile')
            except CapabilityRefusal as error:
                require(expected is not None and expected in str(error) and 'private-source' not in str(error),
                        'incorrect or private profile diagnostic')
            else:
                require(expected is None, 'invalid profile accepted')
    print('UX19.3 capability fixed diagnostics and uncertain peer controls: PASS')


def selftest():
    diagnostic_selftest()
    with tempfile.TemporaryDirectory(prefix='ks-network-probe-selftest-', dir='/var/tmp') as root:
        a, b = Path(root) / 'a', Path(root) / 'b'
        a.mkdir(mode=0o700)
        b.mkdir(mode=0o700)
        probe(str(a), str(a))  # explicitly local control, not remote qualification
        try:
            probe(str(a), str(b))
        except (OSError, RuntimeError):
            require(not any(b.iterdir()), 'different view was modified')
        else:
            raise RuntimeError('different view accepted')
        require(any(a.iterdir()), 'failed probe not retained')
        try:
            probe(str(a), str(a))
        except (OSError, RuntimeError):
            pass
        else:
            raise RuntimeError('nonempty fixture accepted')
        link = Path(root) / 'link'
        link.symlink_to(b, target_is_directory=True)
        try:
            probe(str(link), str(b))
        except (OSError, RuntimeError):
            pass
        else:
            raise RuntimeError('symlink accepted')
    print('UX19.3 local capability probe controls (not network qualification): PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selftest', action='store_true')
    parser.add_argument('--peer', nargs=4, help=argparse.SUPPRESS)
    parser.add_argument('--disposable-test-share', action='store_true')
    parser.add_argument('--desktop', type=Path)
    parser.add_argument('--first')
    parser.add_argument('--second')
    args = parser.parse_args()
    os.umask(0o077)
    require(os.geteuid() != 0, 'ordinary-user qualification only')
    if args.peer is not None:
        require(not any((args.selftest, args.disposable_test_share, args.desktop, args.first, args.second)), 'invalid peer invocation')
        descriptor, identity, token, blocked = args.peer
        require(descriptor.isdecimal() and identity.isdecimal() and len(token) == 64 and
                all(c in '0123456789abcdef' for c in token) and blocked in ('0', '1'), 'invalid peer invocation')
        fd, number = int(descriptor), int(identity)
        own(fd, 0o700, number)
        peer(fd, number, token.encode('ascii'), blocked == '1')
    elif args.selftest and not any((args.disposable_test_share, args.desktop, args.first, args.second)):
        selftest()
    elif not args.selftest and all((args.disposable_test_share, args.desktop, args.first, args.second)):
        probe(args.first, args.second, args.desktop.resolve(strict=True))
    else:
        parser.error('choose local selftest or explicitly provisioned disposable two-view test share')


if __name__ == '__main__':
    try:
        main()
    except CapabilityUncertain as error:
        print(f'UX19.3 capability outcome uncertain: {error}', file=sys.stderr, flush=True)
        sys.exit(2)
    except CapabilityRefusal as error:
        print(f'UX19.3 capability qualification refused: {error}; any incomplete probe retained', file=sys.stderr, flush=True)
        sys.exit(1)
    except OSError as error:
        # Do not print exception filenames or subprocess arguments.
        print(f'UX19.3 capability qualification refused: OS errno={error.errno}; any incomplete probe retained', file=sys.stderr, flush=True)
        sys.exit(1)
    except (RuntimeError, subprocess.SubprocessError, ValueError) as error:
        print(f'UX19.3 capability qualification refused: {type(error).__name__}; any incomplete probe retained', file=sys.stderr, flush=True)
        sys.exit(1)
