#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Disposable mount namespace; exercise the ordinary-user executable manager."""
import argparse
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import subprocess
import sys
import tempfile
import time

CLIENT = r'''
import socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
    client.settimeout(4)
    client.connect(sys.argv[1])
    payload = sys.argv[2].encode('ascii')
    client.sendall(len(payload).to_bytes(4, 'big') + payload)
    with client.makefile('rb') as stream:
        header = stream.read(4)
        if len(header) != 4: raise RuntimeError('truncated header')
        size = int.from_bytes(header, 'big')
        if not 0 < size <= 4096: raise RuntimeError('invalid response length')
        data = stream.read(size)
        if len(data) != size: raise RuntimeError('truncated response')
        print(data.decode('ascii'), end='')
'''


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def manager_output(output):
    # Only synthetic fixture diagnostics; bound the reported tail.
    size = os.fstat(output.fileno()).st_size
    return os.pread(output.fileno(), min(size, 8192), max(0, size - 8192)).decode('utf-8', errors='replace')


def wait_ready(proc, output, stage):
    deadline = time.monotonic() + 20
    while True:
        rc = proc.poll()
        if rc is not None:
            raise RuntimeError(f'{stage}: manager exited before readiness (exit {rc})\n{manager_output(output)}')
        if b'"event":"manager_ready"' in os.pread(output.fileno(), 65536, 0):
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f'{stage}: manager readiness timeout\n{manager_output(output)}')
        time.sleep(0.05)


def prepare_audit_access(root, manager, ordinary, uid, gid):
    # AuditLog opens every ancestor O_RDONLY|O_DIRECTORY. The old 0711
    # fixture permitted traversal, but not that open. Reproduce the refusal
    # with the actual manager before touching any images.
    probe = root / 'audit-probe'
    probe.mkdir(mode=0o700)
    os.chown(probe, uid, gid)
    root.chmod(0o711)
    command = [manager, '--audit-dir', str(probe)]
    with tempfile.TemporaryFile() as output:
        rejected = subprocess.run(command, **ordinary, stdout=output, stderr=output, timeout=10)
        require(rejected.returncode == 6 and 'audit unavailable or incomplete' in manager_output(output),
                f'audit ancestor refusal not established (exit {rejected.returncode})\n{manager_output(output)}')
        require(not any(probe.iterdir()), 'refused audit startup created files')
    # The caller's group may read/traverse, not modify the root-owned parent.
    # Images remain root-owned mode 0600 and private leaves remain mode 0700.
    os.chown(root, 0, gid)
    root.chmod(0o750)
    # Both audit-only probes must use exactly the same configuration.
    # Retention belongs only to the configured-volume manager startup.
    with tempfile.TemporaryFile() as output:
        proc = subprocess.Popen(command, **ordinary, stdout=output, stderr=output)
        try:
            wait_ready(proc, output, 'audit access preflight')
            proc.send_signal(signal.SIGTERM)
            require(proc.wait(timeout=10) == 0, f'audit preflight shutdown\n{manager_output(output)}')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
    records = [json.loads(line) for line in (probe / 'service-audit.jsonl').read_text().splitlines()]
    require([row['event'] for row in records] == ['manager_starting', 'configuration_default',
            'manager_ready', 'manager_stopping', 'manager_stopped'] and
            all(row['service_uid'] == uid and row['service_gid'] == gid for row in records),
            'ordinary-user audit startup/shutdown evidence')
    shutil.rmtree(probe)
    print('UX18-F.2 actual manager audit ancestor refusal and readable private fixture startup: PASS', flush=True)


def configured_manager_command(root, manager, stage, retention=None):
    def path(name):
        return str(root / name / 'store')

    command = [manager, '--storage-raw', path('raw0'), '--storage-index', path('index0'),
               '--storage-raw-next', path('raw1'), '--storage-index-next', path('index1'),
               '--storage-volume-state', str(root/'state'), '--ipc-dir', str(root/'ipc'),
               '--audit-dir', str(root/f'audit{stage}'), '--index-pending', 'yes']
    if stage == 0:
        command += ['--storage-volume-init', 'yes']
    if retention is not None:
        command += ['--retention-policy', retention]
    return command


def preflight_selftest():
    # Exercise the actual preflight helper without starting a manager, changing
    # ownership, mounting images or requiring sudo. The executable fixture below
    # remains mandatory: these doubles only test Python control flow and argv.
    from contextlib import redirect_stdout
    from io import StringIO
    from types import SimpleNamespace
    from unittest.mock import Mock, patch

    uid, gid = 1234, 1235
    ordinary = dict(env={'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'},
                    user=uid, group=gid, extra_groups=[], umask=0o077)
    manager = '/synthetic/knetsentryd'
    with tempfile.TemporaryDirectory(prefix='ks-ux20e-preflight-') as directory:
        root = Path(directory)
        probe = root / 'audit-probe'
        expected = [manager, '--audit-dir', str(probe)]
        process = Mock()
        process.poll.return_value = None
        seen = []

        def reject(command, **kwargs):
            require(command == expected and root.stat().st_mode & 0o777 == 0o711,
                    'audit-only refusal arguments or ancestor mode changed')
            require(all(kwargs[key] == value for key, value in ordinary.items()), 'audit caller changed')
            require(kwargs['stderr'] is kwargs['stdout'] and kwargs['timeout'] == 10, 'audit refusal bounds')
            seen.append('refused')
            kwargs['stdout'].write(b'audit unavailable or incomplete')
            kwargs['stdout'].flush()
            return SimpleNamespace(returncode=6)

        def launch(command, **kwargs):
            require(seen == ['refused'] and command == expected and root.stat().st_mode & 0o777 == 0o750,
                    'audit-only positive probe must match refusal argv')
            require(all(kwargs[key] == value for key, value in ordinary.items()), 'audit caller changed')
            require(kwargs['stderr'] is kwargs['stdout'], 'audit startup diagnostics')
            seen.append('started')
            kwargs['stdout'].write(b'{"event":"manager_ready"}\n')
            kwargs['stdout'].flush()
            return process

        def stopped(timeout):
            require(timeout == 10 and seen == ['refused', 'started'], 'audit shutdown order')
            process.send_signal.assert_called_once_with(signal.SIGTERM)
            process.poll.return_value = 0
            events = ('manager_starting', 'configuration_default', 'manager_ready',
                      'manager_stopping', 'manager_stopped')
            (probe / 'service-audit.jsonl').write_text(''.join(json.dumps(dict(
                event=event, service_uid=uid, service_gid=gid)) + '\n' for event in events))
            seen.append('stopped')
            return 0

        process.wait.side_effect = stopped
        with (patch.object(os, 'chown') as chown,
              patch.object(subprocess, 'run', side_effect=reject),
              patch.object(subprocess, 'Popen', side_effect=launch),
              redirect_stdout(StringIO()) as captured):
            prepare_audit_access(root, manager, ordinary, uid, gid)
            require('UX18-F.2 actual manager audit ancestor refusal' in captured.getvalue(),
                    'audit helper did not complete')
            require(chown.call_count == 2, 'audit ownership transitions')
            chown.assert_any_call(probe, uid, gid)
            chown.assert_any_call(root, 0, gid)
        require(seen == ['refused', 'started', 'stopped'] and not probe.exists(), 'audit probe cleanup')
        process.kill.assert_not_called()
        initial = configured_manager_command(root, manager, 0)
        restart = configured_manager_command(root, manager, 1)
        policy = '1:1:0:0:0:0'
        enabled = configured_manager_command(root, manager, 2, policy)
        require('--storage-volume-init' in initial and '--storage-volume-init' not in restart and
                '--storage-volume-init' not in enabled, 'configured initialization boundary')
        require('--retention-policy' not in initial and '--retention-policy' not in restart and
                enabled[-2:] == ['--retention-policy', policy] and enabled.count('--retention-policy') == 1 and
                enabled[enabled.index('--storage-volume-state') + 1] == str(root/'state') and
                enabled[enabled.index('--index-pending') + 1] == 'yes', 'explicit configured retention boundary')
    print('UX20-E audit preflight and configured retention argv selftest: PASS (mocked, no mounts)', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manager', type=Path)
    parser.add_argument('--seed', type=Path)
    parser.add_argument('--preflight-selftest', action='store_true')
    args = parser.parse_args()
    if args.preflight_selftest:
        if args.manager is not None or args.seed is not None:
            parser.error('--preflight-selftest cannot be combined with executable paths')
        preflight_selftest()
        return
    if args.manager is None or args.seed is None:
        parser.error('--manager and --seed are required for the mounted fixture')
    manager, seed = (str(p.resolve(strict=True)) for p in (args.manager, args.seed))
    uid, gid = int(os.environ.get('SUDO_UID', '0')), int(os.environ.get('SUDO_GID', '0'))
    require(os.geteuid() == 0 and uid > 0 and gid > 0 and pwd.getpwuid(uid).pw_gid == gid,
            'ordinary sudo caller required')
    env = {'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'}
    ordinary = dict(env=env, user=uid, group=gid, extra_groups=[], umask=0o077)

    def run(*command, **kwargs):
        return subprocess.run(command, env=env, check=True, timeout=30, **kwargs)

    old = os.stat('/proc/self/ns/mnt')
    os.unshare(os.CLONE_NEWNS)
    new = os.stat('/proc/self/ns/mnt')
    require((old.st_dev, old.st_ino) != (new.st_dev, new.st_ino), 'private mount namespace required')
    run('/usr/bin/mount', '--make-rprivate', '/')
    os.umask(0o077)
    root = Path(tempfile.mkdtemp(prefix='ks-ux18f-', dir='/var/tmp'))
    devices = {}
    names = ('raw0', 'raw1', 'index0', 'index1')
    proc = None
    phase = "audit access preflight"
    output = tempfile.TemporaryFile()

    def path(name):
        return root / name / 'store'

    def mount(name, mode='rw'):
        require(mode in ('ro', 'rw'), 'invalid fixture mount mode')
        run('/usr/bin/mount', '-t', 'ext4', '-o', f'{mode},nodev,nosuid,noexec', devices[name], str(root/name))

    def remount(name, mode):
        run('/usr/bin/mount', '-o', f'remount,{mode},nodev,nosuid,noexec', str(root/name))

    def detach(name):
        run('/usr/bin/umount', '-l', str(root/name))
        require(not (root/name).is_mount(), 'mount still visible')

    def exchange(command):
        require(proc is not None and proc.poll() is None, 'manager exited')
        result = subprocess.run([sys.executable, '-I', '-B', '-c', CLIENT,
                                 str(root/'ipc/manager.sock'), command],
                                **ordinary, capture_output=True, text=True, check=True, timeout=6)
        return result.stdout.splitlines()

    def status(expected):
        deadline = time.monotonic() + 25
        while True:
            actual = exchange('KSIPC/1 VOLUMES 0123456789abcdef\n')[0].split()[3:]
            if actual == expected:
                return
            require(time.monotonic() < deadline, f'expected {expected}, got {actual}')
            time.sleep(0.2)

    def query(expected):
        page = exchange('KSIPC/1 EVENTS 0123456789abcdef A - - - 0 0 -\n')
        require(page[0].split()[3] == expected, 'query must not claim incomplete evidence is complete')
        if expected == 'OK':
            require(len(page) == 2 and page[1].split()[0] == '1', 'original evidence ID changed')
        else:
            require(len(page) == 1, 'unavailable query returned evidence as complete')

    def stop():
        nonlocal proc
        if proc is not None:
            proc.send_signal(signal.SIGTERM)
            require(proc.wait(timeout=10) == 0, 'graceful shutdown')
            proc = None

    def start(stage, retention=None):
        nonlocal proc
        output.seek(0)
        output.truncate()
        command = configured_manager_command(root, manager, stage, retention)
        proc = subprocess.Popen(command, **ordinary, stdout=output, stderr=output)
        wait_ready(proc, output, f'volume manager startup {stage}')

    try:
        prepare_audit_access(root, manager, ordinary, uid, gid)
        phase = "disposable ext4 setup"
        for name in names:
            image = root / (name + '.img')
            with image.open('xb') as stream:
                stream.truncate(32 * 1024 * 1024)
            run('/usr/sbin/mkfs.ext4', '-q', '-F', str(image))
            devices[name] = run('/usr/sbin/losetup', '--find', '--show', str(image),
                                capture_output=True, text=True).stdout.strip()
            require(devices[name].startswith('/dev/loop'), 'unexpected loop device')
            (root/name).mkdir(mode=0o700)
            # The inherited 0077 umask would strip 0711 passed to mkdir.
            # Set the underlying mountpoint explicitly before covering it,
            # so later absence/substitution is visible to the ordinary user.
            (root/name).chmod(0o711)
            mount(name)
            (root/name).chmod(0o711)
            path(name).mkdir(mode=0o700)
            os.chown(path(name), uid, gid)
        for name in ('state', 'ipc', 'audit0', 'audit1'):
            (root/name).mkdir(mode=0o700)
            os.chown(root/name, uid, gid)
        subprocess.run([seed, '--ux18a-seed', str(path('raw0')), str(path('index0'))],
                       **ordinary, check=True, timeout=20)
        phase = "initial volume manager startup"
        start(0)
        status(['OK', '0', '0'])
        query('OK')
        phase = 'raw read-only rollover'
        remount('raw0', 'ro')
        status(['OK', '1', '0'])
        query('OK')
        phase = 'historical raw detachment and substitution'
        detach('raw0')
        path('raw0').mkdir(mode=0o700)
        os.chown(path('raw0'), uid, gid)
        # Demonstrate actual access to the empty replacement, not merely
        # refusal caused by an inaccessible underlying mountpoint.
        subprocess.run([sys.executable, '-I', '-B', '-c',
                        'import os, sys; p=sys.argv[1]; '
                        'sys.exit(0 if os.access(p, os.R_OK | os.W_OK | os.X_OK) '
                        'and not os.listdir(p) else 1)', str(path('raw0'))],
                       **ordinary, check=True, timeout=6)
        status(['DEGRADED', '1', '0'])
        query('UNAVAILABLE')
        require(not list(path('raw0').iterdir()), 'unexpected underlying replacement write')
        stop()
        phase = "degraded restart"
        start(1)
        status(['DEGRADED', '1', '0'])
        query('UNAVAILABLE')
        require(not list(path('raw0').iterdir()), 'unexpected replacement write after restart')
        phase = 'original read-only raw reconnection'
        mount('raw0', 'ro')
        status(['OK', '1', '0'])
        query('OK')
        phase = 'indexed read-only rollover'
        remount('index0', 'ro')
        status(['OK', '1', '1'])
        query('OK')
        phase = 'active indexed detachment'
        detach('index1')
        status(['DEGRADED', '1', '1'])
        query('UNAVAILABLE')
        phase = 'indexed projection reconstruction'
        remount('index0', 'rw')
        status(['OK', '1', '0'])
        query('OK')
        phase = 'complete raw pool detachment'
        detach('raw0')
        detach('raw1')
        status(['DEGRADED', '1', '0'])
        query('UNAVAILABLE')
        # Match the superblock mode when reconnecting a lazily detached
        # mount which may still have retained manager descriptors.
        phase = 'complete raw pool reconnection'
        mount('raw0', 'ro')
        mount('raw1', 'rw')
        status(['OK', '1', '0'])
        query('OK')
        phase = 'UX20-E operator protection and scheduled expiry'
        remount('raw0', 'rw')
        status(['OK', '1', '0'])
        prefix = 'KSIPC/1 PROTECT 0123456789abcdef '
        reference = 'a' * 64

        def protection(ref='-', manifest='-', revision='-', roles='-'):
            return exchange(f'{prefix}{manifest} 0 {ref} {revision} {roles}\n')[0].split()[3:]

        before = protection(reference)
        require(len(before) == 7 and before[0] == 'OK' and before[2:] == ['0', '0', '0', '0', '0'],
                'unprotected original generation')
        manifest = before[1]
        require(protection(reference, manifest, '0', '1')[3:] == ['1', '1', '1', '0'], 'reference placement')
        require(protection(reference, manifest, '0', '0') == ['REFUSED'], 'stale release refusal')
        stop()
        (root/'audit2').mkdir(mode=0o700)
        os.chown(root/'audit2', uid, gid)
        start(2, '1:1:0:0:0:0')
        query('OK')
        require(protection(reference)[3:] == ['1', '1', '1', '0'], 'durable reference before scheduled expiry')
        require(protection(reference, manifest, '1', '0')[3:] == ['2', '0', '0', '0'], 'explicit reference release')
        deadline = time.monotonic() + 45
        while protection(reference)[-1] != '1':
            require(proc.poll() is None and time.monotonic() < deadline, 'scheduled raw expiry deadline')
            time.sleep(0.25)
        query('OK')
        stop()
        retention_records = [json.loads(line)['event'] for line in (root/'audit2'/'service-audit.jsonl').read_text().splitlines()]
        require('retention_authorized' in retention_records and 'retention_reclaimed' in retention_records and
                'retention_hold_changed' in retention_records, 'scheduled retention and protection audit')
        print('UX20-E actual manager protected reference, scheduled expiry and historical IPC: PASS')
        phase = 'final shutdown and audit verification'

        records = [json.loads(line)['event'] for stage in (0, 1)
                   for line in (root/f'audit{stage}'/'service-audit.jsonl').read_text().splitlines()]
        require('storage_unavailable' in records and 'storage_recovered' in records and
                records.count('storage_rotated') >= 3, 'manager-confirmed recovery and rotation audit')
    except Exception:
        rc = None if proc is None else proc.poll()
        print(f'UX18-F fixture failed during {phase}; manager exit={rc}\n{manager_output(output)}',
              file=sys.stderr, flush=True)
        raise
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        output.close()
        errors = []
        for name in reversed(names):
            try:
                if (root/name).is_mount():
                    run('/usr/bin/umount', str(root/name))
            except (OSError, subprocess.SubprocessError) as error:
                errors.append(error)
        for name, device in devices.items():
            try:
                require(not (root/name).is_mount(), 'fixture mount still present')
                run('/usr/sbin/losetup', '-d', device)
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                errors.append(error)
        if errors or any((root/name).is_mount() for name in names):
            raise RuntimeError('fixture cleanup failed; disposable images retained')
        shutil.rmtree(root)
    print('UX18-F actual manager readonly rollover, mount loss, replacement refusal, degraded restart and reconnection: PASS')


if __name__ == '__main__':
    main()
