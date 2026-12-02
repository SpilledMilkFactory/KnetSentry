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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manager', type=Path, required=True)
    parser.add_argument('--seed', type=Path, required=True)
    args = parser.parse_args()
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
    root.chmod(0o711)
    devices = {}
    names = ('raw0', 'raw1', 'index0', 'index1')
    proc = None
    output = tempfile.TemporaryFile()

    def path(name):
        return root / name / 'store'

    def mount(name):
        run('/usr/bin/mount', '-t', 'ext4', '-o', 'nodev,nosuid,noexec', devices[name], str(root/name))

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

    def start(stage):
        nonlocal proc
        output.seek(0)
        output.truncate()
        command = [manager, '--storage-raw', str(path('raw0')), '--storage-index', str(path('index0')),
                   '--storage-raw-next', str(path('raw1')), '--storage-index-next', str(path('index1')),
                   '--storage-volume-state', str(root/'state'), '--ipc-dir', str(root/'ipc'),
                   '--audit-dir', str(root/f'audit{stage}'), '--index-pending', 'yes']
        if stage == 0:
            command += ['--storage-volume-init', 'yes']
        proc = subprocess.Popen(command, **ordinary, stdout=output, stderr=output)
        deadline = time.monotonic() + 20
        while b'"event":"manager_ready"' not in os.pread(output.fileno(), 65536, 0):
            require(proc.poll() is None and time.monotonic() < deadline, 'manager readiness')
            time.sleep(0.05)

    try:
        for name in names:
            image = root / (name + '.img')
            with image.open('xb') as stream:
                stream.truncate(32 * 1024 * 1024)
            run('/usr/sbin/mkfs.ext4', '-q', '-F', str(image))
            devices[name] = run('/usr/sbin/losetup', '--find', '--show', str(image),
                                capture_output=True, text=True).stdout.strip()
            require(devices[name].startswith('/dev/loop'), 'unexpected loop device')
            (root/name).mkdir(mode=0o711)
            mount(name)
            (root/name).chmod(0o711)
            path(name).mkdir(mode=0o700)
            os.chown(path(name), uid, gid)
        for name in ('state', 'ipc', 'audit0', 'audit1'):
            (root/name).mkdir(mode=0o700)
            os.chown(root/name, uid, gid)
        subprocess.run([seed, '--ux18a-seed', str(path('raw0')), str(path('index0'))],
                       **ordinary, check=True, timeout=20)
        start(0)
        status(['OK', '0', '0'])
        query('OK')
        remount('raw0', 'ro')
        status(['OK', '1', '0'])
        query('OK')
        detach('raw0')
        path('raw0').mkdir(mode=0o700)
        os.chown(path('raw0'), uid, gid)
        status(['DEGRADED', '1', '0'])
        query('UNAVAILABLE')
        require(not list(path('raw0').iterdir()), 'unexpected underlying replacement write')
        stop()
        start(1)
        status(['DEGRADED', '1', '0'])
        query('UNAVAILABLE')
        require(not list(path('raw0').iterdir()), 'unexpected replacement write after restart')
        mount('raw0')
        status(['OK', '1', '0'])
        query('OK')
        remount('index0', 'ro')
        status(['OK', '1', '1'])
        query('OK')
        detach('index1')
        status(['DEGRADED', '1', '1'])
        query('UNAVAILABLE')
        remount('index0', 'rw')
        status(['OK', '1', '0'])
        query('OK')
        detach('raw0')
        detach('raw1')
        status(['DEGRADED', '1', '0'])
        query('UNAVAILABLE')
        mount('raw0')
        mount('raw1')
        status(['OK', '1', '0'])
        query('OK')
        stop()
        records = [json.loads(line)['event'] for stage in (0, 1)
                   for line in (root/f'audit{stage}'/'service-audit.jsonl').read_text().splitlines()]
        require('storage_unavailable' in records and 'storage_recovered' in records and
                records.count('storage_rotated') >= 3, 'manager-confirmed recovery and rotation audit')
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
