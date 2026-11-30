#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Explicit administrator qualification of actual manager UDP receipt and private ledger."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live_device_fixture import ENV, require, ip, isolated, configure, await_bytes


def wait_until(predicate, label, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise RuntimeError(label)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manager', required=True, type=Path)
    manager = parser.parse_args().manager.resolve(strict=True)
    require(os.geteuid() == 0, 'explicit administrator invocation required')
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    require(uid > 0 and gid > 0 and pwd.getpwuid(uid).pw_gid == gid, 'ordinary sudo caller required')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='ks44-', dir='/var/tmp') as name:
        base = Path(name)
        os.chown(base, uid, gid)
        for folder in ('profile', 'evidence', 'ipc', 'audit1', 'audit2', 'audit3'):
            path = base / folder
            path.mkdir(mode=0o700)
            os.chown(path, uid, gid)
        profile = base / 'profile/device.conf'
        profile.write_text('KSD1 allow-unauthenticated-udp 7 ksdev0 192.168.253.10 255.255.255.0 35483 192.168.253.20\n')
        os.chown(profile, uid, gid)
        ledger = base / 'evidence/device-observations-v1.bin'
        original = os.stat('/proc/self/ns/net')
        os.unshare(os.CLONE_NEWNET)
        current = os.stat('/proc/self/ns/net')
        require((original.st_dev, original.st_ino) != (current.st_dev, current.st_ino), 'namespace unchanged')
        isolated({'lo'})
        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(ready_r)
            os.close(go_w)
            try:
                os.unshare(os.CLONE_NEWNET)
                isolated({'lo'})
                os.write(ready_w, b'N')
                await_bytes(go_r, b'C')
                configure('ksdev1', '192.168.253.20/24')
                ip('address', 'add', '192.168.253.21/24', 'dev', 'ksdev1')
                isolated({'lo', 'ksdev1'})
                os.setgroups([])
                os.setgid(gid)
                os.setuid(uid)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as approved, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as denied:
                    approved.bind(('192.168.253.20', 0))
                    denied.bind(('192.168.253.21', 0))
                    target = ('192.168.253.10', 35483)
                    os.write(ready_w, b'R')
                    await_bytes(go_r, b'S')
                    approved.sendto(b'<134>synthetic body not retained', target)
                    approved.sendto(b'<134>synthetic repeat', target)
                    denied.sendto(b'<134>synthetic denied', target)
                    approved.sendto(b'<999>synthetic malformed', target)
                    os.write(ready_w, b'T')
                    await_bytes(go_r, b'S', 20)
                    approved.sendto(b'<11>synthetic restart', target)
                    os.write(ready_w, b'T')
                    await_bytes(go_r, b'Q')
                os._exit(0)
            except BaseException:
                os._exit(1)
        os.close(ready_w)
        os.close(go_r)
        proc = None
        def launch(audit):
            return subprocess.Popen([str(manager), '--ipc-dir', str(base / 'ipc'), '--audit-dir', str(base / audit),
                                     '--device-profile', str(base / 'profile'), '--device-evidence-dir', str(base / 'evidence')],
                                    user=uid, group=gid, extra_groups=[], env=ENV, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        def ready(process):
            data = bytearray()
            deadline = time.monotonic() + 8
            while b'"event":"manager_ready"' not in data:
                require(select.select([process.stderr], [], [], max(0, deadline - time.monotonic()))[0], 'manager readiness deadline')
                chunk = os.read(process.stderr.fileno(), 1024)
                require(chunk and len(data) < 8192, 'manager exited or diagnostic bound exceeded')
                data.extend(chunk)

        def verify(count):
            raw = ledger.read_bytes()
            st = ledger.stat()
            require(st.st_uid == uid and st.st_mode & 0o7777 == 0o600 and st.st_nlink == 1, 'unsafe ledger metadata')
            require(len(raw) == 128 * count, 'unexpected device record inventory')
            previous = bytes(32)
            for i in range(count):
                record = raw[i * 128:(i + 1) * 128]
                values = struct.unpack('>12Q', record[:96])
                require(values[0] == 0x4b53445544503101 and values[1] == i + 1 and values[2] > 0 and
                        values[3] == 7 and values[4] > 0 and values[5:7] == (0xc0a8fd14, 0xc0a8fd0a) and
                        0 < values[7] <= 65535 and values[8] == 35483 and
                        values[9:11] == ((16, 6) if i == 0 else (1, 3)) and
                        values[11] == len(b'<134>synthetic body not retained' if i == 0 else b'<11>synthetic restart'), 'invalid typed device record')
                require(hashlib.sha256(previous + record[:96]).digest() == record[96:], 'invalid device chain')
                previous = record[96:]
            return raw

        def audit_events(folder):
            raw = (base / folder / 'service-audit.jsonl').read_text()
            lines = raw.split('\n')[:-1]
            return [row['event'] for row in map(json.loads, lines) if row['event'].startswith('device_')]

        try:
            await_bytes(ready_r, b'N')
            ip('link', 'add', 'ksdev0', 'type', 'veth', 'peer', 'name', 'ksdev1')
            ip('link', 'set', 'ksdev1', 'netns', str(child))
            os.write(go_w, b'C')
            await_bytes(ready_r, b'R')
            configure('ksdev0', '192.168.253.10/24')
            isolated({'lo', 'ksdev0'})
            proc = launch('audit1')
            ready(proc)
            os.write(go_w, b'S')
            await_bytes(ready_r, b'T')
            wait_until(lambda: ledger.stat().st_size >= 128 and 'device_receipt_committed' in audit_events('audit1'), 'first durable receipt missing')
            time.sleep(1.2)
            first = verify(1)
            proc.terminate()
            proc.communicate(timeout=8)
            require(proc.returncode == 0, 'first shutdown failed')
            proc = launch('audit2')
            ready(proc)
            require(verify(1) == first, 'restart changed existing evidence')
            os.write(go_w, b'S')
            await_bytes(ready_r, b'T')
            wait_until(lambda: ledger.stat().st_size >= 256 and 'device_receipt_committed' in audit_events('audit2'), 'second durable receipt missing')
            final = verify(2)
            require(final[:128] == first, 'restart changed first record')
            for folder in ('audit1', 'audit2'):
                require(audit_events(folder) == ['device_ingress_authorized', 'device_receipt_authorized', 'device_receipt_committed'], 'unexpected audit ordering')
            profile.rename(profile.with_suffix('.withdrawn'))
            proc.communicate(timeout=8)
            require(proc.returncode == 1 and not (base / 'ipc/manager.sock').exists() and ledger.read_bytes() == final, 'profile withdrawal failed')
            profile.with_suffix('.withdrawn').rename(profile)
            # Corruption is deliberately applied only to this disposable ledger.
            damaged = final[:-1] + bytes([final[-1] ^ 1])
            ledger.write_bytes(damaged)
            proc = launch('audit3')
            proc.communicate(timeout=8)
            require(proc.returncode == 5 and ledger.read_bytes() == damaged and not (base / 'ipc/manager.sock').exists(), 'corrupted ledger not refused intact')
            os.write(go_w, b'Q')
            isolated({'lo', 'ksdev0'})
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=5)
            os.close(ready_r)
            os.close(go_w)
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(child, 0)
    print('LIVE6D.4.4 isolated manager UDP evidence, restart and withdrawal: PASS')


if __name__ == '__main__':
    main()
