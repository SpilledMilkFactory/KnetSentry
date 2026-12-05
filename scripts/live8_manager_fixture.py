#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Explicit isolated administrator fixture: real helper to shared manager evidence."""
import argparse
import ipaddress
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live7_packet_fixture import ENV, LOCAL, PEER, frame, ip, isolated, membership, require


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manager', required=True, type=Path)
    parser.add_argument('--sensor', required=True, type=Path)
    args = parser.parse_args()
    manager, sensor = args.manager.resolve(strict=True), args.sensor.resolve(strict=True)
    require(os.geteuid() == 0, 'explicit administrator invocation required')
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    require(uid > 0 and gid > 0 and pwd.getpwuid(uid).pw_gid == gid, 'ordinary sudo caller required')
    original = os.stat('/proc/self/ns/net')
    os.unshare(os.CLONE_NEWNET)
    current = os.stat('/proc/self/ns/net')
    require((original.st_dev, original.st_ino) != (current.st_dev, current.st_ino), 'namespace unchanged')
    isolated({'lo'})
    ip('link', 'add', LOCAL, 'type', 'veth', 'peer', 'name', PEER)
    for name, mac in ((LOCAL, '02:00:00:00:00:17'), (PEER, '02:00:00:00:00:07')):
        ip('link', 'set', name, 'addrgenmode', 'none')
        ip('link', 'set', name, 'address', mac)
        ip('link', 'set', name, 'up')
    ip('address', 'add', '192.168.251.10/24', 'dev', LOCAL)
    isolated({'lo', LOCAL, PEER})
    index = socket.if_nametoindex(LOCAL)
    scope = f'{LOCAL}:{index}:{int(ipaddress.IPv4Address("192.168.251.10"))}:4294967040'
    with tempfile.TemporaryDirectory(prefix='ks-live8-', dir='/var/tmp') as work, tempfile.TemporaryDirectory(prefix='ks-live8-', dir='/usr/local') as authority:
        base, installed = Path(work), Path(authority)
        os.chown(base, uid, gid)
        os.chown(installed, 0, gid)
        installed.chmod(0o750)
        helper = installed / 'sensor'
        shutil.copyfile(sensor, helper)
        os.chown(helper, 0, gid)
        helper.chmod(0o750)
        subprocess.run(['/usr/sbin/setcap', 'cap_net_raw=ep', str(helper)], check=True, env=ENV, timeout=5)
        for name in ('raw', 'index', 'manifest', 'ipc', 'audit'):
            path = base / name
            path.mkdir(mode=0o700)
            os.chown(path, uid, gid)
        common = [str(manager), '--storage-raw', str(base/'raw'), '--storage-index', str(base/'index'),
                  '--storage-volume-state', str(base/'manifest'), '--index-pending', 'yes',
                  '--ipc-dir', str(base/'ipc'), '--audit-dir', str(base/'audit')]
        credentials = dict(user=uid, group=gid, extra_groups=[], env=ENV)
        query = ('import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(3); '
                 's.connect(sys.argv[1]); b=b"KSIPC/1 EVENTS 0123456789abcdef A 4 - lan-packet 0 0 -\\n"; '
                 's.sendall(len(b).to_bytes(4,"big")+b); f=s.makefile("rb"); '
                 'n=int.from_bytes(f.read(4),"big"); assert 0<n<=4096; sys.stdout.buffer.write(f.read(n))')
        def fetch():
            result = subprocess.run(['/usr/bin/python3', '-I', '-c', query, str(base/'ipc/manager.sock')],
                                    **credentials, capture_output=True, timeout=5)
            if result.returncode != 0:
                return None
            rows = result.stdout.splitlines()
            require(rows and rows[0].split()[3] == b'OK', 'historical query failed')
            observations = {}
            for row in rows[1:]:
                fields = row.split()
                require(len(fields) == 10 and fields[7:9] == [b'4', b'lan-packet'], 'typed metadata missing')
                wire = bytes.fromhex(fields[9].decode('ascii'))
                parts = wire.splitlines()
                require(len(parts) == 2 and parts[0].startswith(b'KSNE/1 '), 'bad envelope')
                values = parts[1].split()
                require(values[:2] == [b'KSNET/1', b'P'] and len(values) == 12, 'bad packet metadata')
                port = int(values[7])
                require(port not in observations, 'duplicate packet observation')
                observations[port] = (int(fields[0]), wire)
            return observations
        def wait_for(condition, process, message):
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                require(process.poll() is None, message + ': manager exited')
                value = condition()
                if value:
                    return value
                time.sleep(0.05)
            raise RuntimeError(message)
        def stop(process):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        proc = subprocess.Popen(common + ['--storage-volume-init', 'yes', '--lan-sensor', str(helper), '--lan-scope', scope], **credentials)
        try:
            wait_for(lambda: membership() == 1 and (base/'ipc/manager.sock').exists(), proc, 'sensor readiness')
            time.sleep(0.25)
            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sender:
                sender.bind((PEER, 0))
                for src, dst, port in [('192.168.251.20', '192.168.251.30', 41001),
                                       ('192.168.251.20', '203.0.113.5', 41002),
                                       ('198.51.100.7', '203.0.113.5', 41004)]:
                    data = frame(src, dst, '020000000099', port)
                    require(sender.send(data) == len(data), 'fixture send failed')
            def observed():
                result = fetch()
                if result is not None:
                    require(set(result) <= {41001, 41002}, 'unrelated packet admitted')
                    if set(result) == {41001, 41002}:
                        return result
                return None
            first = wait_for(observed, proc, 'durable network query')
            require(first[41001][0] != first[41002][0], 'duplicate evidence ID')
            ip('link', 'set', LOCAL, 'down')
            wait_for(lambda: membership() == 0, proc, 'membership withdrawal')
            require(fetch() == first, 'withdrawal altered durable evidence')
        finally:
            stop(proc)
        require(membership() == 0, 'membership leaked on stop')
        proc = subprocess.Popen(common, **credentials)
        try:
            require(wait_for(lambda: fetch(), proc, 'restart query') == first, 'restart changed historical metadata or IDs')
            require(membership() == 0, 'unrequested sensor rearm')
        finally:
            stop(proc)
        isolated({'lo', LOCAL, PEER})
    print('LIVE8 actual manager packet admission, historical query, withdrawal and restart: PASS')


if __name__ == '__main__':
    main()
