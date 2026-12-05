#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Administrator-requested private veth namespaces: actual TCP discovery and persistence."""
import argparse
import ipaddress
import os
from pathlib import Path
import pwd
import select
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live7_packet_fixture import ENV, LOCAL, PEER, ip, isolated, require
from live8_manager_fixture import audit_snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manager', required=True, type=Path)
    args = parser.parse_args()
    manager = args.manager.resolve(strict=True)
    require(os.geteuid() == 0, 'explicit administrator invocation required')
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    require(uid > 0 and gid > 0 and pwd.getpwuid(uid).pw_gid == gid, 'ordinary sudo caller required')
    original = os.stat('/proc/self/ns/net')
    os.unshare(os.CLONE_NEWNET)
    current = os.stat('/proc/self/ns/net')
    require((original.st_dev, original.st_ino) != (current.st_dev, current.st_ino), 'namespace unchanged')
    isolated({'lo'})
    ip('link', 'add', LOCAL, 'type', 'bridge')
    bridge_port = 'ksbrpeer'
    ip('link', 'add', bridge_port, 'type', 'veth', 'peer', 'name', PEER)
    ip('link', 'set', bridge_port, 'addrgenmode', 'none')
    ip('link', 'set', bridge_port, 'master', LOCAL)
    ip('link', 'set', bridge_port, 'up')
    # The peer IP MUST NOT be assigned inside the manager namespace: that
    # would be a local route, not an independent on-link discovery target.
    peer_code = '''import os,socket,subprocess,sys
os.unshare(os.CLONE_NEWNET)
print("READY",flush=True)
assert sys.stdin.readline()=="GO\\n"
for cmd in [("link","set",sys.argv[1],"addrgenmode","none"),("address","add","192.168.250.2/30","dev",sys.argv[1]),("link","set",sys.argv[1],"up")]:
    subprocess.run(["/usr/sbin/ip",*cmd],check=True,timeout=5)
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
    listener.bind(("192.168.250.2",41000)); listener.listen(4)
    print("LISTEN",flush=True)
    sys.stdin.read()
'''
    peer = subprocess.Popen(['/usr/bin/python3', '-I', '-u', '-c', peer_code, PEER], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, env=ENV, text=True)
    try:
        def ready(marker):
            require(select.select([peer.stdout], [], [], 10)[0] and peer.stdout.readline().strip() == marker,
                    'peer namespace setup failed')
        ready('READY')
        ip('link', 'set', PEER, 'netns', str(peer.pid))
        ip('link', 'set', LOCAL, 'addrgenmode', 'none')
        ip('address', 'add', '192.168.250.1/30', 'dev', LOCAL)
        ip('link', 'set', LOCAL, 'up')
        peer.stdin.write('GO\n'); peer.stdin.flush()
        ready('LISTEN')
        isolated({'lo', LOCAL, bridge_port})
        index = socket.if_nametoindex(LOCAL)
        scope = f'{LOCAL}:{index}:{int(ipaddress.IPv4Address("192.168.250.1"))}:4294967292@41000-41001'
        credentials = dict(user=uid, group=gid, extra_groups=[], env=ENV)
        with tempfile.TemporaryDirectory(prefix='ks-live9-discovery-', dir='/var/tmp') as work:
            base = Path(work); os.chown(base, uid, gid)
            for name in ('raw', 'index', 'manifest', 'ipc', 'audit-first', 'audit-restart'):
                path = base/name; path.mkdir(mode=0o700); os.chown(path, uid, gid)
            common = [str(manager), '--storage-raw', str(base/'raw'), '--storage-index', str(base/'index'),
                      '--storage-volume-state', str(base/'manifest'), '--index-pending', 'yes', '--ipc-dir', str(base/'ipc')]
            client = ('import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(3); '
                      's.connect(sys.argv[1]); b=sys.argv[2].encode()+b"\\n"; '
                      's.sendall(len(b).to_bytes(4,"big")+b); f=s.makefile("rb"); '
                      'n=int.from_bytes(f.read(4),"big"); assert 0<n<=16384; sys.stdout.buffer.write(f.read(n))')
            last_query_error = "no query attempted"
            def query(body):
                nonlocal last_query_error
                result = subprocess.run(['/usr/bin/python3', '-I', '-c', client, str(base/'ipc/manager.sock'), body],
                                        **credentials, capture_output=True, timeout=5)
                last_query_error = ("IPC frame received" if result.returncode == 0 else
                                    f"IPC client exit {result.returncode}: {result.stderr.decode(errors='replace')[-240:]}")
                return result.stdout if result.returncode == 0 else None
            def history():
                result = query('KSIPC/1 EVENTS 0123456789abcdef A 4 - lan-packet 0 0 -')
                if result is None:
                    return None
                rows = result.splitlines()
                require(rows and rows[0].split()[3] == b'OK', 'discovery history unavailable')
                records = {}
                for row in rows[1:]:
                    fields = row.split(); wire = bytes.fromhex(fields[9].decode('ascii'))
                    envelope, event = wire.splitlines(); parts = event.split()
                    require(envelope.startswith(b'KSNE/5 ') and parts[:2] == [b'KSNET/1', b'D'] and len(parts) == 7 and
                            int(parts[3]) == index and int(parts[4]) == int(ipaddress.IPv4Address('192.168.250.2')),
                            'unexpected discovery evidence')
                    port, outcome = map(int, parts[5:]); require(port not in records, 'duplicate discovery outcome')
                    records[port] = (int(fields[0]), outcome, wire)
                return records
            def wait_for(proc, condition, message):
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    require(proc.poll() is None, message + ': manager exited')
                    value = condition()
                    if value:
                        return value
                    time.sleep(0.05)
                raise RuntimeError(f'{message}: {last_query_error}')
            def stop(proc):
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        proc.kill(); proc.wait(timeout=5)
                require(proc.returncode == 0, 'manager did not stop cleanly')
            first_audit, restart_audit = base/'audit-first', base/'audit-restart'
            proc = subprocess.Popen(common + ['--storage-volume-init', 'yes', '--audit-dir', str(first_audit),
                                               '--lan-discovery', scope], **credentials)
            try:
                def completed():
                    reply = query('KSIPC/1 DISCOVERY 0123456789abcdef')
                    if not reply:
                        return None
                    fields = reply.split()
                    require(fields[:3] == [b'KSIPC/1', b'DISCOVERY', b'0123456789abcdef'] and len(fields) == 11,
                            'bad discovery accounting')
                    require(fields[3] != b'WITHDRAWN', 'discovery authorization withdrawn')
                    if fields[3] == b'COMPLETE':
                        return tuple(map(int, fields[4:]))
                    return None
                require(wait_for(proc, completed, 'discovery completion') == (2, 2, 1, 1, 0, 0, 2), 'unexpected coverage counts')
                first = wait_for(proc, history, 'discovery evidence')
                require(set(first) == {41000, 41001} and first[41000][1] == 1 and first[41001][1] == 2 and
                        first[41000][0] != first[41001][0], 'open/refused evidence missing')
            finally:
                stop(proc)
            first_bytes, first_session, first_events = audit_snapshot(first_audit, credentials)
            require({'discovery_authorized', 'discovery_completed', 'discovery_accounting_authorized'} <= first_events,
                    'discovery audit missing')
            proc = subprocess.Popen(common + ['--audit-dir', str(restart_audit)], **credentials)
            try:
                require(wait_for(proc, history, 'discovery restart query') == first, 'discovery history changed')
                require(not query('KSIPC/1 DISCOVERY 0123456789abcdef'), 'unrequested discovery rearm')
            finally:
                stop(proc)
            _, restart_session, restart_events = audit_snapshot(restart_audit, credentials)
            require(first_session != restart_session and not any(event.startswith('discovery_') for event in restart_events),
                    'discovery restart unexpectedly authorized')
            require(audit_snapshot(first_audit, credentials)[0] == first_bytes, 'original audit changed')
        isolated({'lo', LOCAL, bridge_port})
    finally:
        if peer.stdin:
            peer.stdin.close()
        try:
            peer.wait(timeout=5)
        except subprocess.TimeoutExpired:
            peer.kill(); peer.wait(timeout=5)
    print('LIVE9 actual isolated TCP discovery, coverage accounting and durable restart: PASS')


if __name__ == '__main__':
    main()
