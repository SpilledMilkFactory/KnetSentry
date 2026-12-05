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


# The peer namespace is fresh. Install the fixture-only filter atomically
# using the same newline-delimited nft command form as the M3 fixtures.
IPV6_FILTER = (
    'create table inet ksfixture\n'
    'create chain inet ksfixture input { type filter hook input priority 0; policy accept; }\n'
    'add rule inet ksfixture input ip6 daddr fd00:250::3 tcp dport { 41000, 41001 } drop\n'
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manager', required=True, type=Path)
    parser.add_argument('--ipv6', action='store_true', help='IPv6 candidate, greeting, filtered and unanswered host qualification')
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
v6=sys.argv[2]=="6"
if v6:
    for address in ("fd00:250::2/64","fd00:250::3/64"):
        subprocess.run(["/usr/sbin/ip","-6","address","add",address,"dev",sys.argv[1],"nodad"],check=True,timeout=5)
    subprocess.run(["/usr/sbin/nft","-f","-"],input=sys.argv[3],text=True,check=True,timeout=5)
with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,socket.SOCK_STREAM) as listener:
    listener.bind(("fd00:250::2" if v6 else "192.168.250.2",41000)); listener.listen(4)
    print("LISTEN",flush=True)
    if v6:
        listener.settimeout(15)
        connection,_=listener.accept()
        with connection:
            connection.sendall(b"SSH-2.0-synthetic-fixture\\r\\n")
    sys.stdin.read()
'''
    peer = subprocess.Popen(['/usr/bin/python3', '-I', '-u', '-c', peer_code, PEER, '6' if args.ipv6 else '4',
                             IPV6_FILTER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ENV, text=True)
    try:
        def ready(marker):
            readable = select.select([peer.stdout], [], [], 10)[0]
            received = peer.stdout.readline().strip() if readable else ''
            require(received == marker,
                    f'peer namespace setup failed: expected {marker}, received {received!r}, exit={peer.poll()}')
        ready('READY')
        ip('link', 'set', PEER, 'netns', str(peer.pid))
        ip('link', 'set', LOCAL, 'addrgenmode', 'none')
        ip('address', 'add', '192.168.250.1/30', 'dev', LOCAL)
        ip('link', 'set', LOCAL, 'up')
        if args.ipv6:
            ip('-6', 'address', 'add', 'fd00:250::1/64', 'dev', LOCAL, 'nodad')
        peer.stdin.write('GO\n'); peer.stdin.flush()
        ready('LISTEN')
        isolated({'lo', LOCAL, bridge_port})
        index = socket.if_nametoindex(LOCAL)
        scope = f'{LOCAL}:{index}:{int(ipaddress.IPv4Address("192.168.250.1"))}:4294967292@41000-41001'
        if args.ipv6:
            scope = scope.replace('@', '+fd00:250::/64@') + '@fd00:250::1;fd00:250::2,fd00:250::3,fd00:250::4'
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
                    if args.ipv6:
                        require(envelope.startswith(b'KSNE/8 ') and int(parts[3]) == index, 'unexpected IPv6 envelope')
                        if parts[:2] == [b'KSNET/1', b'I']:
                            require(len(parts) == 13 and parts[8:12] == [str(int('fd000250', 16)).encode(), b'0', b'0', b'3'] and
                                    int(parts[12]) != 0, 'wrong quiet neighbor evidence')
                            port, outcome = 0, 3
                        else:
                            require(parts[:2] in ([b'KSNET/1', b'E'], [b'KSNET/2', b'E']) and len(parts) in (14, 15) and
                                    parts[8:12] == [str(int('fd000250', 16)).encode(), b'0', b'0', b'2'], 'wrong IPv6 TCP target')
                            port, outcome = map(int, parts[12:14])
                            require((port == 41000 and parts[:2] == [b'KSNET/2', b'E'] and parts[14:] == [b'1']) or
                                    (port == 41001 and parts[:2] == [b'KSNET/1', b'E'] and len(parts) == 14), 'missing or false greeting signature')
                        require(port not in records, 'duplicate IPv6 discovery outcome')
                        records[port] = (int(fields[0]), outcome, wire)
                        continue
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
                expected = (6, 6, 1, 1, 4, 0, 2) if args.ipv6 else (2, 2, 1, 1, 0, 0, 2)
                require(wait_for(proc, completed, 'discovery completion') == expected, 'unexpected coverage counts')
                hosts = query('KSIPC/1 DISCOVERY_HOSTS 0123456789abcdef')
                expected_hosts = (3, 2, 1, 0, 0, 1, 0) if args.ipv6 else (1, 1, 0, 0, 0, 0, 0)
                require(hosts and hosts.split()[:4] == [b'KSIPC/1', b'DISCOVERY_HOSTS', b'0123456789abcdef', b'COMPLETE'] and
                        tuple(map(int, hosts.split()[4:])) == expected_hosts, f'host coverage mismatch: {hosts}')
                first = wait_for(proc, history, 'discovery evidence')
                require(set(first) == ({0, 41000, 41001} if args.ipv6 else {41000, 41001}) and first[41000][1] == 1 and first[41001][1] == 2 and
                        len({record[0] for record in first.values()}) == len(first), 'open/refused evidence missing')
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
    if args.ipv6:
        print('LIVE9 actual IPv6 discovery, greeting, quiet neighbor, uncertainty and durable restart: PASS')
    else:
        print('LIVE9 actual isolated TCP discovery, coverage accounting and durable restart: PASS')


if __name__ == '__main__':
    main()
