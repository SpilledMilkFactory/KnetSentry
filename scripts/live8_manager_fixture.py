#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Explicit isolated administrator fixture: real helper to shared manager evidence."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live7_packet_fixture import ENV, LOCAL, PEER, frame, ip, isolated, membership, require


def audit_snapshot(directory, credentials):
    # Read the ordinary user's fixture output as that user, not as the
    # administrator driving the isolated network. Bound the short-session file.
    reader = ('import os,stat,sys; p=sys.argv[1]; '
              'assert os.listdir(p)==["service-audit.jsonl"]; '
              'fd=os.open(p+"/service-audit.jsonl",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK); '
              'st=os.fstat(fd); assert stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() '
              'and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=1048576; '
              'f=os.fdopen(fd,"rb"); data=f.read(1048577); assert len(data)==st.st_size; '
              'sys.stdout.buffer.write(data)')
    result = subprocess.run(['/usr/bin/python3', '-I', '-c', reader, str(directory)],
                            **credentials, capture_output=True, timeout=5, check=True)
    data = result.stdout
    require(data.endswith(b'\n'), 'incomplete audit record')
    rows = [json.loads(line) for line in data.splitlines()]
    require(rows and rows[0]['event'] == 'manager_starting' and rows[-1]['event'] == 'manager_stopped',
            'incomplete audit lifecycle')
    session = rows[0]['session']
    require(len(session) == 32 and all(row['session'] == session and row['sequence'] == sequence
            for sequence, row in enumerate(rows, 1)), 'audit session or sequence discontinuity')
    return data, session, {row['event'] for row in rows}


def require_unregistered_rates(socket_path, credentials):
    # A manager launched without capture/discovery consent does not register
    # accounting. Prove refusal on a real connection: a failed connect,
    # timeout or truncated frame is not evidence of refusal.
    refused_query = ('import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(3); '
                     's.connect(sys.argv[1]); b=b"KSIPC/1 NETWORK_RATES 0123456789abcdef\\n"; '
                     's.sendall(len(b).to_bytes(4,"big")+b); '
                     'sys.stdout.buffer.write(s.recv(1))')
    result = subprocess.run(['/usr/bin/python3', '-I', '-c', refused_query, str(socket_path)],
                            **credentials, capture_output=True, timeout=5)
    require(result.returncode == 0 and result.stdout == b'',
            f'unregistered rates not refused: exit={result.returncode}, '
            f'reply_bytes={len(result.stdout)}, error={result.stderr.decode(errors="replace")[-240:]}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manager', required=True, type=Path)
    parser.add_argument('--sensor', required=True, type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--addressless', action='store_true', help='explicit passive mirror-mode qualification')
    modes.add_argument('--multi', action='store_true', help='explicit addressed and mirror group qualification')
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
    if not args.addressless:
        ip('address', 'add', '192.168.251.10/24', 'dev', LOCAL)
    second, second_peer = 'kslive9', 'kspeer9'
    interfaces = {'lo', LOCAL, PEER}
    if args.multi:
        ip('link', 'add', second, 'type', 'veth', 'peer', 'name', second_peer)
        for name, mac in ((second, '02:00:00:00:00:19'), (second_peer, '02:00:00:00:00:09')):
            ip('link', 'set', name, 'addrgenmode', 'none')
            ip('link', 'set', name, 'address', mac)
            ip('link', 'set', name, 'up')
        interfaces.update((second, second_peer))
    isolated(interfaces)
    def memberships(expected):
        return membership() == expected and (not args.multi or
            json.loads(ip('-j', '-d', 'link', 'show', 'dev', second))[0]['promiscuity'] == expected)
    index = socket.if_nametoindex(LOCAL)
    scope = f'{LOCAL}:{index}:{int(ipaddress.IPv4Address("192.168.251.10"))}:4294967040'
    if args.addressless:
        scope = "mirror:" + scope
    second_index = socket.if_nametoindex(second) if args.multi else 0
    if args.multi:
        scope += f',mirror:{second}:{second_index}:{int(ipaddress.IPv4Address("192.168.250.10"))}:4294967040+fd00:250::/64'
    expected_ports = {41001, 41002, 41003, 41006, 41007, 41008, 41009, 41010} if args.multi else {41001, 41002}
    expected_count = len(expected_ports)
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
        for name in ('raw', 'index', 'manifest', 'ipc', 'audit-first', 'audit-restart'):
            path = base / name
            path.mkdir(mode=0o700)
            os.chown(path, uid, gid)
        common = [str(manager), '--storage-raw', str(base/'raw'), '--storage-index', str(base/'index'),
                  '--storage-volume-state', str(base/'manifest'), '--index-pending', 'yes',
                  '--ipc-dir', str(base/'ipc')]
        credentials = dict(user=uid, group=gid, extra_groups=[], env=ENV)
        query = ('import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(3); '
                 's.connect(sys.argv[1]); b=b"KSIPC/1 EVENTS 0123456789abcdef A 4 - lan-packet 0 0 -\\n"; '
                 's.sendall(len(b).to_bytes(4,"big")+b); f=s.makefile("rb"); '
                 'n=int.from_bytes(f.read(4),"big"); assert 0<n<=16384; sys.stdout.buffer.write(f.read(n))')
        accounting_query = query.replace('EVENTS 0123456789abcdef A 4 - lan-packet 0 0 -',
                                         'NETWORK 0123456789abcdef')
        def accounting():
            result = subprocess.run(['/usr/bin/python3', '-I', '-c', accounting_query, str(base/'ipc/manager.sock')],
                                    **credentials, capture_output=True, timeout=5)
            if result.returncode != 0:
                return None
            fields = result.stdout.split()
            require(len(fields) == 13 and fields[:3] == [b'KSIPC/1', b'NETWORK', b'0123456789abcdef'],
                    'bad accounting reply')
            counts = tuple(map(int, fields[4:]))
            require(counts[1] == sum(counts[2:5]) and counts[6] <= counts[5] and
                    counts[8] <= counts[7] <= counts[2], 'inconsistent accounting reply')
            return fields[3], counts
        rate_query = query.replace('EVENTS 0123456789abcdef A 4 - lan-packet 0 0 -',
                                   'NETWORK_RATES 0123456789abcdef')
        def rates():
            result = subprocess.run(['/usr/bin/python3', '-I', '-c', rate_query, str(base/'ipc/manager.sock')],
                                    **credentials, capture_output=True, timeout=5)
            if result.returncode != 0:
                return None
            fields = result.stdout.split()
            require(len(fields) == 11 and fields[:3] == [b'KSIPC/1', b'NETWORK_RATES', b'0123456789abcdef'],
                    'bad admission rate reply')
            counts = tuple(map(int, fields[4:]))
            require(fields[3] in (b'ACTIVE', b'STARTING', b'INACTIVE', b'WITHDRAWN') and
                    (1 <= counts[0] <= 60 if fields[3] == b'ACTIVE' else not any(counts)), 'invalid rate window')
            return fields[3], counts
        last_query_error = "no historical query attempted"
        def fetch():
            nonlocal last_query_error
            result = subprocess.run(['/usr/bin/python3', '-I', '-c', query, str(base/'ipc/manager.sock')],
                                    **credentials, capture_output=True, timeout=5)
            if result.returncode != 0:
                last_query_error = f"historical IPC client exit {result.returncode}: {result.stderr.decode(errors='replace')[-240:]}"
                return None
            last_query_error = "historical IPC frame received"
            rows = result.stdout.splitlines()
            require(rows and rows[0].split()[3] == b'OK', 'historical query failed')
            observations = {}
            for row in rows[1:]:
                fields = row.split()
                require(len(fields) == 10 and fields[7:9] == [b'4', b'lan-packet'], 'typed metadata missing')
                wire = bytes.fromhex(fields[9].decode('ascii'))
                parts = wire.splitlines()
                require(len(parts) == 2, 'bad envelope')
                values = parts[1].split()
                if args.multi and values[:2] == [b'KSNET/1', b'A']:
                    require(len(values) == 10 and parts[0].startswith(b'KSNE/4 ') and int(values[3]) == second_index and
                            int(values[4]) == int(ipaddress.IPv4Address('192.168.250.20')) and
                            int(values[5]) == int(ipaddress.IPv4Address('192.168.250.30')) and
                            int(values[6]) == int('020000000009', 16) and values[7:] == [b'0', b'1', b'1'], 'bad ARP metadata')
                    require(41006 not in observations, 'duplicate ARP observation')
                    observations[41006] = (int(fields[0]), wire)
                    continue
                if args.multi and values[:2] == [b'KSNET/1', b'V']:
                    require(len(values) == 18 and parts[0].startswith(b'KSNE/7 ') and int(values[3]) == second_index and
                            values[12:15] == [b'17', b'41007', b'443'], 'bad IPv6 metadata')
                    require(41007 not in observations, 'duplicate IPv6 observation')
                    observations[41007] = (int(fields[0]), wire)
                    continue
                if args.multi and values[:2] == [b'KSNET/1', b'N']:
                    require(len(values) == 19 and parts[0].startswith(b'KSNE/7 ') and int(values[3]) == second_index and
                            values[12:16] == [str(int('fd000250', 16)).encode(), b'0', b'0', b'48'] and
                            values[16:19] == [b'135', b'64', b'2'], 'bad scoped NDP metadata')
                    require(41010 not in observations, 'duplicate NDP observation')
                    observations[41010] = (int(fields[0]), wire)
                    continue
                if args.multi and values[:2] == [b'KSNET/2', b'P']:
                    port = int(values[7])
                    expected_tag = {41008: [b'33024', b'42'], 41009: [b'34984', b'40960']}
                    require(len(values) == 14 and port in expected_tag and values[-2:] == expected_tag[port] and
                            parts[0].startswith(b'KSNE/2 ') and int(values[3]) == second_index,
                            'bad VLAN provenance')
                    require(port not in observations, 'duplicate VLAN observation')
                    observations[port] = (int(fields[0]), wire)
                    continue
                require(values[:2] == [b'KSNET/1', b'P'] and len(values) == 12, 'bad packet metadata')
                port = int(values[7])
                expected_index = second_index if port == 41003 and args.multi else index
                prefix = b'KSNE/2 ' if args.addressless or (args.multi and port == 41003) else b'KSNE/1 '
                require(parts[0].startswith(prefix) and int(values[3]) == expected_index, 'bad sensor provenance')
                require(port not in observations, 'duplicate packet observation')
                observations[port] = (int(fields[0]), wire)
            return observations
        def wait_for(condition, process, message):
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                require(process.poll() is None, f'{message}: manager exited ({process.returncode})')
                value = condition()
                if value:
                    return value
                time.sleep(0.05)
            if message in ('durable network query', 'restart query'):
                raise RuntimeError(f'{message}: {last_query_error}; accounting={accounting()}')
            raise RuntimeError(message)
        def stop(process):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        # The production launcher allocates a fresh private audit directory per
        # manager process. Evidence roots persist; audit sessions must not reopen.
        first_audit, restart_audit = base/'audit-first', base/'audit-restart'
        proc = subprocess.Popen(common + ['--audit-dir', str(first_audit), '--storage-volume-init', 'yes',
                                          '--lan-sensor', str(helper), '--lan-scope', scope], **credentials)
        try:
            wait_for(lambda: memberships(1) and (base/'ipc/manager.sock').exists(), proc, 'sensor readiness')
            wait_for(lambda: accounting() and accounting()[0] == b'ACTIVE', proc, 'sensor active barrier')
            if args.multi:
                wait_for(lambda: rates() and rates()[0] == b'ACTIVE', proc, 'complete rate window readiness')
            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sender:
                sender.bind((PEER, 0))
                for src, dst, port in [('192.168.251.20', '192.168.251.30', 41001),
                                       ('192.168.251.20', '203.0.113.5', 41002),
                                       ('198.51.100.7', '203.0.113.5', 41004)]:
                    data = frame(src, dst, '020000000099', port)
                    require(sender.send(data) == len(data), 'fixture send failed')
            if args.multi:
                with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sender:
                    sender.bind((second_peer, 0))
                    data = frame('192.168.250.20', '192.168.250.30', '020000000099', 41003, '020000000009')
                    require(sender.send(data) == len(data), 'second sensor fixture send failed')
                with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as sender:
                    sender.bind((second_peer, 0))
                    mac = bytes.fromhex('020000000009')
                    arp = bytes.fromhex('ffffffffffff') + mac + bytes.fromhex('0806') + struct.pack(
                        '!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 1, mac, socket.inet_aton('192.168.250.20'),
                        bytes(6), socket.inet_aton('192.168.250.30')) + b'never retain this padding'
                    require(sender.send(arp) == len(arp), 'ARP fixture send failed')
                with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86dd)) as sender:
                    sender.bind((second_peer, 0))
                    udp = struct.pack('!HHHH', 41007, 443, 20, 0) + b'synthetic123'
                    ipv6 = bytes.fromhex('02000000009902000000000986dd') + struct.pack(
                        '!IHBB16s16s', 0x60000000, len(udp), 17, 64,
                        socket.inet_pton(socket.AF_INET6, 'fd00:250::20'), socket.inet_pton(socket.AF_INET6, 'fd00:250::30')) + udp
                    require(sender.send(ipv6) == len(ipv6), 'IPv6 fixture send failed')
                    target = socket.inet_pton(socket.AF_INET6, 'fd00:250::30')
                    ndp = struct.pack('!BBHI16s', 135, 0, 0, 0, target)
                    source = socket.inet_pton(socket.AF_INET6, 'fd00:250::20')
                    destination = socket.inet_pton(socket.AF_INET6, 'ff02::1:ff00:30')
                    pseudo = source + destination + struct.pack('!I3xB', len(ndp), 58) + ndp
                    checksum = sum(struct.unpack('!' + 'H' * (len(pseudo) // 2), pseudo))
                    while checksum >> 16:
                        checksum = (checksum & 0xffff) + (checksum >> 16)
                    ndp = ndp[:2] + struct.pack('!H', (~checksum) & 0xffff) + ndp[4:]
                    neighbor = bytes.fromhex('3333ff00003002000000000986dd') + struct.pack(
                        '!IHBB16s16s', 0x60000000, len(ndp), 58, 255, source, destination) + ndp
                    require(sender.send(neighbor) == len(neighbor), 'NDP fixture send failed')
                for tpid, tci, port in ((0x8100, 42, 41008), (0x88a8, 40960, 41009)):
                    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(tpid)) as sender:
                        sender.bind((second_peer, 0))
                        data = frame('192.168.250.20', '192.168.250.30', '020000000099', port, '020000000009')
                        tagged = data[:12] + struct.pack('!HH', tpid, tci) + data[12:]
                        require(sender.send(tagged) == len(tagged), 'VLAN fixture send failed')
                        outside = frame('198.51.100.7', '203.0.113.5', '020000000099', 41011, '020000000009')
                        outside = outside[:12] + struct.pack('!HH', tpid, tci) + outside[12:]
                        require(sender.send(outside) == len(outside), 'unrelated tagged fixture send failed')
            def observed():
                result = fetch()
                if result is not None:
                    require(set(result) <= expected_ports, 'unrelated packet admitted')
                    if set(result) == expected_ports:
                        return result
                return None
            first = wait_for(observed, proc, 'durable network query')
            require(len({entry[0] for entry in first.values()}) == expected_count, 'duplicate evidence ID')
            state, counts = wait_for(accounting, proc, 'capture accounting')
            require(state == b'ACTIVE' and counts[2] == expected_count and counts[7:9] == (expected_count, expected_count),
                    'manager durable accounting mismatch')
            if args.multi:
                ipv4_bytes = len(frame('192.168.251.20', '192.168.251.30', '020000000099', 41001)) - 14
                expected_rates = (0, 0, 1, ipv4_bytes, 5, 4 * ipv4_bytes + 60)
                def completed_rates():
                    value = rates()
                    if value and value[0] == b'ACTIVE' and value[1][1:] == expected_rates:
                        return value
                    return None
                wait_for(completed_rates, proc, 'complete confirmed indexed admission rates')
                # Sustained bounded bursts on the unsupported-header path.
                # No payload is retained and no extra durable evidence is written.
                start = time.monotonic()
                before = counts
                with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sender:
                    sender.bind((second_peer, 0))
                    data = frame('192.168.250.20', '192.168.250.30', '020000000099', 41012, '020000000009', protocol=99)
                    for _ in range(8):
                        for _ in range(128):
                            require(sender.send(data) == len(data), 'bounded unsupported burst send failed')
                        time.sleep(0.15)
                def progressed():
                    value = accounting()
                    if value and value[0] == b'ACTIVE' and value[1][3] > before[3] and value[1][5] >= before[5] + 1024:
                        return value
                    return None
                _, pressure = wait_for(progressed, proc, 'bounded burst accounting progress')
                require(pressure[7:9] == (expected_count, expected_count) and fetch() == first,
                        'unsupported burst produced durable payload or changed evidence')
                require(time.monotonic() - start < 20, 'bounded burst deadline exceeded')
                require(completed_rates(), 'unsupported burst changed transport rates')
                print(f'LIVE9 bounded burst accounting: packets={pressure[5]-before[5]}, drops={pressure[6]-before[6]}, unsupported={pressure[3]-before[3]}')
            # In mirror mode, gaining an address revokes the explicitly
            # addressless approval without needing to bring the interface down.
            if args.addressless:
                ip('address', 'add', '192.168.251.10/24', 'dev', LOCAL)
            else:
                ip('link', 'set', LOCAL, 'down')
            wait_for(lambda: memberships(0), proc, 'membership withdrawal')
            require(fetch() == first, 'withdrawal altered durable evidence')
            def withdrawn():
                value = accounting()
                return value if value and value[0] == b'WITHDRAWN' else None
            state, after = wait_for(withdrawn, proc, 'withdrawn accounting')
            require(state == b'WITHDRAWN' and after[7:9] == (expected_count, expected_count), 'withdrawal accounting changed')
            if args.multi:
                require(rates() == (b'WITHDRAWN', (0,) * 7), 'withdrawn rates remained available')
        finally:
            stop(proc)
        require(proc.returncode == 0, f'first manager shutdown failed ({proc.returncode})')
        require(membership() == 0 and memberships(0), 'membership leaked on stop')
        first_bytes, first_session, first_events = audit_snapshot(first_audit, credentials)
        require({'network_observation_authorized', 'network_observation_withdrawn', 'events_authorized', 'network_accounting_authorized'} <= first_events,
                'first session audit evidence missing')
        proc = subprocess.Popen(common + ['--audit-dir', str(restart_audit)], **credentials)
        try:
            require(wait_for(lambda: fetch(), proc, 'restart query') == first, 'restart changed historical metadata or IDs')
            require(memberships(0), 'unrequested sensor rearm')
            if args.multi:
                require_unregistered_rates(base/'ipc/manager.sock', credentials)
        finally:
            stop(proc)
        require(proc.returncode == 0, f'restarted manager shutdown failed ({proc.returncode})')
        restart_bytes, restart_session, restart_events = audit_snapshot(restart_audit, credentials)
        require(restart_bytes and restart_session != first_session, 'audit session reused on restart')
        require('events_authorized' in restart_events and not any(event.startswith('network_observation_')
                for event in restart_events), 'restart audit indicates unexpected sensor activity')
        if args.multi:
            require('request_rejected' in restart_events and 'network_accounting_authorized' not in restart_events,
                    'restart did not audit unregistered accounting refusal')
        require(audit_snapshot(first_audit, credentials)[0] == first_bytes, 'first audit session modified on restart')
        isolated(interfaces)
    print('LIVE8 actual manager packet admission, historical query, withdrawal and restart: PASS')
    print('LIVE9 actual audited capture and durable admission accounting: PASS')
    if args.multi:
        print('LIVE9 actual coordinated sensor group, distinct provenance and group withdrawal: PASS')
        print('LIVE9 actual VLAN, scoped NDP and bounded burst accounting: PASS')
        print('LIVE10 actual confirmed admission rates, unsupported exclusion and withdrawal: PASS')
    if args.addressless:
        print('LIVE9 actual addressless observation, durable provenance and address-change withdrawal: PASS')


if __name__ == '__main__':
    main()
