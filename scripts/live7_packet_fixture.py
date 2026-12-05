#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Administrator-requested, isolated LIVE7 promiscuous acquisition qualification."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import pwd
import select
import socket
import struct
import subprocess
import time

IP = '/usr/sbin/ip'
SETPRIV = '/usr/bin/setpriv'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
LOCAL = 'kslive7'
PEER = 'kspeer7'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def ip(*args):
    return subprocess.run([IP, *args], env=ENV, capture_output=True, text=True,
                          timeout=10, check=True).stdout


def inventory():
    return {item['ifname'] for item in json.loads(ip('-j', 'link', 'show'))}


def isolated(expected):
    require(inventory() == expected, 'unexpected namespace interface inventory')
    require(all(not json.loads(ip('-j', family, 'route', 'show', 'default'))
                for family in ('-4', '-6')), 'unexpected default route')


def read_line(process, deadline):
    data = bytearray()
    while time.monotonic() < deadline:
        if not select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        value = os.read(process.stdout.fileno(), 1)
        require(value and len(data) < 255, f'LIVE7 sensor exited or malformed wire output (exit={process.poll()})')
        if value == b'\n':
            parts = data.decode('ascii').split(' ')
            require(parts[0] == 'KSNET/1' and len(parts) >= 2, 'bad wire prefix')
            require(all(p.isdecimal() and (p == '0' or not p.startswith('0')) for p in parts[2:]), 'bad numeric field')
            nums = tuple(map(int, parts[2:]))
            if parts[1] == 'C':
                require(len(nums) == 6 and 0 <= nums[1] <= nums[0] <= 256 and
                        sum(nums[1:4]) == nums[0] and 0 <= nums[5] <= nums[4] <= 0xffffffff, 'bad accounting turn')
            else:
                require(parts[1] == 'P' and len(nums) == 10, 'bad packet row')
            return parts[1], nums
        data.extend(value)
    raise RuntimeError('LIVE7 sensor response deadline')


def frame(source, destination, destination_mac, source_port, source_mac="020000000007", protocol=17):
    # Synthetic unicast traffic, never sent outside the private namespace.
    # No real packets, secrets or credentials enter this fixture.
    payload = b'LIVE7 synthetic payload must not cross the wire interface'
    transport = struct.pack('!HHHH', source_port, 443, 8 + len(payload), 0) + payload
    src = socket.inet_aton(source)
    dst = socket.inet_aton(destination)
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(transport), 1, 0, 64, protocol, 0, src, dst)
    checksum = sum(struct.unpack('!10H', header))
    while checksum >> 16:
        checksum = (checksum & 0xffff) + (checksum >> 16)
    header = header[:10] + struct.pack('!H', (~checksum) & 0xffff) + header[12:]
    return bytes.fromhex(destination_mac + source_mac + '0800') + header + transport


def membership():
    return json.loads(ip('-j', '-d', 'link', 'show', 'dev', LOCAL))[0]['promiscuity']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), 'compiled helper required')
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
    command = [str(binary), '--approved-lan-session', str(os.getpid()), LOCAL, str(index),
               str(int(ipaddress.IPv4Address('192.168.251.10'))), str(0xffffff00)]
    denied = subprocess.run(command, user=uid, group=gid, extra_groups=[], env=ENV,
                            capture_output=True, timeout=5, check=False)
    require(denied.returncode == 2 and not denied.stdout, 'unprivileged sensor unexpectedly enabled')
    baseline = membership()
    require(baseline == 0, 'fixture unexpectedly promiscuous')
    sensor = subprocess.Popen([SETPRIV, '--reuid', str(uid), '--regid', str(gid), '--clear-groups',
                               '--inh-caps=-all,+net_raw', '--ambient-caps=-all,+net_raw',
                               '--bounding-set=-all,+net_raw', *command], env=ENV,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              close_fds=True, bufsize=0)
    try:
        require(read_line(sensor, time.monotonic() + 8)[0] == 'C', 'initial heartbeat missing')
        status = dict(line.split(':', 1) for line in Path(f'/proc/{sensor.pid}/status').read_text().splitlines() if ':' in line)
        require(all(int(status[key].strip(), 16) == 0 for key in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb')),
                'sensor retained capabilities')
        require(status['NoNewPrivs'].strip() == '1' and status['Seccomp'].strip() == '2', 'sensor not confined')
        require(membership() == baseline + 1, 'socket-local promiscuous membership missing')
        cases = [
            ('192.168.251.20', '192.168.251.30', 41001, 0),
            ('192.168.251.20', '203.0.113.5', 41002, 1),
            ('198.51.100.7', '192.168.251.30', 41003, 2),
            ('198.51.100.7', '203.0.113.5', 41004, None),
        ]
        expected = {}
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sender:
            sender.bind((PEER, 0))
            for source, destination, port, scope in cases:
                data = frame(source, destination, '020000000099', port)
                require(sender.send(data) == len(data), 'synthetic frame transmission failed')
                if scope is not None:
                    expected[port] = (index, int(ipaddress.IPv4Address(source)), int(ipaddress.IPv4Address(destination)),
                                      17, port, 443, len(data) - 14, 3, scope)
            # Unknown protocol is counted only when its base header passes
            # the approved-prefix filter; neither case produces a packet row.
            for src, dst in [('192.168.251.20', '192.168.251.30'),
                             ('198.51.100.7', '203.0.113.5')]:
                data = frame(src, dst, '020000000099', 41006, protocol=99)
                require(sender.send(data) == len(data), 'unsupported synthetic frame send failed')
        # Also verify the new sensor's outgoing tap, independently of the
        # foreign-destination receive class used above.
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sender:
            sender.bind((LOCAL, 0))
            data = frame('192.168.251.10', '192.168.251.30', '020000000099', 41005, '020000000017')
            require(sender.send(data) == len(data), 'synthetic outgoing frame transmission failed')
            expected[41005] = (index, int(ipaddress.IPv4Address('192.168.251.10')),
                               int(ipaddress.IPv4Address('192.168.251.30')), 17, 41005, 443, len(data) - 14, 4, 0)
        observed = set()
        complete_turns = 0
        unsupported = 0
        accepted = 0
        kernel_packets = 0
        deadline = time.monotonic() + 8
        # Observe additional complete turns after positives; a queued negative
        # must never be published even if it falls in a subsequent turn.
        while True:
            kind, nums = read_line(sensor, deadline)
            if kind == 'C':
                unsupported += nums[2]
                accepted += nums[1]
                kernel_packets += nums[4]
                if observed == set(expected):
                    complete_turns += 1
                    if complete_turns >= 3:
                        break
                continue
            port = nums[5]
            require(port in expected and nums[0] > 0 and nums[1:] == expected[port], 'unexpected or malformed observation')
            require(port not in observed, 'duplicate synthetic observation')
            observed.add(port)
        require(unsupported == 1 and accepted == len(expected) and kernel_packets >= len(expected) + 1,
                'scoped unsupported/kernel accounting mismatch')
        ip('link', 'set', LOCAL, 'down')
        require(sensor.wait(timeout=6) == 4, 'sensor did not withdraw after topology change')
        require(membership() == baseline, 'promiscuous membership not withdrawn')
        isolated({'lo', LOCAL, PEER})
    finally:
        if sensor.poll() is None:
            sensor.kill()
            sensor.wait(timeout=5)
    print('LIVE7 actual isolated foreign-unicast scope, metadata, confinement and membership withdrawal: PASS')
    print('LIVE9 actual scoped unsupported and kernel capture accounting: PASS')


if __name__ == '__main__':
    main()
