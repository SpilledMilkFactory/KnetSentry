#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Explicit administrator-only LIVE2 isolated two-namespace packet regression."""
import argparse
import json
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import subprocess
import time

IP = '/usr/sbin/ip'
SETPRIV = '/usr/bin/setpriv'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def ip(*args):
    return subprocess.run([IP, *args], env=ENV, capture_output=True, text=True,
                          timeout=10, check=True).stdout


def links():
    return {item['ifname'] for item in json.loads(ip('-j', 'link', 'show'))}


def isolated(expected):
    require(links() == expected, 'unexpected interface inventory')
    require(all(not json.loads(ip('-j', family, 'route', 'show', 'default'))
                for family in ('-4', '-6')), 'unexpected default route')


def configure(name, address):
    ip('link', 'set', name, 'addrgenmode', 'none')
    ip('address', 'add', address, 'dev', name)
    ip('link', 'set', name, 'up')


def receive_line(process, deadline):
    require(process.stdout is not None, 'missing sensor pipe')
    data = bytearray()
    while time.monotonic() < deadline:
        if not select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        byte = os.read(process.stdout.fileno(), 1)
        require(byte and len(data) < 96, 'sensor exited or invalid output')
        if byte == b'\n':
            fields = data.decode('ascii').split(' ')
            require(len(fields) == 5 and all(field.isdecimal() for field in fields), 'invalid batch')
            values = tuple(map(int, fields))
            require(all(value <= 256 for value in values) and sum(values[:3]) <= values[4]
                    and values[3] <= sum(values[:3]), 'batch limit violated')
            return values
        data.extend(byte)
    raise RuntimeError('sensor batch timeout')


def peer(ready, proceed):
    try:
        os.unshare(os.CLONE_NEWNET)
        isolated({'lo'})
        os.write(ready, b'N')
        require(os.read(proceed, 1) == b'C', 'fixture setup cancelled')
        configure('kspeer2', '192.168.252.20/24')
        isolated({'lo', 'kspeer2'})
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as endpoint:
            endpoint.settimeout(15)
            endpoint.bind(('192.168.252.20', 35482))
            os.write(ready, b'R')
            payload, sender = endpoint.recvfrom(128)
            require(payload == b'isolated-live2-fixture', 'unexpected peer payload')
            endpoint.sendto(b'isolated-live2-reply', sender)
        os.read(proceed, 1)
        os._exit(0)
    except BaseException:
        os._exit(1)


def await_byte(descriptor, expected):
    require(select.select([descriptor], [], [], 10)[0] and os.read(descriptor, 1) == expected,
            'peer setup failed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--evidence-binary', type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), 'compiled helper required')
    evidence = args.evidence_binary.resolve(strict=True) if args.evidence_binary else None
    if evidence is not None:
        require(evidence.is_file() and os.access(evidence, os.X_OK), 'compiled evidence fixture required')
    require(os.geteuid() == 0, 'explicit administrator invocation required')
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    require(uid > 0 and gid > 0 and pwd.getpwuid(uid).pw_gid == gid, 'ordinary sudo caller required')
    original = os.stat('/proc/self/ns/net')
    os.unshare(os.CLONE_NEWNET)
    current = os.stat('/proc/self/ns/net')
    require((original.st_dev, original.st_ino) != (current.st_dev, current.st_ino), 'namespace unchanged')
    isolated({'lo'})
    ready_r, ready_w = os.pipe()
    proceed_r, proceed_w = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(ready_r)
        os.close(proceed_w)
        peer(ready_w, proceed_r)
    os.close(ready_w)
    os.close(proceed_r)
    sensor = None
    try:
        await_byte(ready_r, b'N')
        ip('link', 'add', 'kslive2', 'type', 'veth', 'peer', 'name', 'kspeer2')
        ip('link', 'set', 'kspeer2', 'netns', str(child))
        # Configure peer first; otherwise the selected veth may not be running.
        os.write(proceed_w, b'C')
        await_byte(ready_r, b'R')
        configure('kslive2', '192.168.252.10/24')
        isolated({'lo', 'kslive2'})
        index = socket.if_nametoindex('kslive2')
        args = [str(binary), '--approved-session', str(os.getpid()), 'kslive2', str(index),
                str(0xc0a8fc0a), str(0xffffff00)]
        denied = subprocess.run(args, user=uid, group=gid, extra_groups=[], env=ENV,
                                capture_output=True, timeout=5, check=False)
        require(denied.returncode != 0 and not denied.stdout, 'unprivileged capture unexpectedly enabled')
        # No file capability or system service installed by qualification.
        sensor = subprocess.Popen([SETPRIV, '--reuid', str(uid), '--regid', str(gid), '--clear-groups',
                                   '--inh-caps=-all,+net_raw', '--ambient-caps=-all,+net_raw',
                                   '--bounding-set=-all,+net_raw', *args], env=ENV,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  close_fds=True, bufsize=0)
        receive_line(sensor, time.monotonic() + 8)
        status = dict(line.split(':', 1) for line in Path(f'/proc/{sensor.pid}/status').read_text().splitlines() if ':' in line)
        require(all(int(status[key].strip(), 16) == 0 for key in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb')),
                'sensor retained capabilities')
        require(status['NoNewPrivs'].strip() == '1' and status['Seccomp'].strip() == '2', 'sensor not confined')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(5)
            client.bind(('192.168.252.10', 0))
            client.sendto(b'isolated-live2-fixture', ('192.168.252.20', 35482))
            require(client.recvfrom(128)[0] == b'isolated-live2-reply', 'fixture reply missing')
        udp = 0
        deadline = time.monotonic() + 7
        while udp < 2:
            batch = receive_line(sensor, deadline)
            require(batch[3] == 0, 'unexpected outside-prefix observation')
            udp += batch[1]
        if evidence is not None:
            subprocess.run([str(evidence), '--passive-fixture', *map(str, batch)], user=uid, group=gid,
                           extra_groups=[], env=ENV, close_fds=True, timeout=10, check=True)
        # Peer stays alive through link withdrawal; its namespace is private.
        ip('link', 'set', 'kslive2', 'down')
        require(sensor.wait(timeout=6) == 4, 'sensor did not fail closed on topology withdrawal')
        isolated({'lo', 'kslive2'})
    finally:
        if sensor is not None and sensor.poll() is None:
            sensor.kill()
            sensor.wait(timeout=5)
        os.close(ready_r)
        os.close(proceed_w)
        try:
            os.kill(child, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(child, 0)
    print('LIVE2 isolated inbound/outbound packet acquisition, capability drop, confinement and withdrawal: PASS')


if __name__ == '__main__':
    main()
