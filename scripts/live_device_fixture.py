#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Explicit administrator-only LIVE6C two-namespace UDP ingress qualification."""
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
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def ip(*args):
    return subprocess.run([IP, *args], env=ENV, capture_output=True, text=True,
                          timeout=10, check=True).stdout


def isolated(expected):
    require({row['ifname'] for row in json.loads(ip('-j', 'link', 'show'))} == expected,
            'unexpected fixture interfaces')
    require(all(not json.loads(ip('-j', family, 'route', 'show', 'default'))
                for family in ('-4', '-6')), 'unexpected default route')


def configure(name, address):
    ip('link', 'set', name, 'addrgenmode', 'none')
    ip('address', 'add', address, 'dev', name)
    ip('link', 'set', name, 'up')


def await_bytes(fd, expected, seconds=10):
    deadline = time.monotonic() + seconds
    data = bytearray()
    while len(data) < len(expected):
        require(select.select([fd], [], [], max(0, deadline - time.monotonic()))[0],
                'fixture deadline expired')
        block = os.read(fd, len(expected) - len(data))
        require(block, 'fixture ended unexpectedly')
        data.extend(block)
    require(data == expected, 'unexpected fixture response')


def peer(ready, proceed):
    try:
        os.unshare(os.CLONE_NEWNET)
        isolated({'lo'})
        os.write(ready, b'N')
        await_bytes(proceed, b'C')
        configure('ksdev1', '192.168.253.20/24')
        ip('address', 'add', '192.168.253.21/24', 'dev', 'ksdev1')
        isolated({'lo', 'ksdev1'})
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as approved, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as denied:
            approved.bind(('192.168.253.20', 0))
            denied.bind(('192.168.253.21', 0))
            os.write(ready, b'R')
            await_bytes(proceed, b'S')
            target = ('192.168.253.10', 35483)
            approved.sendto(b'<134>synthetic gateway message', target)
            approved.sendto(b'<134>synthetic repeated message', target)
            denied.sendto(b'<134>synthetic unapproved message', target)
            approved.sendto(b'<999>synthetic malformed message', target)
            os.write(ready, b'T')
            await_bytes(proceed, b'Q')
        os._exit(0)
    except BaseException:
        os._exit(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), 'compiled fixture required')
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
    receiver = None
    try:
        await_bytes(ready_r, b'N')
        ip('link', 'add', 'ksdev0', 'type', 'veth', 'peer', 'name', 'ksdev1')
        ip('link', 'set', 'ksdev1', 'netns', str(child))
        os.write(proceed_w, b'C')
        await_bytes(ready_r, b'R')
        configure('ksdev0', '192.168.253.10/24')
        isolated({'lo', 'ksdev0'})
        receiver = subprocess.Popen([str(binary), '--device-fixture'], user=uid, group=gid,
                                    extra_groups=[], env=ENV, close_fds=True, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, bufsize=0)
        require(receiver.stdout is not None and receiver.stdin is not None, 'missing fixture pipes')
        await_bytes(receiver.stdout.fileno(), b'LIVE6C READY\n')
        os.write(proceed_w, b'S')
        await_bytes(ready_r, b'T')
        await_bytes(receiver.stdout.fileno(), b'LIVE6C WITHDRAW\n')
        ip('link', 'set', 'ksdev0', 'down')
        receiver.stdin.write(b'D')
        receiver.stdin.flush()
        await_bytes(receiver.stdout.fileno(), b'LIVE6C isolated authorized UDP ingress, rate limits and withdrawal: PASS\n')
        require(receiver.wait(timeout=5) == 0, 'receiver failed')
        isolated({'lo', 'ksdev0'})
        os.write(proceed_w, b'Q')
    finally:
        if receiver is not None and receiver.poll() is None:
            receiver.kill()
            receiver.wait(timeout=5)
        os.close(ready_r)
        os.close(proceed_w)
        try:
            os.kill(child, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(child, 0)
    print('LIVE6C isolated authorized UDP ingress, rate limits and withdrawal: PASS')


if __name__ == '__main__':
    main()
