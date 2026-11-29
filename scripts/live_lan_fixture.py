#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Administrator-requested kernel metadata regression in a disposable network namespace."""
import argparse
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess

IP = '/usr/sbin/ip'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def ip(*args):
    return subprocess.run([IP, *args], env=ENV, capture_output=True, text=True,
                          timeout=10, check=True).stdout


def links():
    return {item['ifname'] for item in json.loads(ip('-j', 'link', 'show'))}


def no_default():
    require(all(json.loads(ip('-j', family, 'route', 'show', 'default')) == []
                for family in ('-4', '-6')), 'unexpected default route')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=Path)
    parser.add_argument('--evidence-binary', type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), 'compiled fixture required')
    evidence = args.evidence_binary.resolve(strict=True) if args.evidence_binary else None
    if evidence is not None:
        require(evidence.is_file() and os.access(evidence, os.X_OK), 'compiled evidence fixture required')
    require(os.geteuid() == 0, 'explicit administrator invocation required')
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    require(uid > 0 and gid > 0 and pwd.getpwuid(uid).pw_gid == gid, 'ordinary sudo caller required')
    old = os.stat('/proc/self/ns/net')
    os.unshare(os.CLONE_NEWNET)
    new = os.stat('/proc/self/ns/net')
    require((old.st_dev, old.st_ino) != (new.st_dev, new.st_ino) and links() == {'lo'}, 'namespace isolation failed')
    ip('link', 'add', 'kslive0', 'type', 'veth', 'peer', 'name', 'kslive1')
    ip('link', 'set', 'lo', 'up')
    for name, address in (('kslive0', '192.168.251.10/24'), ('kslive1', '192.168.251.20/24')):
        ip('link', 'set', name, 'addrgenmode', 'none')
        ip('address', 'add', address, 'dev', name)
        ip('link', 'set', name, 'up')
    require(links() == {'lo', 'kslive0', 'kslive1'}, 'unexpected fixture interfaces')
    no_default()
    # Static synthetic neighbor verifies actual kernel table parsing, not reachability.
    ip('neigh', 'replace', '192.168.251.30', 'lladdr', '02:00:00:00:00:30', 'nud', 'permanent', 'dev', 'kslive0')
    def run(mode):
        subprocess.run([str(binary), mode], user=uid, group=gid, extra_groups=[],
                       env=ENV, close_fds=True, timeout=10, check=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(2)
        listener.bind(('192.168.251.20', 0))
        listener.listen(1)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.bind(('192.168.251.10', 0))
            client.connect(listener.getsockname())
            accepted, _ = listener.accept()
            with accepted:
                run('--kernel-fixture')
                if evidence is not None:
                    subprocess.run([str(evidence), '--kernel-fixture'], user=uid, group=gid,
                                   extra_groups=[], env=ENV, close_fds=True, timeout=10, check=True)
                ip('link', 'set', 'kslive0', 'down')
                run('--kernel-fixture-denied')
    no_default()
    print('LIVE1 isolated real kernel metadata, unprivileged sampling and link withdrawal: PASS')


if __name__ == '__main__':
    main()
