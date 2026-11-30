#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Prepare disposable LIVE6D.6 two-host qualification; never opens a socket or changes a firewall."""
import argparse
import hashlib
import ipaddress
import os
from pathlib import Path
import shlex
import stat
import subprocess

ENDPOINT = '11000000000000000000000000000000'
POLICY = 'v1;collector=authentication;allow-unit=ssh.service;permit=journal-identifiers;permit=auth-message;permit=buffering'


def require(condition, label):
    if not condition:
        raise ValueError(label)


def private(path):
    require(path.is_absolute() and path == path.resolve(), 'absolute nonsymlink path required')
    info = path.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            'private ordinary-user directory required')


def write_new(path, text):
    with path.open('x', encoding='ascii') as file:
        file.write(text + '\n')


def checked_binary(path):
    binary = path.resolve(strict=True)
    require(binary.is_file() and os.access(binary, os.X_OK), 'compiled executable required')
    return binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role', choices=('manager', 'agent'))
    parser.add_argument('--base', required=True, type=Path)
    parser.add_argument('--interface', required=True)
    parser.add_argument('--local', required=True)
    parser.add_argument('--peer', required=True)
    parser.add_argument('--prefix', required=True, type=int)
    parser.add_argument('--port', type=int, default=35484)
    parser.add_argument('--build', required=True, type=Path)
    parser.add_argument('--confirm-disposable-authorized-lan', action='store_true', required=True)
    args = parser.parse_args()
    require(os.geteuid() != 0, 'ordinary user required')
    os.umask(0o077)
    require(1 <= len(args.interface) <= 15 and args.interface.isascii() and all(c.isalnum() or c in '_-.' for c in args.interface), 'invalid interface')
    local, peer = ipaddress.IPv4Address(args.local), ipaddress.IPv4Address(args.peer)
    network = ipaddress.IPv4Network((str(local), args.prefix), strict=False)
    approved = tuple(ipaddress.IPv4Network(x) for x in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
    require(any(network.subnet_of(block) for block in approved) and 1 <= args.prefix <= 30 and
            peer in network and local != peer and all(x not in (network.network_address, network.broadcast_address) for x in (local, peer)), 'distinct private on-link hosts required')
    require(1024 <= args.port <= 65535 and args.port != 35483, 'unprivileged distinct TCP port required')
    base = args.base
    require(base.is_absolute() and base == base.resolve(), 'absolute nonsymlink base required')
    if args.role == 'manager':
        base.mkdir(mode=0o700)  # exclusive: no existing operational state may be overwritten
        private(base)
        for name in ('profile', 'agent', 'registry', 'store', 'schedule', 'alerts', 'ipc', 'device', 'device-evidence', 'audit'):
            (base/name).mkdir(mode=0o700)
        binary = checked_binary(args.build/'tests/knetsentry_enrollment_test')
        probe = checked_binary(args.build/'tests/knetsentry_alert_interface_test')
        manager = checked_binary(args.build/'apps/manager/knetsentryd')
        subprocess.run([binary, '--physical-fixture-seed', base], check=True, timeout=20)
        binding = ENDPOINT + (base/'agent/manager.pin').read_bytes().hex()
        require(len(binding) == 96, 'fixture pin length')
        subprocess.run([probe, '--initialize-operational', base/'store', base/'schedule', base/'alerts', binding], check=True, timeout=20)
        write_new(base/'profile/ingress.conf', f'KSI2 {args.interface} {local} {network.netmask} {args.port} {peer} {ENDPOINT} ssh.service')
        write_new(base/'device/device.conf', f'KSD1 allow-unauthenticated-udp 1 {args.interface} {local} {network.netmask} 35483 {peer}')
        command = [manager, '--ipc-dir', base/'ipc', '--audit-dir', base/'audit', '--enrollment-dir', base/'registry',
                   '--event-store-dir', base/'store', '--index-pending', 'yes', '--ingress-profile', base/'profile',
                   '--alert-dir', base/'alerts', '--alert-access', 'read', '--schedule-dir', base/'schedule', '--operational', 'yes',
                   '--device-profile', base/'device', '--device-evidence-dir', base/'device-evidence']
        print('Transfer ONLY the private agent directory securely to the approved endpoint. Verify its pin locally; never upload keys or evidence.')
    else:
        private(base)
        private(base/'agent')
        for name in ('agent.key', 'agent.der', 'root.der', 'manager.pin'):
            info = (base/'agent'/name).lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600, 'unsafe fixture credential')
        binding = ENDPOINT + (base/'agent/manager.pin').read_bytes().hex()
        require(len(binding) == 96, 'fixture pin length')
        agent = checked_binary(args.build/'apps/agent/knetsentry-agent')
        (base/'spool').mkdir(mode=0o700)
        write_new(base/'agent/delivery.conf', f'KSA2 {args.interface} {local} {network.netmask} {args.port} {peer} {binding} ssh.service {hashlib.sha256(POLICY.encode()).hexdigest()}')
        command = [agent, '--run', '--schema-version', '1', '--collectors', 'authentication', '--unit', 'ssh.service',
                   '--state-dir', base/'spool', '--buffer-for', binding, '--delivery-profile', base/'agent', '--privacy-policy', POLICY]
    print('Explicit foreground qualification command (run locally, do not publish):')
    print(shlex.join(map(str, command)))


if __name__ == '__main__':
    main()
