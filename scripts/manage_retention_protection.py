#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Explicit same-user protection inspection or revision-checked change. No deletion command."""
import argparse
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import sys


def decimal(value):
    if not re.fullmatch(r'0|[1-9][0-9]{0,19}', value) or int(value) > 2**64 - 1:
        raise argparse.ArgumentTypeError('expected canonical unsigned integer')
    return value


def exchange(directory, payload):
    if os.geteuid() == 0 or not directory.is_absolute() or directory.resolve(strict=True) != directory:
        raise ValueError('expected private absolute ordinary-user IPC directory')
    state = directory.lstat()
    path = directory / 'manager.sock'
    target = path.lstat()
    if (not stat.S_ISDIR(state.st_mode) or stat.S_IMODE(state.st_mode) != 0o700 or state.st_uid != os.geteuid()
            or not stat.S_ISSOCK(target.st_mode) or stat.S_IMODE(target.st_mode) != 0o600 or target.st_uid != os.geteuid()):
        raise ValueError('unsafe local IPC path')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(str(path))
        pid, uid, gid = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if pid <= 0 or uid != os.geteuid() or gid != os.getegid():
            raise ValueError('manager peer refused')
        client.sendall(len(payload).to_bytes(4, 'big') + payload)
        with client.makefile('rb') as stream:
            header = stream.read(4)
            if len(header) != 4:
                raise ValueError('missing response')
            size = int.from_bytes(header, 'big')
            if not 0 < size <= 256:
                raise ValueError('invalid response size')
            data = stream.read(size)
            if len(data) != size or stream.read(1):
                raise ValueError('invalid response framing')
            return data.decode('ascii')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ipc_dir', type=Path)
    parser.add_argument('ordinal', type=decimal, help='zero-based sealed generation ordinal')
    parser.add_argument('--reference', default='-', help='64 lowercase hex reference ID; omit for generation-wide hold')
    parser.add_argument('--manifest', default='-', help='manifest ID returned by inspection')
    parser.add_argument('--revision', default='-', help='expected revision returned by inspection')
    parser.add_argument('--roles', choices=('0', '1', '2', '3'), default='-', help='0 release, 1 raw, 2 indexed, 3 both')
    parser.add_argument('--confirm', action='store_true', help='explicitly authorize the specified protection change')
    args = parser.parse_args()
    if args.reference != '-' and not re.fullmatch('[0-9a-f]{64}', args.reference):
        parser.error('invalid reference identifier')
    read = args.manifest == args.revision == args.roles == '-'
    if not read:
        if not args.confirm or not re.fullmatch('[0-9a-f]{32}', args.manifest) or args.roles == '-':
            parser.error('mutation requires manifest, revision, roles and --confirm')
        decimal(args.revision)
    token = secrets.token_hex(8)
    payload = f'KSIPC/1 PROTECT {token} {args.manifest} {args.ordinal} {args.reference} {args.revision} {args.roles}\n'.encode('ascii')
    data = exchange(args.ipc_dir, payload)
    pattern = rf'KSIPC/1 PROTECT {token} OK ([0-9a-f]{{32}}) ({args.ordinal}) (0|[1-9][0-9]{{0,19}}) ([0-3]) ([0-3]) ([0-3])\n'
    result = re.fullmatch(pattern, data)
    if not result or int(result[3]) > 2**64 - 1 or (not read and (result[1] != args.manifest or result[4] != args.roles or int(result[3]) not in (int(args.revision), int(args.revision) + 1))):
        raise ValueError('manager refused or outcome uncertain; inspect again, never assume protection')
    print(f'manifest={result[1]} ordinal={result[2]} revision={result[3]} roles={result[4]} effective={result[5]} expired={result[6]}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, argparse.ArgumentTypeError):
        print('Retention protection refused or uncertain; no success asserted.', file=sys.stderr)
        sys.exit(1)
