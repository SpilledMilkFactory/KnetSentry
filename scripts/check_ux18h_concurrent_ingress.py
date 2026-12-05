#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Privileged isolated two-peer TCP/TLS workload; all evidence and keys disposable."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import resource
import signal
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager

sys.path.insert(0, str(Path(__file__).resolve().parent))
from live_device_fixture import ENV, require, ip, isolated, configure, await_bytes
from ux19_direct_operational_fixture import (
    DRIVERS, DIRECT_ROLES, bounded_file, direct_references, hex_string,
    mounted_direct_storage, preview_and_desktop, reference_selftest, sha,
    LIVE_REPLACEMENT_ATTEMPTS,
)

TOTAL = 160
# Separate independent workloads; each restart retains its own configured port.
INGRESS_PORT = 35484
RETENTION_PORT = 35485
ENDPOINTS = ('11' + '0' * 30, '12' + '0' * 30)
REQUEST = 'KSIPC/1 EVENTS 0123456789abcdef A - - - 0 0 -\n'
STATUS = 'KSIPC/1 VOLUMES 0123456789abcdef\n'
# The quota seal may synchronously verify and publish an entire generation on
# real media. Only that read-only observation gets a larger per-call budget.
IPC_SECONDS = 5.0
QUOTA_IPC_SECONDS = 20.0
QUERY = """import socket, sys, time
stage = 'setup'
try:
    budget = float(sys.argv[3])
    if not 0 < budget <= 20:
        raise ValueError('invalid IPC budget')
    deadline = time.monotonic() + budget
    with socket.socket(socket.AF_UNIX) as s:
        def remaining():
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError('IPC deadline elapsed')
            s.settimeout(left)
        def exact(n):
            data = bytearray()
            while len(data) < n:
                remaining()
                chunk = s.recv(n - len(data))
                if not chunk:
                    raise EOFError('short IPC frame')
                data.extend(chunk)
            return bytes(data)
        stage = 'connect'
        remaining()
        s.connect(sys.argv[1])
        stage = 'send'
        b = bytes.fromhex(sys.argv[2])
        remaining()
        s.sendall(len(b).to_bytes(4, 'big') + b)
        stage = 'response header'
        n = int.from_bytes(exact(4), 'big')
        if not 0 < n <= 4096:
            raise ValueError('invalid IPC frame length')
        stage = 'response body'
        p = exact(n)
        sys.stdout.buffer.write(p)
except (OSError, EOFError, ValueError) as error:
    print(f'{stage}: {type(error).__name__}: {error}', file=sys.stderr)
    sys.exit(1)
"""


def ingress_profile(port):
    require(port in (INGRESS_PORT, RETENTION_PORT), 'fixture ingress port')
    return (f'KSI3 ksrecv0 192.168.253.10 255.255.255.0 {port} 2 '
            f'192.168.253.20 {ENDPOINTS[0]} authentication ssh.service '
            f'192.168.253.22 {ENDPOINTS[1]} authentication ssh.service\n')


# Run the exact non-reusing bind as the ordinary fixture user, inside the
# already verified network namespace. No listen, connect or fallback.
BIND_PROBE = """import socket, sys
try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, sys.argv[3].encode('ascii') + b'\\0')
        sock.bind((sys.argv[1], int(sys.argv[2])))
except OSError as error:
    print(f'listener bind probe: errno={error.errno} ({error.strerror})', file=sys.stderr)
    sys.exit(1)
"""


def listener_bind_probe(address, port, device, ordinary):
    return subprocess.run(['/usr/bin/python3', '-I', '-B', '-c', BIND_PROBE,
                           address, str(port), device], **ordinary, capture_output=True,
                          text=True, timeout=5)


def retention_listener_selftest():
    import socket
    # The production listener must not use address/port reuse. Exercise the
    # kernel's active-close TIME_WAIT path, not a mocked EADDRINUSE. Ephemeral
    # loopback ports keep this early test independent of local services.
    require(INGRESS_PORT != RETENTION_PORT and
            ingress_profile(INGRESS_PORT).split()[4] == str(INGRESS_PORT) and
            ingress_profile(RETENTION_PORT).split()[4] == str(RETENTION_PORT) and
            ingress_profile(INGRESS_PORT).split()[5:] == ingress_profile(RETENTION_PORT).split()[5:],
            'independent fixture listeners preserve peers and authorization')
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server, \
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client, \
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as alternate:
        server.settimeout(3); client.settimeout(3)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'lo\0')
        alternate.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'lo\0')
        server.bind(('127.0.0.1', 0)); server.listen(1)
        address, port = server.getsockname()
        alternate.bind(('127.0.0.1', 0))
        other_port = alternate.getsockname()[1]
        require(port != other_port, 'distinct loopback listener ports')
        occupied = listener_bind_probe(address, port, 'lo', {})
        require(occupied.returncode == 1 and f'errno={errno.EADDRINUSE} ' in occupied.stderr,
                'non-reusing listener refuses an active listener')
        client.connect((address, port))
        accepted, _ = server.accept()
        with accepted:
            accepted.settimeout(3)
            accepted.shutdown(socket.SHUT_WR)
            require(client.recv(1) == b'', 'server active close')
            client.shutdown(socket.SHUT_WR)
            require(accepted.recv(1) == b'', 'completed TCP close')
        server.close()
        same = listener_bind_probe(address, port, 'lo', {})
        require(same.returncode == 1 and f'errno={errno.EADDRINUSE} ' in same.stderr,
                'non-reusing listener refuses residual TCP state')
        alternate.close()
        fresh = listener_bind_probe(address, other_port, 'lo', {})
        require(fresh.returncode == 0, 'independent listener probe: ' + fresh.stderr[:256])
    print('UX20-F independent listener ports and non-reusing TCP bind selftest: PASS', flush=True)


def fixture_exchange(path, command, ordinary, timeout=IPC_SECONDS):
    require(0 < timeout <= QUOTA_IPC_SECONDS, 'IPC timeout bound')
    require(timeout <= IPC_SECONDS or command == STATUS, 'extended IPC wait is read-only VOLUMES only')
    started = time.monotonic()
    try:
        result = subprocess.run(['/usr/bin/python3', '-I', '-c', QUERY, str(path),
                                 command.encode('ascii').hex(), str(timeout)],
                                **ordinary, capture_output=True, timeout=timeout + 2)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f'manager IPC {command.split()[1]} subprocess deadline ({timeout:.3f}s)') from error
    elapsed = time.monotonic() - started
    if result.returncode != 0:
        detail = result.stderr.decode('utf-8', errors='replace').strip()[:512]
        raise RuntimeError(f'manager IPC {command.split()[1]} exit={result.returncode} '
                           f'elapsed={elapsed:.3f}s budget={timeout:.3f}s: {detail or "no diagnostic"}')
    if elapsed > IPC_SECONDS:
        print(f'UX18-H slow IPC observation: {command.split()[1]} elapsed={elapsed:.3f}s '
              f'budget={timeout:.3f}s (not a production latency guarantee)', flush=True)
    return result.stdout.decode('ascii').splitlines()


def volume_status(lines):
    require(len(lines) == 1, 'manager VOLUMES reply line count')
    fields = lines[0].split()
    require(len(fields) == 6 and fields[:3] == STATUS.split() and
            fields[3] in ('OK', 'PENDING', 'DEGRADED', 'REFUSED') and
            all(v.isascii() and v.isdecimal() and len(v) <= 3 and
                str(int(v)) == v and int(v) < 128 for v in fields[4:]),
            'manager VOLUMES reply shape')
    return fields[3:]


def ipc_selftest():
    # Actual ordinary-user Unix socket and subprocess, no manager or mounts.
    import socket
    import threading

    def trial(reply, pause, timeout, failure=None):
        with tempfile.TemporaryDirectory(prefix='ks-ux20-ipc-', dir='/var/tmp') as root:
            path = Path(root)/'socket'
            with socket.socket(socket.AF_UNIX) as server:
                server.bind(str(path)); server.listen(1); server.settimeout(3)
                errors = []

                def serve():
                    try:
                        with server.accept()[0] as conn:
                            conn.settimeout(2)
                            with conn.makefile('rb') as stream:
                                n = int.from_bytes(stream.read(4), 'big')
                                require(n == len(STATUS) and stream.read(n) == STATUS.encode('ascii'),
                                        'IPC selftest request')
                            time.sleep(pause)
                            if reply:
                                conn.sendall(reply)
                    except BaseException as error:
                        errors.append(error)

                worker = threading.Thread(target=serve)
                worker.start()
                try:
                    try:
                        result = fixture_exchange(path, STATUS, {}, timeout)
                    except RuntimeError as error:
                        require(failure is not None and failure in str(error), 'unexpected IPC selftest failure')
                    else:
                        require(failure is None and volume_status(result) == ['OK', '0', '0'],
                                'unexpected IPC selftest success')
                finally:
                    worker.join(4)
                    require(not worker.is_alive() and not errors, 'IPC selftest server failure')

    body = b'KSIPC/1 VOLUMES 0123456789abcdef OK 0 0\n'
    trial(len(body).to_bytes(4, 'big') + body, 0.3, 2)
    trial(b'', 0.3, 0.1, 'response header: TimeoutError')
    trial(b'\x00\x00', 0, 2, 'response header: EOFError')
    trial((4097).to_bytes(4, 'big'), 0, 2, 'invalid IPC frame length')
    trial((10).to_bytes(4, 'big') + b'x', 0, 2, 'response body: EOFError')
    for lines in ([], ['KSIPC/1 VOLUMES wrong OK 0 0'], ['KSIPC/1 VOLUMES 0123456789abcdef OK 128 0']):
        try:
            volume_status(lines)
        except RuntimeError:
            pass
        else:
            raise RuntimeError('malformed VOLUMES reply accepted')
    try:
        fixture_exchange(Path('/nonexistent'), 'KSIPC/1 ROTATE 0123456789abcdef 0 0\n', {}, QUOTA_IPC_SECONDS)
    except RuntimeError as error:
        require('read-only VOLUMES only' in str(error), 'mutation wait guard')
    else:
        raise RuntimeError('extended mutation wait accepted')
    print('UX20-E bounded rollover IPC observation and transport diagnostics selftest: PASS (local sockets, no manager or mounts)', flush=True)


def audit_events(base):
    paths = sorted(base.glob('service-audit*.jsonl'))
    # A concurrent append can expose an incomplete final line. It is never
    # treated as a committed receipt. The final stopped-manager proof is strict.
    return [json.loads(line)['event'] for path in paths
            for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b'\n')]


def catalog_records(state, paths=None, driver=None, direct_roles=DIRECT_ROLES, *, allow_bootstrap=False, live=False):
    """Normalize the bound V3 bootstrap and V5 paged generation inventory.

    V3 is allowed only for live receipt counting before the first transition.
    Rendered handoff and final reconciliation still require a paged V5 catalog.
    """
    manifest = bounded_file(state/'volumes.v1', 256 * 1024, live_replace=live)
    checksum, body = manifest.split(b'\n', 1)
    require(hashlib.sha256(body).hexdigest().encode() == checksum and body.endswith(b'\n'), 'manifest digest')
    lines = body.decode('ascii').split('\n')[:-1]
    require(len(lines) >= 4 and hex_string(lines[1], 32), 'catalog manifest header')

    policy = lines[2].split(':')
    require(len(policy) == 7 and policy[0] == '128' and
            all(v.isascii() and v.isdecimal() and len(v) <= 20 and str(int(v)) == v and int(v) < 2**64
                for v in policy), 'catalog fixture policy')

    def binding(value):
        return hex_string(value.removeprefix('d:'), 64)

    def obj(digest):
        require(hex_string(digest, 64), 'object name')
        data = bounded_file(state/'transition-history'/digest, 64 * 1024)
        require(hashlib.sha256(data).hexdigest() == digest and data.endswith(b'\n'), 'catalog object digest')
        return data.decode('ascii').split('\n')[:-1]

    if lines[0] == 'KNETSENTRY-VOLUMES-V3':
        require(allow_bootstrap and driver in DRIVERS and paths is not None,
                'catalog manifest: V3 only allowed for live direct bootstrap')
        # The production configured owner preserves one bound inline entry
        # until the first transition. Never turn an absent/invalid catalog
        # into an empty receipt inventory.
        require(len(lines) >= 14 and lines[3] == '1' and lines[4:6] == ['0', '0'] and
                lines[11:14] == ['-', '-', '0'], 'UX19 V3 bootstrap shape')
        records = [['KNETSENTRY-GENERATION-1', '0', *lines[4:11]]]
        tail = lines[14:]
        require(len(tail) == 1 + 2*len(paths) and tail[0] == str(len(paths)), 'UX19 V3 parent pin inventory')
        pins = dict(zip(tail[1::2], tail[2::2]))
        require(len(pins) == len(paths) and set(pins) == {str(path) for path in paths.values()}, 'UX19 V3 parent pin scope')
        for key, path in paths.items():
            pin = pins[str(path)]
            require(binding(pin) and pin.startswith('d:') == (key in direct_roles), 'UX19 V3 parent pin classification')
    else:
        require(len(lines) >= 6 and lines[0] == 'KNETSENTRY-VOLUMES-V5' and lines[3] == 'B', 'catalog manifest')
        count = int(lines[4])
        require(1 <= count <= 32 and str(count) == lines[4], 'small workload catalog')
        page = obj(lines[5])
        require(page[:3] == ['KNETSENTRY-GENERATION-CATALOG-1', '0', '0'] and len(page) == count + 3, 'catalog page')
        records = [obj(digest) for digest in page[3:]]

    for ordinal, record in enumerate(records):
        lengths = {'KNETSENTRY-GENERATION-1': 9, 'KNETSENTRY-GENERATION-2': 10, 'KNETSENTRY-GENERATION-3': 12, 'KNETSENTRY-GENERATION-4': 13, 'KNETSENTRY-GENERATION-5': 15}
        v9 = bool(record) and record[0] == 'KNETSENTRY-GENERATION-9'
        v8 = v9 or (bool(record) and record[0] == 'KNETSENTRY-GENERATION-8')
        v7 = v8 or (bool(record) and record[0] == 'KNETSENTRY-GENERATION-7')
        references = bool(record) and record[0] in ('KNETSENTRY-GENERATION-6', 'KNETSENTRY-GENERATION-7', 'KNETSENTRY-GENERATION-8', 'KNETSENTRY-GENERATION-9')
        require(bool(record) and (len(record) == lengths.get(record[0]) or (references and (34 <= len(record) <= 162 if v9 else 28 <= len(record) <= 156 if v8 else 25 <= len(record) <= 153 if v7 else 17 <= len(record) <= 145))) and record[1] == str(ordinal) and
                hex_string(record[6], 32) and binding(record[7]) and binding(record[8]), 'generation record')
        if record[0] in ('KNETSENTRY-GENERATION-4', 'KNETSENTRY-GENERATION-5', 'KNETSENTRY-GENERATION-6', 'KNETSENTRY-GENERATION-7', 'KNETSENTRY-GENERATION-8', 'KNETSENTRY-GENERATION-9'):
            require(ordinal + 1 < len(records) and hex_string(record[9], 64) and
                    (record[10] == '-' or hex_string(record[10], 64)) and
                    record[11].isascii() and record[11].isdecimal() and len(record[11]) <= 20 and
                    (record[12] == '-' or hex_string(record[12], 64) or
                     (record[0] in ('KNETSENTRY-GENERATION-5', 'KNETSENTRY-GENERATION-6', 'KNETSENTRY-GENERATION-7', 'KNETSENTRY-GENERATION-8', 'KNETSENTRY-GENERATION-9') and record[12] == 'none')), 'generation-local commitment root shape')
        if record[0] in ('KNETSENTRY-GENERATION-5', 'KNETSENTRY-GENERATION-6', 'KNETSENTRY-GENERATION-7', 'KNETSENTRY-GENERATION-8', 'KNETSENTRY-GENERATION-9'):
            require(record[13].isascii() and record[13].isdecimal() and len(record[13]) <= 20 and
                    (0 < int(record[13]) < 2**64 or (references and record[13] == '0' and record[14] == '0')) and str(int(record[13])) == record[13] and
                    record[14] in ('0', '1', '2', '3'), 'generation hold revision and mask')
        if references:
            require(record[15].isascii() and record[15].isdecimal() and len(record[15]) <= 20 and
                    (0 < int(record[15]) < 2**64 or (v7 and record[15] == '0' and record[16] == '0')) and str(int(record[15])) == record[15] and
                    record[16].isascii() and record[16].isdecimal() and len(record[16]) <= 2 and
                    0 <= int(record[16]) <= 64 and str(int(record[16])) == record[16] and
                    len(record) == 17 + 2 * int(record[16]) + (8 if v7 else 0) + (3 if v8 else 0) + (6 if v9 else 0), 'reference revision and count')
            ref_end = 17 + 2 * int(record[16])
            ids = record[17:ref_end:2]
            require(ids == sorted(set(ids)) and all(hex_string(value, 64) for value in ids) and
                    all(mask in ('1', '2', '3') for mask in record[18:ref_end:2]), 'canonical reference entries')
        if v7:
            values = record[ref_end:ref_end+8]
            require(len(values) == 8 and all(value.isascii() and value.isdecimal() and len(value) <= 20 and
                    int(value) < 2**64 and str(int(value)) == value for value in values), 'expiration numeric shape')
            revision, roles, assessed, raw_age, index_age, hold_revision, ref_revision, policy_revision = map(int, values)
            require((revision > 0 or (v8 and roles == 0)) and 0 <= roles <= 3, 'expiration revision and roles')
            if roles == 0:
                require(not any((assessed, raw_age, index_age, hold_revision, ref_revision, policy_revision)), 'canonical expiration cancellation')
            else:
                require(hex_string(record[12], 64) and 0 < assessed < 2**63 and policy_revision > 0 and
                        hold_revision <= int(record[13]) and ref_revision <= int(record[15]) and
                        (not roles & 1 or 0 < raw_age <= assessed) and (not roles & 2 or 0 < index_age <= assessed),
                        'expiration policy and protection binding')
        if v8:
            name, digest, size = record[-9:-6] if v9 else record[-3:]
            require((name.startswith('ks-object-') and hex_string(name[10:], 32) if record[8].startswith('d:')
                     else name == 'retention-index.v1') and hex_string(digest, 64) and
                    size.isascii() and size.isdecimal() and len(size) <= 6 and
                    0 < int(size) <= 131072 and str(int(size)) == size, 'sealed index reference')
        if v9:
            pending, expired, raw_plan, index_plan, oldest, newest = record[-6:]
            require(pending in ('0', '1', '2', '3') and expired in ('0', '1', '2', '3'), 'reclamation masks')
            pending, expired = int(pending), int(expired)
            removed = pending | expired
            require(removed and not pending & expired and hex_string(record[12], 64) and
                    (hex_string(raw_plan, 64) if removed & 1 else raw_plan == '-') and
                    (hex_string(index_plan, 64) if removed & 2 else index_plan == '-') and
                    all(value.isascii() and value.isdecimal() and len(value) <= 19 and str(int(value)) == value for value in (oldest, newest)) and
                    0 < int(oldest) <= int(newest) < 2**63, 'reclamation plan and age shape')
            protected = int(record[14])
            for mask in record[18:ref_end:2]:
                protected |= int(mask)
            require(not removed & protected, 'reclamation protection overlap')
            if pending:
                require(pending & roles == pending and hold_revision == int(record[13]) and ref_revision == int(record[15]) and
                        int(record[16]) < 64 and assessed >= int(newest) and
                        (not roles & 1 or assessed - int(newest) >= raw_age) and
                        (not roles & 2 or assessed - int(newest) >= index_age) and not roles & protected,
                        'reclamation pending decision binding')
        raw, indexed = Path(record[4]), Path(record[5])
        require(all(path.is_absolute() and '..' not in path.parts and str(path) == text
                    for path, text in ((raw, record[4]), (indexed, record[5]))), 'canonical generation path')
        if paths is None:
            require(raw.is_relative_to(state.parent) and indexed.is_relative_to(state.parent), 'disposable evidence scope')
        else:
            for role, slot, path, pin in (('raw', record[2], raw, record[7]), ('index', record[3], indexed, record[8])):
                require(slot in ('0', '1'), 'fixture slot')
                key = role + slot; parent = paths[key]
                require(path == parent or (path.parent == parent and
                        (path.name.startswith('.knetsentry-generation-') or path.name == '.knetsentry-'+role)), 'selected fixture evidence scope')
                require(not driver or pin.startswith('d:') == (key in direct_roles), 'UX19 direct role binding classification')
    return records


def bootstrap_catalog_selftest():
    """Exercise the pre-transition manifest branch and the strict V5 boundary."""
    with tempfile.TemporaryDirectory(prefix='ks-ux19-bootstrap-', dir='/var/tmp') as root_name:
        root = Path(root_name); state = root/'manifest'; state.mkdir(mode=0o700)
        paths = {role: root/role for role in ('raw0', 'raw1', 'index0', 'index1')}
        raw, index = paths['raw0'], paths['index0']
        pair = 'a'*32; pin = 'b'*64; direct = 'd:'+pin
        raw.mkdir(mode=0o700)
        authority = state/'direct-authorities'/sha(('KNETSENTRY-DIRECT-GENERATION-1\n'+str(raw)).encode('ascii'))
        authority.mkdir(parents=True, mode=0o700)
        marker = f'ks-object-{1:032x}\n{sha(b"marker")}\n6\n'
        raw_binding = 'd:'+sha(f'KNETSENTRY-DIRECT-BINDING-1\n{0x4d44}\n{raw}\n{sha(marker.encode())}'.encode('ascii'))
        # Only committed references are counted;
        # physical contents are verified separately by reference_selftest.
        entry = ['0', '0', str(raw), str(index), pair, raw_binding, pin]
        header = ['KNETSENTRY-VOLUMES-V3', 'c'*32, '128:262144:2048:80:0:32:1048576', '1']
        tail = ['-', '-', '0', '4']
        for role, path in sorted(paths.items()):
            tail.extend((str(path), direct if role in DIRECT_ROLES else pin))
        bootstrap = header + entry + tail

        def write(lines):
            body = ('\n'.join(lines)+'\n').encode('ascii')
            path = state/'volumes.v1'; path.write_bytes(sha(body).encode()+b'\n'+body); path.chmod(0o600)

        def read(*, allow=True):
            return catalog_records(state, paths, 'vfat', allow_bootstrap=allow)

        def refused(action):
            try: action()
            except (RuntimeError, OSError, ValueError): return
            raise RuntimeError('UX19 invalid bootstrap catalog accepted')

        write(bootstrap)
        expected = ['KNETSENTRY-GENERATION-1', '0', *entry]
        require(read() == [expected], 'UX19 V3 normalized generation')
        refused(lambda: committed_raw_files(state, paths, 'vfat'))
        def write_authority(events):
            refs = ['head', 'store.id'] + [f'event-{n}.raw' for n in range(1, events+1)]
            count = len(refs)
            body = f'KNETSENTRY-DIRECT-RAW-V2\n{count}\n{"a"*64}\n{sha(os.fsencode(raw))}\n{marker}{count}\n'
            for n, key in enumerate(refs, 2):
                body += f'{key}\nks-object-{n:032x}\n{sha(key.encode())}\n{len(key)}\n'
            data = body.encode('ascii'); path = authority/'direct.v1'
            path.write_bytes(sha(data).encode()+b'\n'+data); path.chmod(0o600)
        write_authority(0)
        require(committed_raw_files(state, paths, 'vfat', allow_bootstrap=True) == [], 'UX19 V3 zero committed receipts')
        write_authority(2)
        require(len(committed_raw_files(state, paths, 'vfat', allow_bootstrap=True)) == 2, 'UX19 V3 first two committed receipts')
        (authority/'direct.v1').write_bytes(b'corrupt'); refused(lambda: committed_raw_files(state, paths, 'vfat', allow_bootstrap=True))
        write_authority(2)
        refused(lambda: read(allow=False))
        for offset, replacement in ((0, 'KNETSENTRY-VOLUMES-V2'), (1, 'invalid'), (2, 'invalid'), (3, '0'), (3, '2'),
                                    (4, '1'), (6, str(root/'outside')), (8, 'invalid'), (9, pin),
                                    (11, '1'), (13, '1'), (14, '3'), (16, 'invalid')):
            bad = bootstrap.copy(); bad[offset] = replacement; write(bad); refused(read)
        write(bootstrap[:-1]); refused(read)
        write(bootstrap+['extra']); refused(read)
        write(bootstrap); path = state/'volumes.v1'; data = path.read_bytes()
        path.write_bytes(b'0'*64+data[64:]); refused(read)
        # Exercise the V5 path in both live and final modes, with the same
        # normalized generation layout. No fallback on a corrupt paged root.
        history = state/'transition-history'; history.mkdir(mode=0o700)
        def store(lines):
            body = ('\n'.join(lines)+'\n').encode('ascii'); digest = sha(body)
            path = history/digest; path.write_bytes(body); path.chmod(0o600); return digest
        record = store(expected)
        root_digest = store(['KNETSENTRY-GENERATION-CATALOG-1', '0', '0', record])
        paged = ['KNETSENTRY-VOLUMES-V5', *header[1:3], 'B', '1', root_digest, '-', '-', '1', 'd'*64, *tail[3:]]
        write(paged); require(read() == read(allow=False) == [expected], 'UX19 V5 normalized generation')
        bad = paged.copy(); bad[5] = '0'*64; write(bad); refused(read)
        # Independent parser accepts a sealed hold record, not an active one;
        # unknown masks, zero/noncanonical/overflow revisions are refused.
        hold = ['KNETSENTRY-GENERATION-5', '0', *entry, 'e'*64, '-', '0', 'none', '1', '3']
        active = ['KNETSENTRY-GENERATION-1', '1', *entry]
        def hold_manifest(held):
            page = store(['KNETSENTRY-GENERATION-CATALOG-1', '0', '0', store(held), store(active)])
            candidate = paged.copy(); candidate[4] = '2'; candidate[5] = page
            write(candidate)
        hold_manifest(hold); require(read() == [hold, active], 'UX20 generation hold record')
        for offset, value in ((13, '0'), (13, '01'), (13, str(2**64)), (14, '4'), (14, '03'), (12, 'invalid')):
            invalid = hold.copy(); invalid[offset] = value; hold_manifest(invalid); refused(read)
        refs = ['KNETSENTRY-GENERATION-6', *hold[1:], '2', '2', 'a'*64, '1', 'b'*64, '3']
        hold_manifest(refs); require(read() == [refs, active], 'UX20 protected reference record')
        for offset, value in ((15, '0'), (16, '3'), (17, 'b'*64), (18, '0'), (19, 'A'*64)):
            invalid = refs.copy(); invalid[offset] = value; hold_manifest(invalid); refused(read)
        expiry = ['KNETSENTRY-GENERATION-7', *refs[1:], '1', '2', '200', '100', '100', '1', '2', '1']
        expiry[12] = 'c'*64
        hold_manifest(expiry); require(read() == [expiry, active], 'UX20 expiration record shape')
        for offset, value in ((21, '0'), (22, '4'), (23, str(2**63)), (25, '0'), (26, '2'), (27, '3'), (28, '0')):
            invalid = expiry.copy(); invalid[offset] = value; hold_manifest(invalid); refused(read)
        cancelled = expiry[:21] + ['2', '0', '0', '0', '0', '0', '0', '0']
        hold_manifest(cancelled); require(read() == [cancelled, active], 'UX20 canonical expiration cancellation')
        invalid = cancelled.copy(); invalid[-1] = '1'; hold_manifest(invalid); refused(read)
        snapshot = ['KNETSENTRY-GENERATION-8', *cancelled[1:], 'retention-index.v1', 'e'*64, '123']
        hold_manifest(snapshot); require(read() == [snapshot, active], 'UX20 sealed index record')
        for offset, value in ((-3, '../projection.sqlite3'), (-2, 'G'*64), (-1, '0'), (-1, '131073')):
            invalid = snapshot.copy(); invalid[offset] = value; hold_manifest(invalid); refused(read)
        initial_snapshot = snapshot[:21] + ['0']*8 + snapshot[-3:]
        hold_manifest(initial_snapshot); require(read() == [initial_snapshot, active], 'UX20 snapshot without decision')
        retired = ['KNETSENTRY-GENERATION-9', *snapshot[1:], '0', '1', 'f'*64, '-', '100', '100']
        retired[14] = '0'; retired[18] = '2'; retired[20] = '2'
        hold_manifest(retired); require(read() == [retired, active], 'UX20 reclamation completed record')
        for offset, value in ((-6, '1'), (-5, '4'), (-4, '-'), (-3, 'a'*64), (-2, '0'), (-1, '99')):
            invalid = retired.copy(); invalid[offset] = value; hold_manifest(invalid); refused(read)
        bad = paged.copy(); bad[5] = store(['KNETSENTRY-GENERATION-CATALOG-1', '0', '0', store(hold)])
        write(bad); refused(read)
        write(paged); (history/record).write_bytes(b'corrupt record'); refused(read)
    print('UX19 bound V3 bootstrap and strict V5 catalog verifier: PASS', flush=True)


def role_references(state, record, raw_role, driver, *, complete=False, live=False):
    require(not (complete and live), 'UX19 final role verification must remain strict')
    directory = Path(record[4 if raw_role else 5])
    binding = record[7 if raw_role else 8]
    if driver and binding.startswith('d:'):
        return direct_references(state, directory, binding, driver, raw_role, complete=complete, live=live)
    if raw_role:
        if complete or not driver:
            events = {path.name: path for path in directory.glob('event-*.raw')}
        else:
            # A native record can be physically prepared before its head is
            # committed. Count only committed IDs in the direct-mode workload.
            head = bounded_file(directory/'head', 80, live_replace=live).decode('ascii').split('\n')
            require(len(head) == 2 and head[0].isascii() and head[0].isdecimal() and
                    len(head[0]) <= 3 and str(int(head[0])) == head[0] and
                    0 <= int(head[0]) <= 128 and hex_string(head[1], 64), 'UX19 native committed raw head shape')
            count = int(head[0])
            events = {f'event-{n}.raw': directory/f'event-{n}.raw' for n in range(1, count+1)}
        return events | {'head': directory/'head', 'store.id': directory/'store.id'}
    return {'projection.sqlite3': directory/'projection.sqlite3'}


def committed_raw_files(state, paths, driver, *, allow_bootstrap=False, live=False):
    records = catalog_records(state, paths, driver, allow_bootstrap=allow_bootstrap, live=live)
    return [path for ordinal, record in enumerate(records)
            for key, path in role_references(state, record, True, driver,
                                             live=live and ordinal + 1 == len(records)).items()
            if key.startswith('event-') and key.endswith('.raw')]


def live_authority_selftest():
    """Force real rename-over-open races without a manager, mounts or timing luck."""
    from unittest.mock import patch

    with tempfile.TemporaryDirectory(prefix='ks-ux20-live-read-', dir='/var/tmp') as root_name:
        root = Path(root_name)
        original_open = os.open
        original_fstat = os.fstat
        head = root/'head'
        candidate = root/'next'
        record = ['KNETSENTRY-GENERATION-1', '0', '1', '0', str(root), str(root),
                  'a'*32, 'b'*64, 'c'*64]

        def publish(path, data):
            path.write_bytes(data); path.chmod(0o600)

        def force_replacement(path, action, *, repeat=False, invalid=False, remove=False, after_read=False):
            calls = 0
            opened_fd = None
            stats = 0

            def replace(fd):
                nonlocal calls
                calls += 1
                if remove:
                    path.unlink()
                else:
                    publish(candidate, b'2\n'+b'c'*64)
                    if invalid: candidate.chmod(0o644)
                    os.replace(candidate, path)
                require(original_fstat(fd).st_nlink == 0, 'UX20-E real rename-over-open reproduction')

            def opened(name, flags, *args, **kwargs):
                nonlocal opened_fd, stats
                fd = original_open(name, flags, *args, **kwargs)
                if name == path.name and (repeat or calls == 0):
                    if after_read:
                        opened_fd = fd; stats = 0
                    else:
                        replace(fd)
                return fd

            def inspected(fd):
                nonlocal stats, opened_fd
                if fd == opened_fd:
                    stats += 1
                    if stats == 2:
                        replace(fd); opened_fd = None
                return original_fstat(fd)

            with patch('os.open', side_effect=opened), patch('os.fstat', side_effect=inspected):
                result = action()
            return result, calls

        def refused(action, expected):
            try:
                action()
            except (RuntimeError, OSError, ValueError) as error:
                require((isinstance(error, OSError) and error.errno == expected) if isinstance(expected, int)
                        else expected in str(error), f'UX20-E unexpected refusal: {error}')
                return
            raise RuntimeError('UX20-E invalid live authority accepted')

        for name in ('head', 'volumes.v1', 'direct.v1'):
            path = root/name
            publish(path, b'1\n'+b'b'*64)
            refused(lambda: force_replacement(path, lambda: bounded_file(path, 80)), 'nlink=0')
            publish(path, b'1\n'+b'b'*64)
            data, calls = force_replacement(path, lambda: bounded_file(path, 80, live_replace=True))
            require(data == b'2\n'+b'c'*64 and calls == 1, 'UX20-E verified successor read')
        publish(head, b'1\n'+b'b'*64)
        data, calls = force_replacement(head, lambda: bounded_file(head, 80, live_replace=True), after_read=True)
        require(data == b'2\n'+b'c'*64 and calls == 1, 'UX20-E verified replacement after read')
        publish(head, b'1\n'+b'b'*64)
        refs, calls = force_replacement(head, lambda: role_references(root, record, True, 'vfat', live=True))
        require('event-2.raw' in refs and 'event-3.raw' not in refs and calls == 1,
                'UX20-E live native head committed count')
        refused(lambda: force_replacement(head, lambda: bounded_file(head, 80, live_replace=True), repeat=True),
                'replacement budget exhausted')
        refused(lambda: force_replacement(head, lambda: bounded_file(head, 80, live_replace=True), invalid=True),
                'unverified authority replacement')
        head.chmod(0o600)
        refused(lambda: force_replacement(head, lambda: bounded_file(head, 80, live_replace=True), remove=True),
                f'errno={errno.ENOENT}')
        publish(head, b'1\n'+b'b'*64)
        alias = root/'alias'; os.link(head, alias)
        refused(lambda: bounded_file(head, 80, live_replace=True), 'nlink=2'); alias.unlink()
        head.chmod(0o644)
        refused(lambda: bounded_file(head, 80, live_replace=True), 'invalid fixture evidence object')
        publish(head, b'')
        refused(lambda: bounded_file(head, 80, live_replace=True), 'size=0')
        publish(head, b'0'*81)
        refused(lambda: bounded_file(head, 80, live_replace=True), 'size=81')
        publish(head, b'01\n'+b'b'*64)
        refused(lambda: role_references(root, record, True, 'vfat', live=True), 'head shape')
        publish(head, b'1\n'+b'G'*64)
        refused(lambda: role_references(root, record, True, 'vfat', live=True), 'head shape')
        head.unlink(); head.symlink_to(root/'direct.v1')
        refused(lambda: bounded_file(head, 80, live_replace=True), errno.ELOOP)
        refused(lambda: bounded_file(root/'immutable', 80, live_replace=True), 'mutable authority name')
        refused(lambda: role_references(root, record, True, 'vfat', complete=True, live=True), 'must remain strict')
        require(LIVE_REPLACEMENT_ATTEMPTS == 8, 'UX20-E bounded reopen inventory')
    print('UX20-E live authority atomic replacement and strict final read selftest: PASS', flush=True)


def projection_rows(path):
    # Read serialized bytes through the bounded no-follow reader. Never open a
    # privileged writable SQLite database or create a journal on evidence media.
    with closing(sqlite3.connect(':memory:')) as db:
        db.deserialize(bounded_file(path, 8 * 1024 * 1024))
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        return db.execute('SELECT id,unit,status_id FROM projection ORDER BY id').fetchall()


def catalog_rows(base, paths=None, driver=None):
    state = base/'manifest'; evidence = {}; identities = set()
    for ordinal, record in enumerate(catalog_records(state, paths, driver)):
        refs = role_references(state, record, True, driver, complete=True)
        ids = []; digests = {}
        require(bounded_file(refs['store.id'], 32) == record[6].encode('ascii'), 'raw store pairing')
        for key, path in refs.items():
            if key in ('head', 'store.id'): continue
            data = bounded_file(path, 4096)
            checksum, payload = data.split(b'\n', 1)
            require(hashlib.sha256(payload).hexdigest().encode() == checksum, 'raw digest')
            row = data.decode('ascii').splitlines()
            require(len(row) == 9 and row[1] == 'KNETSENTRY-RAW-M610-V1' and row[2] == record[6], 'raw provenance')
            local = int(row[3])
            require(1 <= local <= 128 and key == f'event-{local}.raw' and row[5] == '1' and row[7] == 'ssh.service', 'raw identity')
            cursor = row[8].split('\t')[0]
            identity = (row[6][:32], cursor)
            require(identity not in identities, 'duplicate durable receipt')
            identities.add(identity)
            global_id = ordinal * 128 + local
            require(global_id not in evidence, 'duplicate global ID')
            evidence[global_id] = data; ids.append(local); digests[local] = checksum.decode('ascii')
        require(sorted(ids) == list(range(1, len(ids)+1)), 'contiguous raw identities')
        head_input = 'KNETSENTRY-RAW-HEAD-V1\n' + record[6] + '\n' + ''.join(digests[n] for n in sorted(ids))
        require(bounded_file(refs['head'], 80) == f'{len(ids)}\n{sha(head_input.encode("ascii"))}'.encode('ascii'), 'raw head reconciliation')
        projection = role_references(state, record, False, driver, complete=True)['projection.sqlite3']
        rows = projection_rows(projection)
        require(rows == [(n, 'ssh.service', 2) for n in sorted(ids)], 'raw/index reconciliation')
    require(identities == {(endpoint, f'cursor-{i}') for endpoint in ENDPOINTS for i in range(1, 81)}, 'complete endpoint/cursor reconciliation')
    return evidence


@contextmanager
def mounted_storage(uid, gid):
    """Four private ext4 images; never recurse into a still-mounted directory."""
    original = os.stat('/proc/self/ns/mnt')
    os.unshare(os.CLONE_NEWNS)
    current = os.stat('/proc/self/ns/mnt')
    require((original.st_dev, original.st_ino) != (current.st_dev, current.st_ino), 'private mount namespace required')

    def run(*command, **kwargs):
        return subprocess.run(command, env=ENV, check=True, timeout=30, **kwargs)

    run('/usr/bin/mount', '--make-rprivate', '/')
    root = Path(tempfile.mkdtemp(prefix='ks-ux18h-', dir='/var/tmp'))
    devices = {}
    roles = ('raw0', 'raw1', 'index0', 'index1')
    base = root/'fixture'
    mounts = {role: base/('mount-'+role) for role in roles}
    paths = {role: mount/'store' for role, mount in mounts.items()}

    def mount(role):
        run('/usr/bin/mount', '-t', 'ext4', '-o', 'rw,nodev,nosuid,noexec', devices[role], str(mounts[role]))
        require(mounts[role].is_mount(), 'fixture mount missing')

    def detach(role):
        run('/usr/bin/umount', '-l', str(mounts[role]))
        require(not mounts[role].is_mount(), 'fixture detach failed')

    @contextmanager
    def pressure(role):
        # Pressure only on the verified fixture mount and bounded image, never
        # the host filesystem. Keep filler outside the evidence store.
        require(mounts[role].is_mount() and mounts[role].stat().st_dev == paths[role].stat().st_dev,
                'fixture pressure mount')
        filler = mounts[role]/'pressure.bin'
        fd = os.open(filler, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            offset = 0
            while True:
                fs = os.fstatvfs(fd)
                require(0 < fs.f_frsize and fs.f_blocks * fs.f_frsize <= 32 * 1024 * 1024 and
                        os.fstat(fd).st_dev == mounts[role].stat().st_dev, 'fixture pressure device or size')
                free = fs.f_bavail * fs.f_frsize
                if free <= 256 * 1024: break
                chunk = min(256 * 1024, free - 128 * 1024)
                require(0 < chunk and offset + chunk <= 32 * 1024 * 1024, 'fixture pressure allocation bound')
                try:
                    os.posix_fallocate(fd, offset, chunk)
                except OSError as error:
                    if error.errno == errno.ENOSPC: break
                    raise
                offset += chunk
            os.fsync(fd)
            fs = os.fstatvfs(fd)
            require(fs.f_bavail * fs.f_frsize < 1024 * 1024, 'actual raw filesystem pressure')
            yield
        finally:
            os.close(fd)
            filler.unlink()

    try:
        os.chown(root, 0, gid); root.chmod(0o750)
        base.mkdir(mode=0o700); os.chown(base, uid, gid)
        for role in roles:
            image = root/(role+'.img')
            with image.open('xb') as stream:
                stream.truncate(32 * 1024 * 1024)
            run('/usr/sbin/mkfs.ext4', '-q', '-F', str(image))
            devices[role] = run('/usr/sbin/losetup', '--find', '--show', str(image),
                                capture_output=True, text=True).stdout.strip()
            require(devices[role].startswith('/dev/loop'), 'unexpected loop device')
            mounts[role].mkdir(mode=0o700); mounts[role].chmod(0o711)
            mount(role); mounts[role].chmod(0o711)
            paths[role].mkdir(mode=0o700); os.chown(paths[role], uid, gid)
        require(len({path.stat().st_dev for path in paths.values()}) == 4, 'four distinct fixture filesystems')
        yield base, paths, mount, detach, pressure
    finally:
        errors = []
        for role in reversed(roles):
            try:
                if mounts[role].is_mount(): run('/usr/bin/umount', str(mounts[role]))
            except (OSError, subprocess.SubprocessError) as error:
                errors.append(error)
        for role, device in devices.items():
            try:
                require(not mounts[role].is_mount(), 'fixture mount still present')
                run('/usr/sbin/losetup', '-d', device)
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                errors.append(error)
        if errors or any(path.is_mount() for path in mounts.values()):
            raise RuntimeError('fixture mount cleanup failed; disposable images retained')
        shutil.rmtree(root)



def allocated_seed_record(path, parent, uid):
    # Read only while the seed owner is stopped. Logical byte count alone is
    # insufficient on NTFS: small data attributes can reside inside the MFT.
    require(path.parent == parent or path.parent.parent == parent, 'retention seed record scope')
    before = path.stat(follow_symlinks=False)
    fragment = os.statvfs(parent).f_frsize
    require(stat.S_ISREG(before.st_mode) and before.st_uid == uid and before.st_dev == parent.stat().st_dev and
            before.st_nlink == 1 and 0 < fragment and before.st_size > 1024 and before.st_blocks * 512 >= fragment,
            f'retention seed requires allocated data blocks: {path.name} size={before.st_size} '
            f'allocated={before.st_blocks*512} fragment={fragment}')
    data = bounded_file(path, 8192)
    checksum, body = data.split(b'\n', 1)
    require(checksum == sha(body).encode('ascii') and body.startswith(b'KNETSENTRY-RAW-M610-V1\n'),
            'retention seed raw object digest')
    after = path.stat(follow_symlinks=False)
    require((before.st_dev, before.st_ino, before.st_size, before.st_blocks, before.st_mtime_ns) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_blocks, after.st_mtime_ns), 'retention seed changed')
    return (path.name, sha(data), str(len(data))), before.st_blocks * 512


def retention_allocation_selftest():
    with tempfile.TemporaryDirectory(prefix='ks-ux20-allocation-', dir='/var/tmp') as root_name:
        root = Path(root_name)
        body = b'KNETSENTRY-RAW-M610-V1\n' + b'x'*1500 + b'\n'
        data = sha(body).encode('ascii') + b'\n' + body
        path = root/'event-1.raw'
        with path.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600); stream.write(data); stream.flush(); os.fsync(stream.fileno())
        ref, allocated = allocated_seed_record(path, root, os.getuid())
        require(ref == (path.name, sha(data), str(len(data))) and allocated > 0, 'allocated raw seed reference')
        def refused():
            try:
                allocated_seed_record(path, root, os.getuid())
            except RuntimeError:
                return
            raise RuntimeError('unallocated or invalid seed accepted')
        with path.open('wb') as stream:
            stream.write(b'short')
        refused()
        with path.open('wb') as stream:
            stream.truncate(4096)
        refused()
    print('UX20-F allocated raw seed and unallocated record refusal selftest: PASS', flush=True)


@contextmanager
def retention_pressure(parent, uid):
    # Keep a working publication reserve. This is intentionally different
    # from the inherited near-full rollover test. Only a verified disposable
    # mount of the inherited fixture is eligible.
    require(parent.parent.is_mount() and parent.stat().st_dev == parent.parent.stat().st_dev and
            parent.stat().st_uid == uid, 'retention pressure fixture mount')
    filler = parent.parent/'ux20f-pressure.bin'
    fd = os.open(filler, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        written = 0
        while True:
            info = os.fstatvfs(fd)
            require(0 < info.f_frsize and 0 < info.f_blocks * info.f_frsize <= 64 * 1024 * 1024 and
                    os.fstat(fd).st_dev == parent.stat().st_dev, 'retention pressure fixture identity')
            if info.f_bavail * 100 <= info.f_blocks * 65:
                break
            chunk = min(256 * 1024, (info.f_bavail - info.f_blocks * 65 // 100) * info.f_frsize)
            require(0 < chunk and written + chunk <= 64 * 1024 * 1024, 'retention filler bound')
            count = os.write(fd, b'\0' * chunk)
            require(0 < count <= chunk, 'retention filler write')
            written += count
        os.fsync(fd)
        info = os.fstatvfs(fd)
        require(info.f_bavail * info.f_frsize >= 4 * 1024 * 1024 and
                info.f_bavail * 100 <= info.f_blocks * 65, 'retention pressure with publication reserve')
        yield
    finally:
        os.close(fd)
        filler.unlink()


def retention_ingress(base, paths, manager, binary, seed, ordinary, driver, go_w, ready_r):
    """Second workload, no change to inherited retention-disabled assertions."""
    root = base/'retention'
    uid, gid = ordinary['user'], ordinary['group']
    def directory(path):
        subprocess.run(['/usr/bin/mkdir', '-m', '700', str(path)], **ordinary, check=True, timeout=10)
    directory(root)
    for name in ('profile', 'registry', 'agent', 'agent2', 'spool', 'spool2', 'store', 'manifest', 'ipc', 'audit0', 'audit1'):
        directory(root/name)
    # Both direct evidence roles (when present) are selected together for
    # the historical cohorts; active writes go to the native alternate pair.
    selected = {role: paths[original].parent/'store-ux20f' for role, original in
                zip(('raw0', 'raw1', 'index0', 'index1'), ('raw0', 'raw1', 'index1', 'index0'))}
    for role, path in selected.items():
        require(path.parent.is_mount() and path.parent.stat().st_dev == paths[role if role.startswith('raw') else
                ('index1' if role == 'index0' else 'index0')].stat().st_dev, 'retention selected disposable mount')
        if driver and role in ('raw0', 'index0'):
            directory(path)
        else:
            path.mkdir(mode=0o700); os.chown(path, uid, gid)
        require(path.stat().st_uid == uid and stat.S_IMODE(path.stat().st_mode) == 0o700, 'retention private storage owner')
    def marker(name, value='ready\n'):
        with (root/name).open('x') as stream:
            stream.write(value); os.fchown(stream.fileno(), uid, gid); os.fchmod(stream.fileno(), 0o600)
    marker('profile/ingress.conf', ingress_profile(RETENTION_PORT))
    subprocess.run([str(binary), '--ux18h-seed', str(root)], **ordinary, check=True, timeout=30)
    fixture_args = [str(root), *(str(path) for path in selected.values())]
    subprocess.run([str(seed), '--ux20f-ingress-seed', *fixture_args], **ordinary, check=True, timeout=90)
    # All three raw cohorts must contain actual allocated record data on the
    # pressured filesystem, not just resident/metadata-only logical bytes.
    seeded_records = catalog_records(root/'manifest', selected, driver, ('raw0', 'index0'))
    require(len(seeded_records) == 4, 'retention seed catalog count')
    seeded_allocations = []
    for ordinal, record in enumerate(seeded_records[:3]):
        require(record[2] == '0', 'retention seed raw slot')
        refs = role_references(root/'manifest', record, True, driver, complete=True)
        names = ('event-1.raw', 'event-2.raw')
        require(set(refs) == {*names, 'head', 'store.id'}, 'retention seed exact raw record count')
        allocations = [allocated_seed_record(refs[name], selected['raw0'], uid) for name in names]
        seeded_allocations.append({ref for ref, _ in allocations})
        print(f'UX20-F {driver or "ext4"} raw cohort {ordinal} allocated record bytes: '
              f'{sum(size for _, size in allocations)}', flush=True)
    print('UX20-F actual allocated raw cohort preflight: PASS', flush=True)
    command = [str(manager), '--storage-raw', str(selected['raw0']), '--storage-raw-next', str(selected['raw1']),
               '--storage-index', str(selected['index0']), '--storage-index-next', str(selected['index1']),
               '--storage-volume-state', str(root/'manifest'), '--ipc-dir', str(root/'ipc'), '--index-pending', 'yes',
               '--ingress-profile', str(root/'profile'), '--enrollment-dir', str(root/'registry'),
               '--retention-policy', '1:0:2:1:0:80']
    proc = None
    phase = 'initial retention'
    peak_fd = peak_rss = base_fd = base_rss = 0
    with tempfile.TemporaryFile() as output:
        def sample():
            nonlocal peak_fd, peak_rss, base_fd, base_rss
            fd = len(list((Path('/proc')/str(proc.pid)/'fd').iterdir()))
            rss = next(int(line.split()[1]) for line in (Path('/proc')/str(proc.pid)/'status').read_text().splitlines() if line.startswith('VmRSS:'))
            if not base_fd:
                base_fd, base_rss = fd, rss
            peak_fd, peak_rss = max(peak_fd, fd), max(peak_rss, rss)
        def until(test, seconds, label):
            deadline = time.monotonic() + seconds
            while True:
                require(proc.poll() is None and time.monotonic() < deadline, label)
                sample()
                if test(): return
                time.sleep(0.2)
        def start(stage):
            nonlocal proc
            # The initial workload and its restart must use the very same
            # retention endpoint. Probe once; never wait out a bind failure,
            # retry a failed startup or silently choose another port.
            isolated({'lo', 'ksrecv0'})
            probe = listener_bind_probe('192.168.253.10', RETENTION_PORT, 'ksrecv0', ordinary)
            require(probe.returncode == 0,
                    f'UX20-F retention stage {stage} listener preflight: {probe.stderr.strip()[:256]}')
            print(f'UX20-F retention stage {stage} non-reusing listener preflight: PASS', flush=True)
            output.seek(0); output.truncate()
            old = resource.getrlimit(resource.RLIMIT_NOFILE)
            require(old[0] == resource.RLIM_INFINITY or old[0] >= 64, 'retention descriptor prerequisite')
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, old[1]))
            try:
                proc = subprocess.Popen(command + ['--audit-dir', str(root/f'audit{stage}')],
                                        **ordinary, stdout=output, stderr=output)
            finally:
                resource.setrlimit(resource.RLIMIT_NOFILE, old)
            try:
                until(lambda: b'"event":"manager_ready"' in os.pread(output.fileno(), 65536, 0), 40, 'retention manager readiness')
            except BaseException:
                # The diagnostic logger can contain only manager_starting
                # even when the audit identifies a later startup boundary.
                # Emit event names only, never credential or evidence data.
                try:
                    events = audit_events(root/f'audit{stage}')
                    require(all(isinstance(event, str) and event.isascii() and
                                event.replace('_', '').isalnum() for event in events), 'startup audit event shape')
                    print(f'UX20-F retention stage {stage} startup audit events: {events[-32:]}',
                          file=sys.stderr, flush=True)
                except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
                    print(f'UX20-F retention stage {stage} startup audit unavailable: {type(error).__name__}',
                          file=sys.stderr, flush=True)
                raise
        def stop():
            proc.send_signal(signal.SIGTERM)
            require(proc.wait(timeout=20) == 0, 'retention graceful shutdown')
        def protect(ordinal, manifest='-', revision='-', roles='-'):
            request = f'KSIPC/1 PROTECT 0123456789abcdef {manifest} {ordinal} - {revision} {roles}\n'
            lines = fixture_exchange(root/'ipc/manager.sock', request, ordinary)
            require(len(lines) == 1, 'retention protection line count')
            fields = lines[0].split()
            require(fields[:3] == request.split()[:3] and len(fields) == 10 and fields[3] == 'OK' and
                    hex_string(fields[4], 32) and fields[5] == str(ordinal) and fields[6].isascii() and fields[6].isdecimal() and
                    all(v in ('0', '1', '2', '3') for v in fields[7:]), 'retention protection reply')
            return fields[4:]
        def free_raw(label=None):
            info = os.statvfs(selected['raw0'])
            require(info.f_frsize > 0 and 0 <= info.f_bavail <= info.f_bfree <= info.f_blocks,
                    'retention raw capacity accounting shape')
            available = info.f_bavail * info.f_frsize
            if label is not None:
                print(f'UX20-F {driver or "ext4"} raw capacity {label}: available={available} '
                      f'free={info.f_bfree * info.f_frsize} fragment={info.f_frsize} '
                      f'free_inodes={info.f_ffree}', flush=True)
            return available
        def events(stage):
            return audit_events(root/f'audit{stage}')
        def query():
            result = []
            request = REQUEST
            for _ in range(4):
                page = fixture_exchange(root/'ipc/manager.sock', request, ordinary)
                header = page[0].split()
                require(header[:3] == request.split()[:3] and len(header) == 7 and header[3] == 'OK', 'retention historical query')
                result.extend(int(row.split()[0]) for row in page[1:])
                if header[6] == '0': return result
                require(len(page) == 9, 'retention bounded page')
                request = f'KSIPC/1 EVENTS 0123456789abcdef A - - - {result[-1]} {header[5]} {header[4]}\n'
            raise RuntimeError('retention query page budget')
        try:
            with retention_pressure(selected['raw0'], uid):
                before = free_raw('before')
                start(0)
                until(lambda: events(0).count('retention_reclaimed') >= 2, 90, 'initial independent expiry waves')
                require(protect(0)[-1] == '3' and protect(1)[-1] == '1' and protect(2)[-3:] == ['3', '3', '0'],
                        'independent expiry and held cohort')
                first = free_raw('initial expiry')
                require(first > before, f'actual raw blocks returned: before={before} after={first}')
                phase = 'authenticated exact retries and new ingress with retention enabled'
                os.write(go_w, b'U')
                until(lambda: all((root/f'retention-half{i}').is_file() for i in (1, 2)), 90, 'two authenticated outboxes half drained')
                require(not any((root/f'complete{i}').exists() for i in (1, 2)) and
                        events(0).count('ingress_receipt_committed') >= 8, 'authenticated half-drain before release')
                held = protect(2)
                require(held[-3:] == ['3', '3', '0'], 'hold survives repeated policy scans')
                require(protect(2, held[0], held[2], '0')[-3:] == ['0', '0', '0'], 'explicit hold release')
                phase = 'third reclamation wave with two unfinished outboxes'
                until(lambda: events(0).count('retention_reclaimed') >= 3, 90, 'released cohort reclamation')
                second = free_raw('released cohort')
                require(protect(2)[-1] == '3' and second > first and
                        not any((root/f'complete{i}').exists() for i in (1, 2)), 'released cohort expiry and returned blocks')
                until(lambda: query() == [129, 130, 385, 386], 45, 'retained index and half-drained new IDs')
                phase = 'manager restart and remaining authenticated ingress'
                stop(); start(1)
                require(protect(0)[-1] == '3' and protect(1)[-1] == '1' and protect(2)[-1] == '3', 'durable expiry after restart')
                marker('retention-continue')
                until(lambda: all((root/f'complete{i}').is_file() for i in (1, 2)), 120, 'remaining outboxes drain')
                await_bytes(ready_r, b'V', 10)
                expected = [129, 130, *range(385, 395)]
                def projected_tail():
                    page = fixture_exchange(root/'ipc/manager.sock', REQUEST.replace(' A ', ' D '), ordinary)
                    require(page[0].split()[3] == 'OK', 'retention newest projection query')
                    return len(page) > 1 and page[1].split()[0] == str(expected[-1])
                until(projected_tail, 45, 'complete new projection')
                require(query() == expected, 'complete retained historical IPC and new projection')
                require(events(1).count('ingress_receipt_committed') >= 8 and
                        peak_fd <= 64 and peak_rss <= base_rss + 65536, 'retention post-restart ingress and resource envelope')
                stop()
                audit = events(0) + events(1)
                require(audit.count('retention_authorized') == 3 and audit.count('retention_reclaimed') == 3 and
                        'retention_refused' not in audit and 'retention_sealed' not in audit, 'retention audit reconciliation')
                # The independent catalog parser and the owner reopen are both
                # evaluated with the manager stopped, never against transient data.
                records = catalog_records(root/'manifest', selected, driver, ('raw0', 'index0'))
                require(len(records) == 4 and [r[-5] for r in records[:3]] == ['3', '1', '3'], 'strict expiry catalog')
                for ordinal, record in enumerate(records[:3]):
                    for role, bit, plan, path in (('raw', 1, record[-4], Path(record[4])),
                                                   ('index', 2, record[-3], Path(record[5]))):
                        if not int(record[-5]) & bit: continue
                        data = bounded_file(root/'manifest/transition-history'/plan, 1024 * 1024)
                        require(sha(data) == plan, 'committed deletion inventory digest')
                        lines = data.decode('ascii').splitlines()
                        require(lines[:4] == ['KNETSENTRY-RECLAIM-1', record[6], role, record[7 if bit == 1 else 8]] and
                                lines[4].isdigit() and 0 < int(lines[4]) <= 4096 and len(lines) == 5 + 3 * int(lines[4]),
                                'committed deletion inventory shape')
                        if role == 'raw':
                            require(seeded_allocations[ordinal] <= set(zip(lines[5::3], lines[6::3], lines[7::3])),
                                    'allocated seed records belong to committed deletion inventory')
                        for name in lines[5::3]:
                            require(name not in ('', '.', '..') and '/' not in name and not (path/name).exists() and
                                    not (path/name).is_symlink(), 'expired physical inventory remains absent')
                require(free_raw('after restart') > before, 'raw volume capacity gain after restart')
                subprocess.run([str(seed), '--ux20f-ingress-final', *fixture_args], **ordinary, check=True, timeout=90)
                authority = [file for file in (root/'manifest/transition-history').iterdir() if file.is_file()]
                print(f'UX20-F retained authority objects/bytes: {len(authority)}/{sum(file.stat().st_size for file in authority)} '
                      '(finite sample, not a metadata bound)', flush=True)
                print(f'UX20-F {driver or "ext4"} raw bytes available before/after: {before}/{free_raw()}; '
                      f'FD peak {peak_fd}; RSS KiB baseline/peak {base_rss}/{peak_rss}', flush=True)
                print(f'UX20-F actual {driver or "ext4"} retention-enabled authenticated ingress, expiry, pressure and restart: PASS', flush=True)
        except BaseException:
            print(f'UX20-F failed phase: {phase}; manager exit: {proc.poll() if proc else None}', file=sys.stderr, flush=True)
            size = os.fstat(output.fileno()).st_size
            print(os.pread(output.fileno(), min(size, 4096), max(0, size-4096)).decode('utf-8', errors='replace'), file=sys.stderr)
            raise
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill(); proc.wait(timeout=10)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manager', type=Path)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--direct-filesystem', choices=DRIVERS)
    parser.add_argument('--desktop', type=Path)
    parser.add_argument('--seed', type=Path)
    parser.add_argument('--reference-selftest', action='store_true')
    args = parser.parse_args()
    if args.reference_selftest:
        require(not any((args.manager, args.binary, args.direct_filesystem, args.desktop, args.seed)), 'standalone verifier selftest')
        reference_selftest()
        bootstrap_catalog_selftest()
        ipc_selftest()
        live_authority_selftest()
        retention_listener_selftest()
        retention_allocation_selftest()
        with tempfile.TemporaryDirectory(prefix='ks-ux19-sqlite-', dir='/var/tmp') as root:
            path = Path(root)/'projection.sqlite3'
            with closing(sqlite3.connect(':memory:')) as db:
                db.execute('CREATE TABLE projection (id INTEGER, unit TEXT, status_id INTEGER)')
                db.execute("INSERT INTO projection VALUES (1, 'ssh.service', 2)")
                path.write_bytes(db.serialize()); path.chmod(0o600)
            require(projection_rows(path) == [(1, 'ssh.service', 2)], 'UX19 serialized projection reader')
            path.write_bytes(b'corrupt projection')
            try:
                projection_rows(path)
            except sqlite3.Error:
                pass
            else:
                raise RuntimeError('UX19 invalid projection accepted')
        print('UX19 bounded read-only serialized projection verifier: PASS', flush=True)
        return
    require(args.manager and args.binary and ((args.direct_filesystem and args.desktop and args.seed) or
            (not args.direct_filesystem and not args.desktop and args.seed)),
            'manager, sender and split-store seed required; direct mode also requires desktop')
    driver = args.direct_filesystem
    manager, binary = args.manager.resolve(strict=True), args.binary.resolve(strict=True)
    require(os.geteuid() == 0, 'explicit administrator invocation required')
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    require(uid > 0 and gid > 0 and pwd.getpwuid(uid).pw_gid == gid, 'ordinary sudo caller required')
    os.umask(0o077)
    original = os.stat('/proc/self/ns/net')
    os.unshare(os.CLONE_NEWNET)
    now = os.stat('/proc/self/ns/net')
    require((original.st_dev, original.st_ino) != (now.st_dev, now.st_ino), 'namespace unchanged')
    isolated({'lo'})
    ordinary = {'user': uid, 'group': gid, 'extra_groups': [], 'env': ENV, 'umask': 0o077}
    storage = mounted_direct_storage(uid, gid, driver) if driver else mounted_storage(uid, gid)
    with storage as (base, paths, mount, detach, pressure):
        if driver:
            print(f'UX19 actual direct operational driver: {driver}', flush=True)
            preview_and_desktop(args.desktop.resolve(strict=True), manager, args.seed.resolve(strict=True),
                                base, paths, mount, detach, ordinary, driver)
        for name in ('profile', 'registry', 'agent', 'agent2', 'spool', 'spool2', 'conflict-spool', 'store',
                     'manifest', 'ipc', 'audit0', 'audit1'):
            (base/name).mkdir(mode=0o700)
            os.chown(base/name, uid, gid)

        def marker(name, content='ready\n'):
            path = base/name
            with path.open('x') as stream:
                stream.write(content)
                os.fchown(stream.fileno(), uid, gid)
                os.fchmod(stream.fileno(), 0o600)

        marker('profile/ingress.conf', ingress_profile(INGRESS_PORT))
        subprocess.run([str(binary), '--ux18h-seed', str(base)], **ordinary, check=True, timeout=20)
        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(ready_r); os.close(go_w)
            clients = []
            try:
                os.setsid()
                os.unshare(os.CLONE_NEWNET)
                isolated({'lo'})
                os.write(ready_w, b'N')
                await_bytes(go_r, b'C')
                configure('ksrecv1', '192.168.253.20/24')
                ip('address', 'add', '192.168.253.22/24', 'dev', 'ksrecv1')
                ip('address', 'add', '192.168.253.21/24', 'dev', 'ksrecv1')
                isolated({'lo', 'ksrecv1'})
                os.write(ready_w, b'R')
                await_bytes(go_r, b'S')
                for option in ('--ux18h-sender1', '--ux18h-sender2'):
                    clients.append(subprocess.Popen([str(binary), option, str(base)], **ordinary))
                deadline = time.monotonic() + 440
                for client in clients:
                    require(client.wait(timeout=max(1, deadline-time.monotonic())) == 0, 'sender failed')
                os.write(ready_w, b'T')
                await_bytes(go_r, b'X', 90)
                # A third address has no configured ingress authority.
                import socket
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as denied:
                    denied.settimeout(5)
                    denied.bind(('192.168.253.21', 0))
                    denied.connect(('192.168.253.10', INGRESS_PORT))
                    try:
                        require(denied.recv(1) == b'', 'unconfigured address received TLS data')
                    except ConnectionResetError:
                        pass
                subprocess.run([str(binary), '--ux18h-conflict', str(base)], **ordinary, check=True, timeout=25)
                os.write(ready_w, b'F')
                await_bytes(go_r, b'U', 240)
                clients = []
                for option in ('--ux20f-sender1', '--ux20f-sender2'):
                    clients.append(subprocess.Popen([str(binary), option, str(base/'retention')], **ordinary))
                deadline = time.monotonic() + 420
                for client in clients:
                    require(client.wait(timeout=max(1, deadline-time.monotonic())) == 0, 'retention sender failed')
                os.write(ready_w, b'V')
                await_bytes(go_r, b'Q', 180)
            except BaseException as error:
                print(f'UX18-H sender namespace failure: {error}', file=sys.stderr, flush=True)
                for client in clients:
                    if client.poll() is None:
                        client.kill(); client.wait(timeout=5)
                os._exit(1)
            os._exit(0)
        os.close(ready_w); os.close(go_r)
        proc = None
        child_reaped = False
        phase = 'namespace setup'
        started = time.monotonic()
        baseline_fds = baseline_rss = peak_fds = peak_rss = 0
        with tempfile.TemporaryFile() as output:
            try:
                await_bytes(ready_r, b'N')
                ip('link', 'add', 'ksrecv0', 'type', 'veth', 'peer', 'name', 'ksrecv1')
                ip('link', 'set', 'ksrecv1', 'netns', str(child))
                os.write(go_w, b'C'); await_bytes(ready_r, b'R')
                configure('ksrecv0', '192.168.253.10/24')
                isolated({'lo', 'ksrecv0'})
                common = [str(manager), '--storage-raw', str(paths['raw0']), '--storage-raw-next', str(paths['raw1']),
                          '--storage-index', str(paths['index0']), '--storage-index-next', str(paths['index1']),
                          '--storage-volume-state', str(base/'manifest'), '--ipc-dir', str(base/'ipc'),
                          '--index-pending', 'yes', '--ingress-profile', str(base/'profile'), '--enrollment-dir', str(base/'registry')]

                def sample():
                    nonlocal baseline_fds, baseline_rss, peak_fds, peak_rss
                    fd = len(list((Path('/proc')/str(proc.pid)/'fd').iterdir()))
                    rss = next(int(line.split()[1]) for line in (Path('/proc')/str(proc.pid)/'status').read_text().splitlines() if line.startswith('VmRSS:'))
                    if baseline_fds == 0:
                        baseline_fds, baseline_rss = fd, rss
                    peak_fds, peak_rss = max(peak_fds, fd), max(peak_rss, rss)

                def until(test, seconds, label):
                    deadline = time.monotonic() + seconds
                    while not test():
                        require(proc is not None and proc.poll() is None and time.monotonic() < deadline, label)
                        sample()
                        time.sleep(0.05)

                def start(stage):
                    nonlocal proc
                    output.seek(0); output.truncate()
                    old = resource.getrlimit(resource.RLIMIT_NOFILE)
                    require(old[0] == resource.RLIM_INFINITY or old[0] >= 64, 'descriptor prerequisite')
                    resource.setrlimit(resource.RLIMIT_NOFILE, (64, old[1]))
                    try:
                        proc = subprocess.Popen(common + ['--audit-dir', str(base/f'audit{stage}')] +
                                                (['--storage-volume-init', 'yes'] if stage == 0 else []),
                                                **ordinary, stdout=output, stderr=output)
                    finally:
                        resource.setrlimit(resource.RLIMIT_NOFILE, old)
                    until(lambda: b'"event":"manager_ready"' in os.pread(output.fileno(), 65536, 0), 25, 'manager readiness')
                    sample()

                def exchange(command, timeout=IPC_SECONDS):
                    return fixture_exchange(base/'ipc/manager.sock', command, ordinary, timeout)

                def status(timeout=IPC_SECONDS):
                    return volume_status(exchange(STATUS, timeout))

                bootstrap_allowed = True

                def raw_files():
                    if not driver:
                        return list(paths['raw0'].rglob('event-*.raw')) + list(paths['raw1'].rglob('event-*.raw'))
                    state = base/'manifest'
                    return committed_raw_files(state, paths, driver, allow_bootstrap=bootstrap_allowed, live=True)

                def raw_count():
                    return len(raw_files())

                def rotate(slots, target):
                    reply = exchange(f'KSIPC/1 ROTATE 0123456789abcdef {slots}\n')[0].split()[3:]
                    require(reply[0] in ('OK', 'PENDING'), 'manual handoff request')
                    until(lambda: status() == ['OK', *target], 25, 'manual handoff completion')

                def stop():
                    proc.send_signal(signal.SIGTERM)
                    require(proc.wait(timeout=15) == 0, 'graceful manager shutdown')

                phase = 'simultaneous trusted sessions'
                start(0); os.write(go_w, b'S')
                until(lambda: all((base/f'trusted{i}').is_file() for i in (1, 2)), 15, 'both TLS sessions must be trusted before sending')
                require(raw_count() == 0, 'premature receipt')
                sample()
                marker('send-first')
                phase = 'lost application ACK and restart'
                until(lambda: audit_events(base/'audit0').count('ingress_receipt_committed') == 2, 12, 'first two durable commitments')
                require(raw_count() == 2, 'first two receipts')
                initial = {p: p.read_bytes() for p in raw_files()}
                marker('discard-first')
                until(lambda: all((base/f'closed{i}').is_file() for i in (1, 2)), 10, 'discarded ACK sessions closed')
                # Let the manager observe both EOFs before restarting the listener.
                time.sleep(1.1)
                if driver:
                    # A real abrupt loss of the known fixture manager after both
                    # commits, before either sender can consume its ACK. Remove
                    # only its verified stale fixture IPC socket after reaping.
                    socket_path = base/'ipc/manager.sock'; original_socket = socket_path.lstat()
                    require(stat.S_ISSOCK(original_socket.st_mode) and original_socket.st_uid == uid, 'UX19 fixture IPC socket identity')
                    proc.kill(); require(proc.wait(timeout=10) == -signal.SIGKILL, 'UX19 abrupt manager stop')
                    stale = socket_path.lstat()
                    require(stat.S_ISSOCK(stale.st_mode) and stale.st_uid == uid and
                            (stale.st_dev, stale.st_ino) == (original_socket.st_dev, original_socket.st_ino), 'UX19 stale socket identity')
                    socket_path.unlink()
                else:
                    stop()
                start(1); marker('resume-senders')
                if driver: print('UX19 actual manager SIGKILL and committed lost ACK recovery: PASS', flush=True)
                phase = 'manual independent handoffs during delivery'
                until(lambda: raw_count() >= 4, 30, 'continued ingress after restart')
                require(raw_count() < TOTAL and not any((base/f'complete{i}').exists() for i in (1, 2)), 'handoff overlap prerequisite')
                rotate('1 -', ['1', '0'])
                bootstrap_allowed = False  # Require V5 after the first committed transition.
                until(lambda: raw_count() >= 8, 30, 'continued raw handoff ingress')
                require(raw_count() < TOTAL and not any((base/f'complete{i}').exists() for i in (1, 2)), 'indexed handoff overlap prerequisite')
                rotate('- 1', ['1', '1'])
                at_index_switch = raw_count()
                phase = 'distant raw unavailability during delivery'
                detach('raw0')
                substitute = None; original_substitute = None
                try:
                    if driver:
                        # Offer a private, writable native directory at the
                        # previously bound direct path. It must not be adopted.
                        substitute = paths['raw0']; substitute.mkdir(mode=0o700); os.chown(substitute, uid, gid)
                        original_substitute = substitute.lstat()
                    until(lambda: status()[0] == 'DEGRADED', 15, 'degraded history detected')
                    require(exchange(REQUEST)[0].split()[3] == 'UNAVAILABLE', 'complete history refuses missing raw')
                    committed = audit_events(base/'audit1').count('ingress_receipt_committed')
                    time.sleep(3)
                    require(audit_events(base/'audit1').count('ingress_receipt_committed') == committed, 'ACK authority blocked during missing history')
                finally:
                    if original_substitute is not None:
                        observed = substitute.lstat()
                        require(stat.S_ISDIR(observed.st_mode) and observed.st_uid == uid and
                                (observed.st_dev, observed.st_ino) == (original_substitute.st_dev, original_substitute.st_ino) and
                                not any(substitute.iterdir()), 'UX19 no writes to substituted direct parent')
                        substitute.rmdir()
                    mount('raw0')
                until(lambda: status() == ['OK', '1', '1'], 25, 'original media recovery')
                if driver: print('UX19 actual bound direct media substitution refusal and recovery: PASS', flush=True)
                phase = 'active indexed mount loss and raw-derived reconstruction'
                until(lambda: raw_count() >= at_index_switch + 1,
                      25, 'active evidence before indexed loss')
                existing = {p: p.read_bytes() for p in raw_files()}
                require(raw_count() <= 20, 'early handoff workload bound')
                direct_projection_original = []
                if driver:
                    # Prove the active direct index actually contains a real
                    # authenticated receipt before removing that mount.
                    def direct_projection_present():
                        state = base/'manifest'
                        try:
                            current = catalog_records(state, paths, driver)[-1]
                            require(current[3] == '1' and current[8].startswith('d:'), 'UX19 active direct index binding')
                            projection = role_references(state, current, False, driver, complete=True)['projection.sqlite3']
                            rows = projection_rows(projection)
                            if not rows: return False
                            require(all(1 <= n <= 128 and unit == 'ssh.service' and status_id == 2 for n, unit, status_id in rows),
                                    'UX19 direct indexed evidence identity')
                            direct_projection_original[:] = [(projection, sha(bounded_file(projection, 8*1024*1024)))]
                            return True
                        except (RuntimeError, OSError, sqlite3.Error):
                            return False
                    until(direct_projection_present, 25, 'UX19 authenticated direct index projection before loss')
                    print('UX19 authenticated direct index projection before mount loss: PASS', flush=True)
                detach('index1')
                until(lambda: status() == ['OK', '1', '0'], 25, 'automatic indexed reconstruction')
                require(all(p.read_bytes() == data for p, data in existing.items()), 'indexed reconstruction changed raw evidence')
                mount('index1')
                if driver:
                    require(len(direct_projection_original) == 1 and all(sha(bounded_file(path, 8*1024*1024)) == digest
                            for path, digest in direct_projection_original), 'UX19 original direct projection preserved after reconstruction')
                marker('continue-load')
                phase = 'sustained ingress and automatic quota rollover'
                # Retain the original 400-second phase deadline; a slow
                # read-only observation is not a second execution of a test,
                # nor permission to retry a failed request or replay a mutation.
                quota_deadline = time.monotonic() + 400
                while True:
                    remaining = quota_deadline - time.monotonic()
                    require(proc.poll() is None and remaining > 0, 'automatic raw quota rollover preserves index role')
                    observed = status(min(QUOTA_IPC_SECONDS, remaining))
                    require(time.monotonic() < quota_deadline, 'automatic raw quota rollover phase deadline')
                    if observed == ['OK', '0', '0']:
                        break
                    sample()
                    time.sleep(0.05)
                require(raw_count() < TOTAL and not all((base/f'complete{i}').exists() for i in (1, 2)), 'raw capacity overlap prerequisite')
                phase = 'actual raw filesystem capacity pressure during delivery'
                with pressure('raw0'):
                    until(lambda: status() == ['OK', '1', '0'], 30, 'automatic distinct raw capacity rollover')
                phase = 'complete durable delivery and projection drain'
                until(lambda: all((base/f'complete{i}').is_file() for i in (1, 2)), 400, 'both durable outboxes drain')
                await_bytes(ready_r, b'T', 10)
                require(raw_count() == TOTAL, 'all durable receipts present exactly once')
                require(all(p.read_bytes() == data for p, data in initial.items()), 'lost ACK retry changed original bytes')

                def fully_indexed():
                    try:
                        return len(catalog_rows(base, paths if driver else None, driver)) == TOTAL
                    except (RuntimeError, OSError, sqlite3.Error):
                        return False

                until(fully_indexed, 45, 'complete projection drain')
                transitions = (['1', '0'], ['1', '1'], ['1', '0'], ['0', '0'], ['1', '0'])
                for cursor, expected in enumerate(transitions):
                    fields = exchange(f'KSIPC/1 VOLUMELOG 0123456789abcdef {cursor}\n')[0].split()[3:]
                    require(fields == ['OK', '1', '0', '5', str(cursor+1), *expected], 'ordered manual and automatic transitions')
                phase = 'authenticated conflicting retry'
                before = audit_events(base/'audit1')
                os.write(go_w, b'X'); await_bytes(ready_r, b'F', 40)
                after = audit_events(base/'audit1')
                require(after.count('ingress_receipt_authorized') == before.count('ingress_receipt_authorized') + 1 and
                        after.count('ingress_receipt_committed') == before.count('ingress_receipt_committed') and raw_count() == TOTAL,
                        'conflicting receipt reached sink but was not committed')
                phase = 'historical IPC pagination and evidence reconciliation'
                ids = []
                command = REQUEST
                for _ in range(21):
                    page = exchange(command)
                    header = page[0].split()
                    require(header[3] == 'OK', 'complete history page')
                    ids.extend(int(row.split()[0]) for row in page[1:])
                    if header[6] == '0': break
                    require(len(page) == 9, 'bounded page size')
                    command = f'KSIPC/1 EVENTS 0123456789abcdef A - - - {ids[-1]} {header[5]} {header[4]}\n'
                require(len(ids) == TOTAL and ids == sorted(set(ids)), 'ordered unique global IDs')
                sample()
                require(peak_fds <= 64 and peak_rss <= baseline_rss + 65536, 'sampled process resource envelope')
                # Explicit profile withdrawal must end the listener and manager.
                (base/'profile/ingress.conf').unlink()
                require(proc.wait(timeout=12) == 1 and not (base/'ipc/manager.sock').exists(), 'profile withdrawal')
                evidence = catalog_rows(base, paths if driver else None, driver)
                require(ids == sorted(evidence), 'manager page/raw/index ID reconciliation')
                events = audit_events(base/'audit0') + audit_events(base/'audit1')
                require(events.count('ingress_receipt_committed') >= TOTAL + 2 and 0 < events.count('pending_indexed') <= TOTAL and
                        events.count('storage_rotated') == 5 and 'storage_unavailable' in events and 'storage_recovered' in events,
                        'durable receipt/index/transition/recovery audit reconciliation')
                phase = 'UX20-F retention-enabled authenticated ingress'
                retention_ingress(base, paths, manager, binary, args.seed.resolve(strict=True), ordinary, driver, go_w, ready_r)
                os.write(go_w, b'Q')
                _, child_status = os.waitpid(child, 0)
                child_reaped = True
                require(os.WIFEXITED(child_status) and os.WEXITSTATUS(child_status) == 0, 'sender namespace shutdown')
                print(f'UX18-H delivered {TOTAL} unique records; elapsed {time.monotonic()-started:.3f}s; '
                      f'FD baseline/peak {baseline_fds}/{peak_fds}; RSS KiB baseline/peak {baseline_rss}/{peak_rss}', flush=True)
                print('UX18-H simultaneous authenticated senders, lost ACK restart, manual and automatic handoffs, degraded recovery and exact evidence reconciliation: PASS')
                if driver:
                    print(f'UX19 actual {driver} direct authenticated manager, capacity rollover and exact reconciliation: PASS', flush=True)
            except BaseException:
                size = os.fstat(output.fileno()).st_size
                tail = os.pread(output.fileno(), min(size, 4096), max(0, size-4096))
                print(f'UX18-H failed phase: {phase}; manager exit: {proc.poll() if proc else None}', file=sys.stderr)
                print(tail.decode('utf-8', errors='replace'), file=sys.stderr)
                raise
            finally:
                if proc is not None and proc.poll() is None:
                    proc.kill(); proc.wait(timeout=5)
                os.close(ready_r); os.close(go_w)
                if not child_reaped:
                    try:
                        os.killpg(child, signal.SIGKILL)
                    except ProcessLookupError:
                        try: os.kill(child, signal.SIGKILL)
                        except ProcessLookupError: pass
                    os.waitpid(child, 0)

    if driver:
        print(f'UX19 actual {driver} direct operational closure candidate: PASS', flush=True)


if __name__ == '__main__':
    main()
