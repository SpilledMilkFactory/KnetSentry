#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Non-root disposable actual manager volume startup, rotation and query fixture."""
import argparse
import hashlib
import json
import os
import resource
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manager', required=True, type=Path)
    parser.add_argument('--seed', required=True, type=Path)
    parser.add_argument('--pending-handoff', action='store_true')
    parser.add_argument('--scalability', action='store_true', help='extend the real manager workload beyond 128 generations')
    args = parser.parse_args()
    require(os.geteuid() != 0, 'Run as ordinary user')
    require(not (args.pending_handoff and args.scalability), 'Select one fixture extension')
    manager, seed = (str(p.resolve(strict=True)) for p in (args.manager, args.seed))
    with tempfile.TemporaryDirectory(prefix='ks-ux18a-', dir='/var/tmp') as root_name:
        root = Path(root_name)
        for name in ('raw0', 'raw1', 'index0', 'index1', 'manifest', 'ipc', 'audit0', 'audit1', 'audit2'):
            (root / name).mkdir(mode=0o700)
        subprocess.run([seed, '--ux18d-seed-pending' if args.pending_handoff else '--ux18a-seed',
                        str(root/'raw0'), str(root/'index0')], check=True, timeout=20)
        common = [manager, '--storage-raw', str(root/'raw0'), '--storage-index', str(root/'index0'),
                  '--storage-raw-next', str(root/'raw1'), '--storage-raw-next', str(root/'unused-spare'), '--storage-index-next', str(root/'index1'),
                  '--storage-volume-state', str(root/'manifest'), '--ipc-dir', str(root/'ipc'), '--index-pending', 'yes']
        def exchange(command):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.connect(str(root/'ipc/manager.sock'))
                message = command.encode('ascii')
                client.sendall(len(message).to_bytes(4, 'big') + message)
                with client.makefile('rb') as stream:
                    header = stream.read(4)
                    require(len(header) == 4, 'IPC response framing')
                    size = int.from_bytes(header, 'big')
                    require(0 < size <= 4096, 'IPC response bound')
                    payload = stream.read(size)
                    require(len(payload) == size, 'IPC truncated response')
                    return payload.decode('ascii').splitlines()
        request = 'KSIPC/1 EVENTS 0123456789abcdef A - - - 0 0 -\n'
        status = 'KSIPC/1 VOLUMES 0123456789abcdef\n'
        if args.pending_handoff:
            with tempfile.TemporaryFile() as output:
                proc = subprocess.Popen(common + ['--audit-dir', str(root/'audit0'), '--storage-volume-init', 'yes'],
                                        stdout=output, stderr=output, umask=0o077)
                try:
                    deadline = time.monotonic() + 15
                    while b'"event":"manager_ready"' not in os.pread(output.fileno(), 65536, 0):
                        require(proc.poll() is None and time.monotonic() < deadline, 'manager readiness')
                        time.sleep(0.02)
                    reply = exchange('KSIPC/1 ROTATE 0123456789abcdef 1 -\n')
                    require(reply[0].split()[3:] == ['PENDING', '0', '0'], 'pending raw handoff accepted')
                    require(exchange(status)[0].split()[3:] == ['PENDING', '0', '0'], 'queued state visible')
                    # Supersede with a combined handoff while the backlog remains.
                    reply = exchange('KSIPC/1 ROTATE 0123456789abcdef 1 1\n')
                    require(reply[0].split()[3:] == ['PENDING', '0', '0'], 'combined handoff queued')
                    # Stop before the queued six-row backlog drains; restart must
                    # restore the durable intent and continue processing.
                    proc.send_signal(signal.SIGTERM)
                    require(proc.wait(timeout=10) == 0, 'pending handoff shutdown')
                    output.seek(0)
                    output.truncate()
                    proc = subprocess.Popen(common + ['--audit-dir', str(root/'audit1')],
                                            stdout=output, stderr=output, umask=0o077)
                    deadline = time.monotonic() + 15
                    while b'"event":"manager_ready"' not in os.pread(output.fileno(), 65536, 0):
                        require(proc.poll() is None and time.monotonic() < deadline, 'restart readiness')
                        time.sleep(0.02)
                    deadline = time.monotonic() + 20
                    while True:
                        observed = exchange(status)[0].split()[3:]
                        if observed == ['OK', '1', '1']:
                            break
                        require(observed == ['PENDING', '0', '0'] and proc.poll() is None and
                                time.monotonic() < deadline, 'queued handoff completion')
                        time.sleep(0.1)
                    require(exchange('KSIPC/1 VOLUMELOG 0123456789abcdef 0\n')[0].split()[3:] ==
                            ['OK', '1', '1', '1', '1', '1', '1'], 'durable transition after restart')
                    page = exchange(request)
                    require(len(page) == 7 and page[0].split()[3] == 'OK' and
                            [int(row.split()[0]) for row in page[1:]] == list(range(1, 7)), 'historical evidence after queued handoff')
                    proc.send_signal(signal.SIGTERM)
                    require(proc.wait(timeout=10) == 0, 'queued manager shutdown')
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)
            records = [json.loads(line)['event'] for stage in (0, 1)
                       for line in (root/f'audit{stage}'/'service-audit.jsonl').read_text().splitlines()]
            require(records.count('storage_rotation_authorized') == 2 and records.count('storage_rotated') == 1 and
                    records.count('pending_indexed') == 6, 'queued handoff audit')
            print('UX18-E actual manager durable queued handoff and transition IPC: PASS')
            print('UX18-D actual manager queued primary handoff and historical IPC: PASS')
            return
        for stage in (0, 1):
            extra = ['--storage-volume-init', 'yes'] if stage == 0 else []
            with tempfile.TemporaryFile() as output:
                proc = subprocess.Popen(common + ['--audit-dir', str(root/f'audit{stage}')] + extra,
                                        stdout=output, stderr=output, umask=0o077)
                try:
                    deadline = time.monotonic() + 15
                    while b'"event":"manager_ready"' not in os.pread(output.fileno(), 65536, 0):
                        require(proc.poll() is None and time.monotonic() < deadline, 'manager readiness')
                        time.sleep(0.05)
                    require(exchange(status)[0].split()[3:] == ['OK', str(stage), str(stage)], 'active slots')
                    page = exchange(request)
                    require(len(page) == 2 and page[0].split()[3] == 'OK' and page[1].split()[0] == '1', 'adopted historical query')
                    if stage == 0:
                        for raw, index, request_slots in ((1, 0, '1 -'), (1, 1, '- 1')):
                            reply = exchange(f'KSIPC/1 ROTATE 0123456789abcdef {request_slots}\n')
                            require(reply[0].split()[3:] == ['OK', str(raw), str(index)], 'committed rotation')
                        require(exchange('KSIPC/1 ROTATE 0123456789abcdef 2 1\n')[0].split()[3:] == ['REFUSED', '1', '1'], 'unconfigured target')
                        require(exchange(request)[1:] == page[1:], 'history after rotation')
                    if stage == 1:
                        # Both intermediate transitions survive restart, in order.
                        for cursor, expected in ((0, ['1', '0']), (1, ['1', '1'])):
                            fields = exchange(f'KSIPC/1 VOLUMELOG 0123456789abcdef {cursor}\n')[0].split()
                            require(fields[3:] == ['OK', '1', '1', '2', str(cursor + 1), *expected], 'ordered transition replay')
                    proc.send_signal(signal.SIGTERM)
                    require(proc.wait(timeout=10) == 0, 'graceful manager stop')
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)
            records = [json.loads(line)['event'] for line in (root/f'audit{stage}'/'service-audit.jsonl').read_text().splitlines()]
            require(records.count('storage_activated') == 1, 'activation audit')
            require(records.count('storage_rotated') == (2 if stage == 0 else 0), 'rotation audit')
        result = subprocess.run(common + ['--audit-dir', str(root/'audit2'), '--storage-volume-init', 'yes'],
                                capture_output=True, timeout=10)
        require(result.returncode != 0, 'existing manifest reinitialization accepted')
        # A synthetic legacy metadata prefix exercises the real migration/IPC
        # boundary without pretending to have performed 4096 physical handoffs.
        manifest = root/'manifest/volumes.v1'
        lines = manifest.read_text().splitlines()
        require(lines[1] == 'KNETSENTRY-VOLUMES-V5' and lines[4] == 'B', 'catalogued manifest shape')
        count = int(lines[5])
        require(0 < count <= 32, 'small fixture catalog count')
        def object_lines(digest):
            require(len(digest) == 64 and all(c in '0123456789abcdef' for c in digest), 'metadata digest')
            data = (root/'manifest/transition-history'/digest).read_bytes()
            require(hashlib.sha256(data).hexdigest() == digest, 'metadata checksum')
            return data.decode('ascii').splitlines()
        catalog = object_lines(lines[6])
        require(catalog[:3] == ['KNETSENTRY-GENERATION-CATALOG-1', '0', '0'] and
                len(catalog) == 3 + count, 'fixture catalog root')
        entries = []
        for ordinal, digest in enumerate(catalog[3:]):
            record = object_lines(digest)
            require(record[1] == str(ordinal) and
                    ((record[0] == 'KNETSENTRY-GENERATION-1' and len(record) == 9) or
                     (record[0] == 'KNETSENTRY-GENERATION-2' and len(record) == 10 and
                      len(record[9]) == 64 and all(c in '0123456789abcdef' for c in record[9])) or
                     (record[0] == 'KNETSENTRY-GENERATION-3' and len(record) == 12 and
                      len(record[9]) == 64 and all(c in '0123456789abcdef' for c in record[9]) and
                      (record[10] == '-' or (len(record[10]) == 64 and
                       all(c in '0123456789abcdef' for c in record[10]))) and
                      record[11].isdigit())),
                    'fixture generation record')
            # Deliberate legacy migration fixture: V3 cannot encode seals.
            entries.extend(record[2:9])
        end = 7
        require(lines[end:end+3] == ['-', '-', '2'], 'fixture journal shape')
        legacy = ['KNETSENTRY-VOLUMES-V3', *lines[2:4], str(count), *entries, *lines[end:end+2], '4096']
        for n in range(4096):
            legacy.extend(('1', str(n % 2)))
        legacy.extend(lines[end+4:])
        body = '\n'.join(legacy) + '\n'
        manifest.write_text(hashlib.sha256(body.encode('ascii')).hexdigest() + '\n' + body)
        for stage in ((3, 4, 5) if args.scalability else (3, 4)):
            (root/f'audit{stage}').mkdir(mode=0o700)
            with tempfile.TemporaryFile() as output:
                # The extended manager process (including restart) inherits a
                # descriptor budget far below two permanent owners per pair.
                original_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
                if args.scalability and stage >= 4:
                    require(original_limit[0] >= 64, 'manager fixture descriptor prerequisite')
                    resource.setrlimit(resource.RLIMIT_NOFILE, (64, original_limit[1]))
                try:
                    proc = subprocess.Popen(common + ['--audit-dir', str(root/f'audit{stage}')],
                                            stdout=output, stderr=output, umask=0o077)
                finally:
                    resource.setrlimit(resource.RLIMIT_NOFILE, original_limit)
                try:
                    deadline = time.monotonic() + 30
                    while b'"event":"manager_ready"' not in os.pread(output.fileno(), 65536, 0):
                        require(proc.poll() is None and time.monotonic() < deadline, 'wide journal manager readiness')
                        time.sleep(0.05)
                    if stage == 3:
                        require(exchange('KSIPC/1 VOLUMELOG 0123456789abcdef 4095\n')[0].split()[3:] ==
                                ['OK', '1', '1', '4096', '4096', '1', '1'], 'legacy ceiling IPC')
                        require(exchange('KSIPC/1 ROTATE 0123456789abcdef 0 -\n')[0].split()[3:] ==
                                ['OK', '0', '1'], 'real handoff above legacy journal ceiling')
                    if stage < 5:
                        require(exchange('KSIPC/1 VOLUMELOG 0123456789abcdef 4096\n')[0].split()[3:] ==
                                ['OK', '0', '1', '4097', '4097', '0', '1'], 'wide cursor IPC and restart')
                    require(exchange(request)[1:] == page[1:], 'wide journal retains historical evidence')
                    def fd_count():
                        return len(list((Path('/proc')/str(proc.pid)/'fd').iterdir()))
                    def rss_kib():
                        for line in (Path('/proc')/str(proc.pid)/'status').read_text().splitlines():
                            if line.startswith('VmRSS:'):
                                return int(line.split()[1])
                        raise RuntimeError('manager RSS unavailable')
                    if args.scalability and stage == 4:
                        base_fds, base_rss = fd_count(), rss_kib()
                        peak_fds, peak_rss = base_fds, base_rss
                        started = time.monotonic()
                        # Four actual generations already exist. The legacy
                        # 4096 transition prefix was synthetic; these 127 new
                        # handoffs each create real generation directories.
                        for step in range(1, 128):
                            slot = step % 2
                            fields = exchange(f'KSIPC/1 ROTATE 0123456789abcdef {slot} -\n')[0].split()[3:]
                            require(fields == ['OK', str(slot), '1'], f'actual handoff {step}')
                            if step % 8 == 0 or step == 127:
                                peak_fds = max(peak_fds, fd_count())
                                peak_rss = max(peak_rss, rss_kib())
                            require(time.monotonic() - started < 240, 'extended manager workload deadline')
                        require(int(manifest.read_text().splitlines()[5]) == 131, '131 actual manager generations')
                        require(peak_fds <= base_fds + 12 and peak_rss <= base_rss + 65536,
                                'sampled manager resource envelope')
                        require(exchange('KSIPC/1 VOLUMELOG 0123456789abcdef 4223\n')[0].split()[3:] ==
                                ['OK', '1', '1', '4224', '4224', '1', '1'], 'extended ordered transition IPC')
                        require(exchange(request)[1:] == page[1:], 'extended manager historical query')
                        print(f'UX18-G.4 manager 127 additional handoffs: {time.monotonic() - started:.3f}s; '
                              f'FD baseline/peak {base_fds}/{peak_fds}; RSS KiB baseline/peak {base_rss}/{peak_rss}')
                    if args.scalability and stage == 5:
                        require(int(manifest.read_text().splitlines()[5]) == 131 and
                                exchange(status)[0].split()[3:] == ['OK', '1', '1'], 'extended manager restart')
                        require(exchange('KSIPC/1 VOLUMELOG 0123456789abcdef 4223\n')[0].split()[3:] ==
                                ['OK', '1', '1', '4224', '4224', '1', '1'], 'extended journal survives restart')
                        # Resolve one distant historical raw directory from the
                        # authoritative digest-verified catalog, not an orphan.
                        ordinal = 100
                        digest = manifest.read_text().splitlines()[6]
                        while True:
                            node = object_lines(digest)
                            require(node[0] == 'KNETSENTRY-GENERATION-CATALOG-1', 'extended catalog domain')
                            level, offset = int(node[1]), int(node[2])
                            require(level >= 0 and offset <= ordinal, 'extended catalog address')
                            digest = node[3 + (ordinal - offset) // (32 ** level)]
                            if level == 0:
                                break
                        historical = object_lines(digest)
                        require(historical[1] == str(ordinal), 'distant record ordinal')
                        raw_path = Path(historical[4])
                        require(raw_path.parent in (root/'raw0', root/'raw1') and
                                raw_path.name.startswith('.knetsentry-generation-'), 'disposable historical directory')
                        held = root/'held-distant-raw'
                        raw_path.rename(held)
                        try:
                            unavailable = exchange(request)
                            require(unavailable[0].split()[3] == 'UNAVAILABLE' and len(unavailable) == 1,
                                    'explicit history refuses distant missing generation')
                            deadline = time.monotonic() + 25
                            while exchange(status)[0].split()[3] != 'DEGRADED':
                                require(proc.poll() is None and time.monotonic() < deadline, 'bounded scrub detects distant loss')
                                time.sleep(0.2)
                        finally:
                            held.rename(raw_path)
                        deadline = time.monotonic() + 35
                        while exchange(status)[0].split()[3] != 'OK':
                            require(proc.poll() is None and time.monotonic() < deadline, 'complete clean sweep restores manager status')
                            time.sleep(0.2)
                        require(exchange(request)[1:] == page[1:], 'restored original manager history')
                        require(fd_count() < 64, 'manager restart descriptor bound')
                        print('UX18-G.4 actual manager 131 generations, bounded descriptors, restart and distant recovery: PASS')
                    proc.send_signal(signal.SIGTERM)
                    require(proc.wait(timeout=10) == 0, 'wide journal graceful stop')
                except Exception:
                    size = os.fstat(output.fileno()).st_size
                    print(f'UX18-G manager fixture stage {stage} failed; exit={proc.poll()}; '
                          f'diagnostic tail={os.pread(output.fileno(), min(size, 4096), max(size - 4096, 0))!r}',
                          flush=True)
                    raise
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5)
        print('UX18-G actual manager legacy journal migration and wide cursor IPC: PASS')
    print('UX18-A actual manager manifest, slot rotation, historical IPC and restart: PASS')


if __name__ == '__main__':
    main()
