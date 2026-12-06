#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Actual manager, persistent SQLite fixture, bounded IPC and optional rendered GUI."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'scripts'))
from check_m25_audit_runtime import DROP, UID, GID, private, ready, start, require
from check_m23_ipc_runtime import frame, query, unprivileged
from live8_manager_fixture import require_unregistered_rates

REQUEST = b'KSIPC/1 EVENTS 0123456789abcdef A - - - 0 0 -\n'


def main():
    os.umask(0o077)
    manager, probe = (Path(arg).resolve() for arg in sys.argv[1:3])
    desktop = Path(sys.argv[3]).resolve() if len(sys.argv) == 4 else None
    with tempfile.TemporaryDirectory(prefix='ks68-', dir='/var/tmp') as name:
        base = Path(name)
        if DROP:
            os.chown(base, UID, GID)
        ipc = private(base / 'ipc')
        store = private(base / 'store')
        audit = private(base / 'audit')
        missing = private(base / 'missing')
        rejected_audit = private(base / 'reject-audit')
        db = store / 'events-m64.sqlite3'

        def invoke(binary, *args):
            return subprocess.run([str(binary), *map(str, args)], capture_output=True, timeout=18,
                                  preexec_fn=unprivileged if DROP else None, check=False)

        def exchange(payload, limit=4096):
            reply = query(ipc / 'manager.sock', frame(payload), DROP)
            if not reply:
                return b''
            require(len(reply) >= 4 and int.from_bytes(reply[:4], 'big') == len(reply) - 4 <= limit,
                    'invalid reply frame')
            return reply[4:]

        rate_credentials = dict(user=UID, group=GID, extra_groups=[]) if DROP else {}

        def launch(directory, audit_directory):
            return start(manager, ['--ipc-dir', str(ipc), '--audit-dir', str(audit_directory),
                                   '--event-store-dir', str(directory)])

        def stop(proc):
            proc.terminate()
            proc.communicate(timeout=8)
            require(proc.returncode == 0, 'manager failed to stop')

        require(invoke(probe, '--seed', store).returncode == 0, 'fixture seed failed')
        require(invoke(probe, '--seed', store).returncode != 0, 'fixture overwrote existing records')
        require(invoke(manager, '--ipc-dir', ipc, '--event-store-dir', store).returncode != 0,
                'unaudited inspection enabled')
        require(invoke(manager, '--ipc-dir', ipc, '--audit-dir', rejected_audit, '--event-store-dir', missing).returncode != 0,
                'missing store activation accepted')
        require(not list(missing.iterdir()) and not (ipc / 'manager.sock').exists(), 'missing store created')
        inactive = start(manager, ['--ipc-dir', str(ipc)])
        try:
            ready(inactive)
            require(exchange(REQUEST) == b'', 'non-opted-in manager exposed an event page')
            require_unregistered_rates(ipc / 'manager.sock', rate_credentials)
        finally:
            stop(inactive)
        original = db.read_bytes()
        proc = launch(store, audit)
        try:
            ready(proc)
            require(invoke(probe, '--client', ipc).returncode == 0, 'native client contract failed')
            if DROP:
                require(query(ipc / 'manager.sock', frame(REQUEST), False) == b'', 'foreign UID accepted')
            page = exchange(REQUEST).splitlines()
            require(len(page) == 9 and page[0].split()[3] == b'OK' and page[0].endswith(b' 1'), 'page bound')
            require([int(row.split()[0]) for row in page[1:]] == list(range(1, 9)), 'wrong page IDs')
            session, revision = page[0].split()[4:6]
            continuation = b'KSIPC/1 EVENTS 0123456789abcdef A - - - 8 ' + revision + b' ' + session + b'\n'
            require(exchange(REQUEST.replace(b' - - - ', b' - - *.service ')) == b'', 'wildcard accepted')
            require(exchange(REQUEST + b'extra') == b'', 'trailing request accepted')
            require(exchange(b'KSIPC/1 ADMIN 0123456789abcdef\n') == b'', 'admin accepted')
            require(exchange(REQUEST.replace(b' A ', b' X ')) == b'', 'unknown sort accepted')
            require(exchange(REQUEST.replace(b' A ', b' D ')).splitlines()[1].startswith(b'20 '), 'descending order')
            if desktop:
                def query_count():
                    return sum(json.loads(line)['event'] == 'events_authorized'
                               for line in (audit / 'service-audit.jsonl').read_text().splitlines())
                before = query_count()
                result = invoke(desktop, '--ipc-dir', ipc, '--self-test-events')
                require(result.returncode == 0 and b'M6.8 rendered event explorer: PASS' in result.stdout,
                        'rendered explorer contract failed')
                require(b'M8.7 event keyboard inspection: PASS' in result.stdout, 'M8.7 keyboard inspection')
                print('M8.7 event keyboard inspection: PASS')
                require(b'M8.8 event record palette pairing: PASS' in result.stdout, 'M8.8 record palette')
                print('M8.8 event record palette pairing: PASS')
                require(b'UX3 event visible record cells and palette: PASS' in result.stdout, 'UX3 rendered record presentation')
                print('UX3 event visible record cells and palette: PASS')
                require(b'M8.6 rendered event presets, saved views and cross-view clearing: PASS' in result.stdout, 'M8.6 rendered controls')
                require(query_count() - before == 4, 'M8.6 unexpected authorized query count')
                print('M8.6 rendered event presets, saved views and cross-view clearing: PASS')
            # Existing developer store must not be mutated by these searches.
            require(db.read_bytes() == original, 'query altered database bytes')
        finally:
            stop(proc)
        records = [json.loads(line) for line in (audit / 'service-audit.jsonl').read_text().splitlines()]
        require(any(row['event'] == 'events_authorized' for row in records), 'missing authorization audit')
        require('ssh.service' not in (audit / 'service-audit.jsonl').read_text(), 'source leaked into audit')
        # Restart retains records but invalidates old instance continuation.
        proc = launch(store, private(base / 'audit2'))
        try:
            ready(proc)
            require(exchange(continuation).split()[3] == b'STALE', 'old session accepted after restart')
            require_unregistered_rates(ipc / 'manager.sock', rate_credentials)
            require(exchange(REQUEST).splitlines()[1].startswith(b'1 '), 'restart lost stored evidence')
            with sqlite3.connect(db) as connection:
                connection.execute("UPDATE evidence_integrity SET sha256=? WHERE id=20", ('0' * 64,))
            corrupt = exchange(REQUEST.replace(b' - - - ', b' - - fixture.service ')).splitlines()
            require(len(corrupt) == 1 and corrupt[0].split()[3] == b'INTEGRITY', 'filtered corruption exposed a page')
        finally:
            stop(proc)
        restart_records = [json.loads(line) for line in (base / 'audit2' / 'service-audit.jsonl').read_text().splitlines()]
        require(any(row['event'] == 'request_rejected' for row in restart_records) and
                not any(row['event'] == 'network_accounting_authorized' for row in restart_records),
                'unregistered accounting refusal audit missing')
        print('LIVE10 actual unregistered rate endpoint refusal after restart: PASS')
        print('M6.8 real SQLite manager, native IPC, opt-in, audit, restart and integrity refusal: PASS')
        if desktop:
            print('M6.8 rendered event explorer: PASS')
        else:
            # Exercise the production volume owner, audited Unix socket and
            # native client using a test-only overlay-enabled owner. No sudo.
            network = private(base / 'network')
            for name in ('raw', 'index', 'manifest'):
                private(network / name)
            seeded = invoke(probe, '--seed-network-volume', network)
            require(seeded.returncode == 0, 'typed network volume seed failed: ' + seeded.stderr.decode(errors='replace')[:200])
            network_audit = private(base / 'network-audit')
            network_request = b'KSIPC/1 EVENTS 0123456789abcdef A 4 - lan-packet 0 0 -\n'
            proc = start(probe, ['--serve-network-volume', str(network), str(ipc), str(network_audit)])
            try:
                deadline = time.monotonic() + 8
                while not (ipc / 'manager.sock').exists():
                    require(proc.poll() is None and time.monotonic() < deadline, 'typed network fixture readiness')
                    time.sleep(0.02)
                response = exchange(network_request, 16384).splitlines()
                require(len(response) == 9 and response[0].split()[3] == b'OK' and response[0].endswith(b' 1'),
                        'typed network actual frame missing or wrong page')
                require([int(row.split()[0]) for row in response[1:]] == list(range(1, 9)) and
                        all(row.split()[7:9] == [b'4', b'lan-packet'] for row in response[1:]), 'typed network actual frame identity')
                native = invoke(probe, '--client-network', ipc)
                require(native.returncode == 0 and b'LIVE9 actual typed network IPC transport and native client: PASS' in native.stdout and
                        b'LIVE10 actual indexed network query and accounting IPC: PASS' in native.stdout and
                        b'LIVE10 actual inventory attribution, rollup and rate IPC: PASS' in native.stdout and
                        b'LIVE10 actual manager catalog and detailed history IPC: PASS' in native.stdout,
                        'typed network native client failed: ' + native.stderr.decode(errors='replace')[:200])
                if DROP:
                    require(query(ipc / 'manager.sock', frame(network_request), False) == b'', 'foreign UID network history accepted')
            finally:
                stop(proc)
            audit_rows = [json.loads(line) for line in (network_audit / 'service-audit.jsonl').read_text().splitlines()]
            require(sum(row['event'] == 'events_authorized' for row in audit_rows) >= 4, 'typed network query audit missing')
            print('LIVE9 actual typed network IPC transport and native client: PASS')
            print('LIVE10 actual indexed network query and accounting IPC: PASS')
            print('LIVE10 actual inventory attribution, rollup and rate IPC: PASS')
            print('LIVE10 actual manager catalog and detailed history IPC: PASS')
            index_dir = private(base / 'index-store')
            index_db = index_dir / db.name
            require(invoke(probe, '--seed-index', index_dir).returncode == 0, 'index fixture seed')

            def args(audit_path):
                return ['--ipc-dir', str(ipc), '--audit-dir', str(audit_path),
                        '--event-store-dir', str(index_dir)]

            def evidence():
                with closing(sqlite3.connect(index_db)) as conn:
                    return (conn.execute('SELECT id,binding,unit,wire,mode,received,endpoint,cursor FROM events ORDER BY id').fetchall(),
                            conn.execute('SELECT * FROM evidence_integrity ORDER BY id').fetchall())

            def index_events(audit_path):
                rows = [json.loads(line) for line in (audit_path / 'service-audit.jsonl').read_text().splitlines()]
                return [row['event'] for row in rows if row['event'].startswith('pending_index')]

            def wait_for_count(count):
                end = time.monotonic() + 10
                while time.monotonic() < end:
                    page = exchange(REQUEST).splitlines()
                    require(bool(page) and page[0].split()[3] == b'OK', 'index query failed')
                    if len(page) - 1 >= count:
                        return
                    time.sleep(0.1)
                raise RuntimeError('pending index did not become searchable')

            before = evidence()
            require(len(before[0]) == 3, 'pending seed count')
            require(invoke(manager, '--index-pending', 'yes').returncode == 2, 'missing store consent accepted')
            require(invoke(manager, '--ipc-dir', ipc, '--event-store-dir', index_dir,
                           '--index-pending', 'yes').returncode == 2, 'unaudited indexing accepted')
            require(invoke(manager, '--index-pending', 'no').returncode == 2, 'invalid indexing option')
            conflicting = private(base / 'index-conflicting-audit')
            require(invoke(manager, *args(conflicting), '--index-pending', 'yes',
                           '--alert-dir', missing, '--alert-access', 'read').returncode == 2,
                    'combined alert scope and indexing accepted')
            require(not list(conflicting.iterdir()), 'invalid configuration created audit state')
            unsafe_audit = private(base / 'index-unsafe-audit')
            unsafe_audit.chmod(0o755)
            require(invoke(manager, *args(unsafe_audit), '--index-pending', 'yes').returncode == 6,
                    'unsafe audit directory accepted')
            require(evidence() == before and not list(unsafe_audit.iterdir()), 'refused startup mutated evidence')
            require(invoke(manager, '--index-pending', 'yes', '--index-pending', 'yes').returncode == 2,
                    'duplicate indexing option')
            default_audit = private(base / 'index-default-audit')
            original_index = index_db.read_bytes()
            proc = start(manager, args(default_audit))
            try:
                ready(proc)
                time.sleep(1.2)
                require(len(exchange(REQUEST).splitlines()) == 1, 'default manager indexed evidence')
            finally:
                stop(proc)
            require(index_db.read_bytes() == original_index and not index_events(default_audit), 'default store mutated')
            first_audit = private(base / 'index-audit1')
            proc = start(manager, args(first_audit) + ['--index-pending', 'yes'])
            try:
                ready(proc)
                wait_for_count(1)
            finally:
                stop(proc)
            second_audit = private(base / 'index-audit2')
            proc = start(manager, args(second_audit) + ['--index-pending', 'yes'])
            try:
                ready(proc)
                wait_for_count(3)
                time.sleep(1.2)
                page = exchange(REQUEST).splitlines()
                require([int(row.split()[0]) for row in page[1:]] == [1, 2, 3], 'index order or identity')
            finally:
                stop(proc)
            require(evidence() == before, 'indexing changed raw evidence or integrity commitments')
            require(index_events(first_audit) + index_events(second_audit) ==
                    ['pending_index_authorized', 'pending_indexed'] * 3, 'missing or duplicate index audit')
            failed_audit = private(base / 'index-failure-audit')
            proc = start(manager, args(failed_audit) + ['--index-pending', 'yes'])
            withdrawn = index_dir / 'withdrawn.sqlite3'
            try:
                ready(proc)
                index_db.rename(withdrawn)
                proc.communicate(timeout=8)
                require(proc.returncode == 1 and not index_db.exists(), 'withdrawn store not refused')
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate(timeout=5)
            require(not index_events(failed_audit), 'mutation audit on missing store')
            print('LIVE6D.4.1 executable pending indexing, audit, restart and refusal: PASS')
            withdrawn.rename(index_db)
            profile = private(base / 'ingress-profile')
            registry = private(base / 'ingress-registry')
            denied_audit = private(base / 'ingress-denied-audit')
            require(invoke(manager, '--ingress-profile', profile).returncode == 2,
                    'ingress without explicit indexing and registry accepted')
            require(invoke(manager, *args(denied_audit), '--index-pending', 'yes',
                           '--enrollment-dir', registry, '--ingress-profile', profile).returncode == 5,
                    'missing ingress profile accepted')
            require(not (ipc / 'manager.sock').exists() and not list(profile.iterdir()),
                    'invalid ingress startup left socket or created credentials')
            print('LIVE6D.4.2 executable incomplete ingress authorization refusal: PASS')
            device_profile = private(base / 'device-profile')
            device_evidence = private(base / 'device-evidence')
            device_audit = private(base / 'device-audit')
            device_args = ['--ipc-dir', ipc, '--audit-dir', device_audit,
                           '--device-profile', device_profile, '--device-evidence-dir', device_evidence]
            require(invoke(manager, '--device-profile', device_profile).returncode == 2,
                    'device without explicit evidence, IPC and audit accepted')
            require(invoke(manager, *device_args, '--device-profile', device_profile).returncode == 2,
                    'duplicate device profile accepted')
            require(invoke(manager, *device_args, '--event-store-dir', index_dir).returncode == 2,
                    'mixed device and authenticated evidence scope accepted')
            require(invoke(manager, '--ipc-dir', ipc, '--audit-dir', device_audit,
                           '--device-profile', device_profile, '--device-evidence-dir', device_profile).returncode == 2,
                    'aliased device evidence accepted')
            require(invoke(manager, *device_args).returncode == 5,
                    'missing device profile accepted')
            require(not list(device_evidence.iterdir()) and not (ipc / 'manager.sock').exists(),
                    'invalid device startup mutated evidence or left socket')
            print('LIVE6D.4.4 executable device configuration refusal: PASS')


if __name__ == '__main__':
    main()
