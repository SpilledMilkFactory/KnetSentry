#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Actual manager and optional rendered desktop against disposable persistent alerts."""
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'scripts'))
from check_m25_audit_runtime import DROP, UID, GID, private, ready, start, require
from check_m23_ipc_runtime import frame, query, unprivileged

ID = b'0123456789abcdef'
LIST = b'KSIPC/1 ALERTS ' + ID + b' L 0 0 0 0 0 0 -\n'


def require_notifications(result, scenario):
    marker = b'M8.8 notification privacy, bounded history and current-page indicator: PASS'
    # Emit only fixed self-test stage tokens, never raw subprocess diagnostics.
    stages = re.findall(rb'^M8[.]8 notification self-test: FAIL ([a-z-]{1,40})$',
                        result.stderr, re.M)
    if result.returncode != 0 or result.stdout.splitlines().count(marker) != 1:
        stage = stages[-1].decode('ascii') if stages else 'no-stage-marker'
        raise ValueError(f'M8.8 {scenario} notifications: exit={result.returncode}; stage={stage}')


def stored_detection(manager, probe):
    for replay in (False, True):
        with tempfile.TemporaryDirectory(prefix='ks45-', dir='/var/tmp') as name:
            base = Path(name)
            if DROP:
                os.chown(base, UID, GID)
            ipc, store, scheduler, alerts = (private(base / part) for part in ('ipc', 'store', 'schedule', 'alerts'))
            seed = subprocess.run([str(probe), '--seed-replay' if replay else '--seed-stored',
                                   str(store), str(scheduler), str(alerts)], capture_output=True, timeout=25,
                                  preexec_fn=unprivileged if DROP else None, check=False)
            require(seed.returncode == 0, 'stored detection seed')
            db = store / 'events-m64.sqlite3'
            ledger = alerts / 'alerts-m76.v1'
            scope = alerts / 'alert-scope-m77.v1'
            state = scheduler / 'schedule-m75.v1'
            original, initial, checkpoint = db.read_bytes(), ledger.read_bytes(), state.read_bytes()
            def launch(audit, extra):
                return start(manager, ['--ipc-dir', str(ipc), '--audit-dir', str(audit),
                                       '--event-store-dir', str(store), '--alert-dir', str(alerts),
                                       '--alert-access', 'read', *extra])
            def stop(proc, success=True):
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.communicate(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
                    raise
                require((proc.returncode == 0) == success, 'stored detection exit')
            def audit_events(directory):
                return [json.loads(line)['event'] for line in (directory/'service-audit.jsonl').read_text().splitlines()]
            def wait_completed(proc, audit, count=1):
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    require(proc.poll() is None, 'stored detection terminated')
                    try:
                        if audit_events(audit).count('detection_completed') >= count:
                            return
                    except (FileNotFoundError, json.JSONDecodeError):
                        pass
                    time.sleep(0.05)
                raise ValueError('stored detection completion timeout')
            proc = launch(private(base/'audit-default'), [])
            try:
                ready(proc)
                require(ledger.read_bytes() == initial and state.read_bytes() == checkpoint, 'default mutation')
            finally:
                stop(proc)
            denied = launch(private(base/'audit-alias'), ['--schedule-dir', str(alerts)])
            denied.communicate(timeout=8)
            require(denied.returncode != 0 and not (ipc/'manager.sock').exists(), 'aliased schedule')
            require(ledger.read_bytes() == initial and state.read_bytes() == checkpoint, 'denied mutation')
            denied = launch(private(base/'audit-missing'), ['--schedule-dir', str(base/'missing')])
            denied.communicate(timeout=8)
            require(denied.returncode != 0 and not (ipc/'manager.sock').exists(), 'missing schedule')
            require(ledger.read_bytes() == initial and state.read_bytes() == checkpoint, 'missing schedule mutation')
            audit = private(base/'audit-active')
            proc = launch(audit, ['--schedule-dir', str(scheduler)])
            try:
                ready(proc)
                wait_completed(proc, audit)
                reply = query(ipc/'manager.sock', frame(LIST), DROP)
                lines = reply[4:].splitlines()
                require(len(lines) == 2 and lines[0].split()[3] == b'OK', 'one published alert')
                row = lines[1].split()
                require(row[1] == b'2' and row[7] == b'1' and row[10:] == [b'1', b'2'], 'partial coverage and exact classified evidence')
                events = audit_events(audit)
                require(events.index('detection_authorized') < events.index('detection_published') < events.index('detection_completed'), 'audit order')
                require(db.read_bytes() == original, 'raw database changed')
                require((ledger.read_bytes() == initial) == replay, 'exact retry or initial publication')
                if not replay:
                    committed = ledger.read_bytes()
                    wait_completed(proc, audit, 2)
                    completions = [json.loads(line)['time_unix_ms'] for line in
                                   (audit/'service-audit.jsonl').read_text().splitlines()
                                   if json.loads(line)['event'] == 'detection_completed']
                    require(len(completions) == 2 and completions[1] - completions[0] >= 4900,
                            'continuous pacing')
                    require(ledger.read_bytes() == committed and db.read_bytes() == original,
                            'empty follow-up turn changed evidence or alerts')
            finally:
                stop(proc)
            committed = ledger.read_bytes()
            audit = private(base/'audit-restart')
            proc = launch(audit, ['--schedule-dir', str(scheduler)])
            try:
                ready(proc)
                wait_completed(proc, audit)
                require(ledger.read_bytes() == committed and db.read_bytes() == original, 'restart duplicate or raw mutation')
                require('detection_published' not in audit_events(audit), 'unexpected replay after acknowledgement')
                scope.rename(alerts/'withdrawn-scope')
                proc.communicate(timeout=8)
                require(proc.returncode != 0 and not (ipc/'manager.sock').exists(), 'scope withdrawal')
            finally:
                if proc.poll() is None:
                    stop(proc)
    print('LIVE6D.4.5 executable stored detection, exact replay, partial coverage and withdrawal: PASS')


def composed_detection(manager, probe):
    with tempfile.TemporaryDirectory(prefix='ks6d6-', dir='/var/tmp') as name:
        base = Path(name)
        if DROP:
            os.chown(base, UID, GID)
        ipc, store, scheduler, alerts = (private(base / part) for part in ('ipc', 'store', 'schedule', 'alerts'))
        def invoke(*args):
            return subprocess.run([str(probe), *map(str,args)], capture_output=True, timeout=25,
                                  preexec_fn=unprivileged if DROP else None, check=False)
        require(invoke('--seed-pending', store, scheduler, alerts).returncode == 0, 'pending seed')
        common = ['--ipc-dir', str(ipc), '--event-store-dir', str(store), '--alert-dir', str(alerts),
                  '--alert-access', 'read', '--index-pending', 'yes', '--schedule-dir', str(scheduler)]
        denied = start(manager, [*common, '--audit-dir', str(private(base/'audit-denied'))])
        denied.communicate(timeout=8)
        require(denied.returncode != 0 and not (ipc/'manager.sock').exists(), 'composition default denial')
        audit = private(base/'audit-operational')
        proc = start(manager, [*common, '--audit-dir', str(audit), '--operational', 'yes'])
        try:
            ready(proc)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                require(proc.poll() is None, 'composed manager terminated')
                events = [json.loads(x)['event'] for x in (audit/'service-audit.jsonl').read_text().splitlines()]
                if 'detection_completed' in events:
                    break
                time.sleep(0.1)
            else:
                raise ValueError('composed detection timeout')
            require(events.count('pending_indexed') == 3 and events.index('detection_authorized') >
                    max(i for i,e in enumerate(events) if e == 'pending_indexed'), 'index before detection')
            reply = query(ipc/'manager.sock', frame(LIST), DROP)
            lines = reply[4:].splitlines()
            require(len(lines) == 2 and lines[1].split()[10:] == [b'1', b'2'], 'exact composed alert')
            require(invoke('--ops-client', ipc).returncode == 0, 'operational client')
            # No device capability was granted, even though the composed mode is enabled.
            require(not query(ipc/'manager.sock', frame(b'KSIPC/1 DEVICE 0123456789abcdef 1\n'), DROP), 'implicit device query')
            (alerts/'alert-scope-m77.v1').rename(alerts/'withdrawn-scope')
            proc.communicate(timeout=8)
            require(proc.returncode != 0 and not (ipc/'manager.sock').exists(), 'composed authority withdrawal')
        finally:
            if proc.poll() is None:
                proc.kill(); proc.communicate(timeout=8)
    print('LIVE6D.6 composed pending indexing, detection, operational snapshot and withdrawal: PASS')


def main():
    os.umask(0o077)
    manager, probe = (Path(arg).resolve() for arg in sys.argv[1:3])
    desktop = Path(sys.argv[3]).resolve() if len(sys.argv) == 4 else None
    with tempfile.TemporaryDirectory(prefix='ks77-', dir='/var/tmp') as name:
        base = Path(name)
        if DROP:
            os.chown(base, UID, GID)
        ipc, store, scheduler, alerts = (private(base / part) for part in ('ipc', 'store', 'scheduler', 'alerts'))
        def invoke(binary, *args):
            return subprocess.run([str(binary), *map(str,args)], capture_output=True, timeout=25,
                                  preexec_fn=unprivileged if DROP else None, check=False)
        require(invoke(probe, '--seed', store, scheduler, alerts).returncode == 0, 'seed failed')
        require(invoke(probe, '--seed', store, scheduler, alerts).returncode != 0, 'fixture overwrite')
        original = (store / 'events-m64.sqlite3').read_bytes()
        ledger = alerts / 'alerts-m76.v1'
        initial = ledger.read_bytes()
        def exchange(payload):
            reply = query(ipc / 'manager.sock', frame(payload), DROP)
            if not reply:
                return b''
            require(len(reply) >= 4 and int.from_bytes(reply[:4], 'big') == len(reply)-4 <= 4096, 'frame')
            return reply[4:]
        def launch(access, audit):
            return start(manager, ['--ipc-dir', str(ipc), '--audit-dir', str(audit), '--event-store-dir', str(store),
                                   '--alert-dir', str(alerts), '--alert-access', access])
        def stop(proc):
            proc.terminate()
            proc.communicate(timeout=8)
            require(proc.returncode == 0, 'manager stop')
        denied_audit = private(base/'audit-denied') if desktop else None
        inactive_args = ['--ipc-dir', str(ipc)]
        if denied_audit is not None:
            inactive_args.extend(['--audit-dir', str(denied_audit)])
        inactive = start(manager, inactive_args)
        try:
            ready(inactive)
            require(exchange(LIST) == b'', 'default access')
            if desktop:
                denied = invoke(desktop, '--ipc-dir', ipc, '--self-test-notifications', 'denied')
                require_notifications(denied, 'default-denied')
        finally:
            stop(inactive)
        if denied_audit is not None:
            denied_records = [json.loads(line)['event'] for line in (denied_audit/'service-audit.jsonl').read_text().splitlines()]
            require(denied_records.count('request_rejected') == 4, 'M8.8 expected one native and three GUI denials')
            require(not {'alerts_authorized', 'alert_acknowledge_authorized', 'alert_acknowledged'} & set(denied_records),
                    'M8.8 unexpected authorization during denial')
            require(ledger.read_bytes() == initial and (store/'events-m64.sqlite3').read_bytes() == original,
                    'M8.8 denied evidence/ledger invariance')
            print('M8.8 exact default-denied requests and invariance: PASS')
        proc = launch('read', private(base/'audit-read'))
        try:
            ready(proc)
            first = exchange(LIST).splitlines()
            require(len(first) == 9 and first[0].split()[3] == b'OK' and first[0].endswith(b' 1 0'), 'read page')
            session = first[0].split()[4]
            ack = b'KSIPC/1 ALERTS ' + ID + b' A 0 0 1 2 1 0 ' + session + b'\n'
            require(exchange(ack) == b'' and ledger.read_bytes() == initial, 'read only mutation')
            if DROP:
                require(query(ipc/'manager.sock', frame(LIST), False) == b'', 'foreign peer')
        finally:
            stop(proc)
        audit = private(base/'audit-ack')
        proc = launch('ack', audit)
        try:
            ready(proc)
            require(invoke(probe, '--client', ipc).returncode == 0, 'native client')
            require(exchange(ack).split()[3] == b'STALE', 'old session')
            first = exchange(LIST).splitlines()
            session = first[0].split()[4]
            ack = b'KSIPC/1 ALERTS ' + ID + b' A 0 0 1 2 1 0 ' + session + b'\n'
            evidence = b'KSIPC/1 ALERTS ' + ID + b' E 0 0 1 2 1 1 ' + session + b'\n'
            require(exchange(evidence).splitlines()[1].startswith(b'1 '), 'linked evidence')
            require(exchange(evidence.replace(b' E 0 0 1 2 1 1 ', b' E 0 0 1 2 1 3 ')).split()[3] == b'DENIED', 'unlinked evidence')
            require(exchange(ack + b'extra') == b'', 'trailing request')
            require(exchange(ack).split()[3] == b'OK' and exchange(ack).split()[3] == b'STALE', 'ack or stale revision')
            require(exchange(LIST).splitlines()[1].split()[2:5] == [b'2', b'3', b'1'], 'persisted revision/status')
            if desktop:
                def query_count():
                    return sum(json.loads(line)['event'] == 'alerts_authorized'
                               for line in (audit / 'service-audit.jsonl').read_text().splitlines())
                before = query_count()
                result = invoke(desktop, '--ipc-dir', ipc, '--self-test-alerts')
                require(result.returncode == 0 and b'M7.7 rendered alert interface: PASS' in result.stdout, 'rendered alert test')
                require(b'M8.7 alert keyboard inspection: PASS' in result.stdout, 'M8.7 keyboard inspection')
                print('M8.7 alert keyboard inspection: PASS')
                require(b'M8.8 alert record palette pairing: PASS' in result.stdout, 'M8.8 record palette')
                print('M8.8 alert record palette pairing: PASS')
                require(b'UX3 alert visible record cells and palette: PASS' in result.stdout, 'UX3 rendered record presentation')
                print('UX3 alert visible record cells and palette: PASS')
                require(b'M8.6 rendered alert presets, saved views and cross-view clearing: PASS' in result.stdout, 'M8.6 rendered controls')
                require(query_count() - before == 5, 'M8.6 unexpected authorized query count')
                print('M8.6 rendered alert presets, saved views and cross-view clearing: PASS')
            require((store/'events-m64.sqlite3').read_bytes() == original, 'evidence database changed')
        finally:
            stop(proc)
        entries = [json.loads(line) for line in (audit/'service-audit.jsonl').read_text().splitlines()]
        require(any(row['event'] == 'alert_acknowledge_authorized' for row in entries) and any(row['event'] == 'alert_acknowledged' for row in entries), 'audit')
        require('ssh.service' not in (audit/'service-audit.jsonl').read_text(), 'audit telemetry leak')
        restart_audit = private(base/'audit-restart')
        proc = launch('read', restart_audit)
        try:
            ready(proc)
            require(exchange(LIST).splitlines()[1].split()[2:5] == [b'2', b'3', b'1'], 'restart persistence')
            if desktop:
                saved_ledger = ledger.read_bytes()
                def counts():
                    records = [json.loads(line)['event'] for line in (restart_audit/'service-audit.jsonl').read_text().splitlines()]
                    return records.count('alerts_authorized'), records.count('alert_acknowledge_authorized')
                before = counts()
                result = invoke(desktop, '--ipc-dir', ipc, '--self-test-notifications', 'read')
                require_notifications(result, 'read-only')
                after = counts()
                require(after == (before[0] + 11, before[1]), 'M8.8 explicit read count or unexpected acknowledgement')
                require(ledger.read_bytes() == saved_ledger and (store/'events-m64.sqlite3').read_bytes() == original,
                        'M8.8 evidence/ledger invariance')
                print('M8.8 notification privacy, bounded history and current-page indicator: PASS')
        finally:
            stop(proc)
        print('M7.7 manager IPC, default denial, read-only policy, audit, revision and restart: PASS')
    if desktop is None:
        stored_detection(manager, probe)
        composed_detection(manager, probe)


if __name__ == '__main__':
    main()
