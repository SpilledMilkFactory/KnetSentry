#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Rendered dashboard against an explicitly approved disposable M7.7 fixture."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'scripts'))
from check_m25_audit_runtime import DROP, UID, GID, private, ready, start, require
from check_m23_ipc_runtime import unprivileged


def require_rendered(result, marker, description):
    """Bound diagnostics to this disposable synthetic fixture subprocess."""
    if result.returncode != 0 or marker not in result.stdout:
        # repr escapes terminal control characters; never dump fixture stores.
        raise ValueError(f'{description}: exit={result.returncode}, required marker={marker!r}, present={marker in result.stdout}\n'
                         f'desktop stdout tail={result.stdout[-4096:]!r}\n'
                         f'desktop stderr tail={result.stderr[-4096:]!r}')


def main():
    os.umask(0o077)
    manager, probe, desktop = (Path(arg).resolve() for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix='ks81-', dir='/var/tmp') as name:
        base = Path(name)
        if DROP:
            os.chown(base, UID, GID)
        ipc, store, scheduler, alerts, audit = (private(base / part) for part in
                                               ('ipc', 'store', 'scheduler', 'alerts', 'audit'))

        def invoke(binary, *args):
            return subprocess.run([str(binary), *map(str, args)], capture_output=True, timeout=25,
                                  preexec_fn=unprivileged if DROP else None, check=False)

        require(invoke(probe, '--seed', store, scheduler, alerts).returncode == 0, 'fixture seed')
        database = store / 'events-m64.sqlite3'
        ledger = alerts / 'alerts-m76.v1'
        original, initial = database.read_bytes(), ledger.read_bytes()
        proc = start(manager, ['--ipc-dir', str(ipc), '--audit-dir', str(audit),
                               '--event-store-dir', str(store), '--alert-dir', str(alerts), '--alert-access', 'read'])
        try:
            ready(proc)
            result = invoke(desktop, '--ipc-dir', ipc, '--self-test-dashboard')
            require_rendered(result, b'M8.1 rendered stored summaries and navigation clearing: PASS',
                             'rendered dashboard test')
            require_rendered(result, b'M8.2 rendered chart values, local filters and clearing: PASS',
                             'rendered chart and filter test')
            require_rendered(result, b'UX2 distribution totals and tab snapshot preservation: PASS',
                             'UX2 exact ring totals and tab snapshot preservation')
            require_rendered(result, b'UX4 wallboard aggregates, filter independence and navigation clearing: PASS',
                             'wallboard authorized aggregates and lifecycle')
            require_rendered(result, b'M8.5 actual request feedback and completion: PASS',
                             'authorized request feedback')
            require_rendered(result, b'UX4 Dashboard request started with pending presentation: PASS',
                             'actual pending Wallboard request presentation')
            require(database.read_bytes() == original and ledger.read_bytes() == initial, 'read-only evidence and ledger')
        finally:
            proc.terminate()
            proc.communicate(timeout=8)
        require(proc.returncode == 0, 'manager stop')
        records = [json.loads(line) for line in (audit / 'service-audit.jsonl').read_text().splitlines()]
        require(sum(row['event'] == 'events_authorized' for row in records) == 1 and
                sum(row['event'] == 'alerts_authorized' for row in records) == 1, 'filters must not query stores')
        proc = start(manager, ['--ipc-dir', str(ipc)])
        try:
            ready(proc)
            result = invoke(desktop, '--ipc-dir', ipc, '--self-test-dashboard-denied')
            require_rendered(result, b'M8.1 rendered denied summaries: PASS',
                             'default-denied dashboard test')
            require_rendered(result, b'UX4 wallboard pending and denied presentation: PASS',
                             'wallboard pending and denied lifecycle')
            require_rendered(result, b'M8.5 actual request feedback and completion: PASS',
                             'denied request feedback')
            require_rendered(result, b'UX4 Dashboard request started with pending presentation: PASS',
                             'actual pending Wallboard request presentation')
        finally:
            proc.terminate()
            proc.communicate(timeout=8)
        require(proc.returncode == 0, 'manager stop')
        print('M8.1 rendered dashboard, default denial and evidence invariance: PASS')
        print('M8.2 rendered chart values, filters and clearing: PASS')
        print('M8.5 authorized and denied request feedback: PASS')
        print('UX2 distributions, tab navigation and unchanged query authority: PASS')
        print('UX4 wallboard aggregates, denial, clearing and unchanged query authority: PASS')


if __name__ == '__main__':
    main()
