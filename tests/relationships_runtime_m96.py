#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Rendered M9.6 registry and demonstration using disposable synthetic identities."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'scripts'))
from check_m25_audit_runtime import DROP, UID, GID, private, ready, start, require
from check_m23_ipc_runtime import unprivileged


def main():
    os.umask(0o077)
    manager, admin, desktop = (Path(arg).resolve() for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix='ks96-', dir='/var/tmp') as name:
        base = Path(name)
        if DROP:
            os.chown(base, UID, GID)
        ipc, registry, audit, config = (private(base / part) for part in ('ipc', 'registry', 'audit', 'config'))
        env = dict(os.environ, XDG_CONFIG_HOME=str(config), LC_ALL='C.UTF-8')

        def invoke(binary, *args):
            result = subprocess.run([str(binary), *map(str, args)], capture_output=True,
                                    timeout=18, preexec_fn=unprivileged if DROP else None, env=env)
            if result.returncode != 0:
                # Only the isolated fixture is used; fixed diagnostic stages help triage.
                print(result.stdout.decode(errors='replace'), result.stderr.decode(errors='replace'), file=sys.stderr)
            require(result.returncode == 0, 'fixture command failed')
            return result.stdout

        def check_view(mode, *args):
            output = invoke(desktop, *args, '--self-test-relationships', mode)
            require(b'M9.6 rendered registry, provenance, compact layout and demo lifecycle: PASS' in output,
                    'rendered relationship completion marker absent')

        check_view('unavailable')
        invoke(admin, 'init', registry)
        proc = start(manager, ['--ipc-dir', str(ipc), '--enrollment-dir', str(registry), '--audit-dir', str(audit)])
        try:
            ready(proc)
            check_view('empty', '--ipc-dir', ipc)
            first, second, pin1, pin2 = '01' * 16, '02' * 16, '03' * 32, '04' * 32
            invoke(admin, 'approve', registry, first, pin1)
            invoke(admin, 'approve', registry, second, pin2)
            invoke(admin, 'revoke', registry, second, pin2)
            ledger = registry / 'endpoints.v1'
            before = hashlib.sha256(ledger.read_bytes()).digest()
            check_view('registry', '--ipc-dir', ipc)
            require(hashlib.sha256(ledger.read_bytes()).digest() == before, 'registry changed during read-only view')
            # Conflicting identity and pin must not create another graph identity.
            for identity, pin in ((first, '06' * 32), ('05' * 16, pin1)):
                result = subprocess.run([str(admin), 'approve', str(registry), identity, pin],
                                        capture_output=True, timeout=18,
                                        preexec_fn=unprivileged if DROP else None, env=env)
                require(result.returncode == 1, 'duplicate registry identity or pin not rejected')
                require(hashlib.sha256(ledger.read_bytes()).digest() == before, 'duplicate changed registry')
            check_view('registry', '--ipc-dir', ipc)
            require(hashlib.sha256(ledger.read_bytes()).digest() == before, 'repeated view changed registry')
            print('M9.8 conflicting registry identities and repeated relationship view: PASS')
        finally:
            proc.terminate()
            proc.communicate(timeout=8)
        require(proc.returncode == 0, 'manager stop failed')
        audit_text = (audit / 'service-audit.jsonl').read_text()
        require('agents_authorized' in audit_text, 'registry authorization not exercised')
        require(all(value not in audit_text for value in (first, second, pin1, pin2)), 'registry identity or pin logged')
    print('M9.6 unavailable, empty and populated registry; isolated demo and read-only invariance: PASS')


if __name__ == '__main__':
    main()
