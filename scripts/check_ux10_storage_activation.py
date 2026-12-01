#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Explicit administrator fixture; never run the candidate manager as root."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    args = parser.parse_args()
    uid = int(os.environ.get('SUDO_UID', '0'))
    gid = int(os.environ.get('SUDO_GID', '0'))
    require(os.geteuid() == 0 and uid > 0 and gid > 0, 'Explicit non-root sudo caller required')
    binary = args.binary.resolve(strict=True)
    require(binary.is_file(), 'Manager binary missing')
    identity = dict(user=uid, group=gid, extra_groups=[], env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, umask=0o077)
    with tempfile.TemporaryDirectory(prefix='ks-ux10-', dir='/var/tmp') as root_name, \
            tempfile.TemporaryDirectory(prefix='ks-ux10-approval-', dir='/run') as approval_name:
        root = Path(root_name)
        authority = Path(approval_name)
        root.chmod(0o755)
        os.chown(authority, 0, gid)
        authority.chmod(0o750)
        raw, index, ipc, audit1, audit2 = (root / name for name in ('raw', 'index', 'ipc', 'audit1', 'audit2'))
        for path in (raw, index, ipc, audit1, audit2):
            path.mkdir(mode=0o700)
            os.chown(path, uid, gid)
        approval = authority / 'storage.approval'

        def run(*options):
            return subprocess.run([str(binary), *map(str, options)], **identity, capture_output=True, timeout=20)

        def publish(payload, mode=0o640):
            temporary = authority / 'pending'
            with temporary.open('xb') as stream:
                stream.write(payload)
                stream.flush()
                os.fchown(stream.fileno(), 0, gid)
                os.fchmod(stream.fileno(), mode)
                os.fsync(stream.fileno())
            temporary.replace(approval)
            fd = os.open(authority, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

        desc = run('--describe-storage-pair', raw, index)
        require(desc.returncode == 0 and desc.stdout.startswith(b'KSA1\n'),
                'Approved local filesystem/service UID inspection failed (no fallback)')
        publish(desc.stdout, 0o660)
        require(run('--initialize-approved-storage', approval).returncode != 0, 'Writable approval accepted')
        require(not any(raw.iterdir()) and not any(index.iterdir()), 'Refused initialization mutated evidence')
        publish(desc.stdout)
        require(run('--approved-storage-file', approval, '--ipc-dir', ipc, '--audit-dir', audit1,
                    '--event-store-dir', index).returncode != 0, 'Mixed legacy storage mode accepted')
        require(run('--initialize-approved-storage', approval).returncode == 0, 'Explicit initialization failed')
        require(run('--initialize-approved-storage', approval).returncode != 0, 'Existing evidence recreated')
        require((raw / 'store.id').is_file() and (index / 'projection.sqlite3').is_file(), 'Pair not created')

        def fingerprint():
            return {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
                    for directory in (raw, index) for path in sorted(directory.iterdir()) if path.is_file()}

        initial = fingerprint()
        for audit in (audit1, audit2):
            with tempfile.TemporaryFile() as output:
                process = subprocess.Popen([str(binary), '--approved-storage-file', str(approval), '--ipc-dir',
                                            str(ipc), '--audit-dir', str(audit)], **identity,
                                           stdout=output, stderr=output)
                try:
                    deadline = time.monotonic() + 12
                    while time.monotonic() < deadline:
                        if b'manager_ready' in os.pread(output.fileno(), 65536, 0):
                            break
                        require(process.poll() is None, 'Manager exited before readiness')
                        time.sleep(0.05)
                    else:
                        raise RuntimeError('Approved manager readiness deadline')
                    require(run('--initialize-approved-storage', approval).returncode != 0, 'Concurrent ownership accepted')
                    process.send_signal(signal.SIGTERM)
                    require(process.wait(timeout=10) == 0, 'Graceful approved manager shutdown failed')
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
            records = [json.loads(line) for line in (audit / 'service-audit.jsonl').read_text().splitlines()]
            require(sum(row['event'] == 'storage_activated' for row in records) == 1, 'Activation audit missing')
            require(initial == fingerprint(), 'Existing split pair changed during reopen')
        # Alter the approved raw mount identity without changing the pair or host mount table.
        lines = desc.stdout.decode('ascii').splitlines()
        fields = lines[3].split(' ')
        fields[0] = str(int(fields[0]) + 1)
        lines[3] = ' '.join(fields)
        publish(('\n'.join(lines) + '\n').encode('ascii'))
        audit3 = root / 'audit3'
        audit3.mkdir(mode=0o700)
        os.chown(audit3, uid, gid)
        require(run('--approved-storage-file', approval, '--ipc-dir', ipc, '--audit-dir', audit3).returncode != 0,
                'Mismatched mount identity reopened')
        require(initial == fingerprint(), 'Refused activation modified evidence')
    print('UX10 isolated administrator approval, initialization, executable reopening and refusal: PASS')


if __name__ == '__main__':
    main()
