#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Disposable ordinary-user actual desktop/manager volume integration."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--desktop', required=True, type=Path)
    parser.add_argument('--seed', required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() == 0:
        raise RuntimeError('Run as ordinary user')
    with tempfile.TemporaryDirectory(prefix='ks-ux18b-', dir='/var/tmp') as root_name:
        root = Path(root_name)
        for name in ('raw0', 'raw1', 'index0', 'index1', 'gui-private', 'gui-private/knetsentry-storage', 'runtime', 'desktop-audit'):
            (root / name).mkdir(mode=0o700)
        subprocess.run([str(args.seed.resolve(strict=True)), '--ux18a-seed', str(root/'raw0'), str(root/'index0')], check=True, timeout=20)
        record = root/'gui-private/knetsentry-storage/locations.v1'
        # Use the application's exact KSP2 format; independently ordered pools.
        record.write_text(f'KSP2\n2\n{root/"raw0"}\n{root/"raw1"}\n2\n{root/"index0"}\n{root/"index1"}\n0\n0\n')
        record.chmod(0o600)
        env = dict(os.environ, QT_QPA_PLATFORM='offscreen', QT_QUICK_CONTROLS_STYLE='Basic',
                   XDG_CONFIG_HOME=str(root/'gui-private'), XDG_RUNTIME_DIR=str(root/'runtime'),
                   QT_QUICK_BACKEND='software')
        result = subprocess.run([str(args.desktop.resolve(strict=True)), '--self-test-owned-volumes', str(root)],
                                env=env, umask=0o077, capture_output=True, timeout=100)
        if result.returncode or b'UX18-B rendered manager primary switching, history and restart: PASS' not in result.stdout:
            for line in result.stderr.splitlines():
                if line.startswith(b'UX18-B owned volume self-test: FAIL '):
                    print(line.decode('ascii', errors='replace'))
            raise RuntimeError(f'Owned volume desktop qualification failed (exit {result.returncode})')
        if not (root/'desktop-audit/volume-state/volumes.v1').is_file():
            raise RuntimeError('Persistent manifest not present')
    print('UX18-B rendered manager primary switching, history and restart: PASS')


if __name__ == '__main__':
    main()
