#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX13 desktop-owned approved storage source contract; runtime separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'apps/manager/storage_approval.hpp': ('KSA2', 'expected_pair', 'rebind_existing_approval',
            'old.filesystem_id == current.filesystem_id', 'old.inode == current.inode', 'old == current'),
        'apps/manager/main.cpp': ('--describe-existing-storage-pair', 'resolve_existing_approval(*approved_storage)',
            '--expected-storage-raw', '--expected-storage-index', 'approved_storage->raw.path != expected_raw'),
        'src/agent/split_event_store.cpp': ('c.expected_pair.empty() || c.expected_pair == pair', 'c.expected_pair.empty() && names'),
        'apps/desktop/daemon_control.cpp': ('storage_requested_', 'QTemporaryDir audit', 'fsync(auditParent)',
            'approvedQueryDirectory()', '--approved-storage-file', '--expected-storage-raw', '--expected-storage-index'),
        'apps/desktop/main.cpp': ('storagePreview.savedRaw()', 'storagePreview.savedIndex()', 'control.configureStorage(',
            'events.setDirectory(directory); dashboard.setDirectory(directory); timeline.setDirectory(directory);',
            'UX13 desktop-owned approved settings, query, stop and mismatch refusal: PASS'),
        'tests/split_storage_m610.cpp': ('UX13 pinned pair, prior-boot rebind and replacement refusal: PASS',),
        'scripts/live_manager_ingress_fixture.py': ('KSA2', 'self-test-owned-storage', 'desktop-owned query changed existing evidence'),
        'docs/README.md': ('UI_REFINEMENT_UX13.md',),
    }
    for name, tokens in checks.items():
        body = (ROOT / name).read_text()
        if not all(token in body for token in tokens):
            raise ValueError(f'UX13 contract missing: {name}')
    for name in ('event_explorer_model', 'dashboard_model', 'timeline_model'):
        source = (ROOT / 'apps/desktop' / (name + '.cpp')).read_text()
        if 'directory_ = next; clear();' not in source:
            raise ValueError(f'UX13 stale snapshot on endpoint change: {name}')
    print('UX13 approved desktop storage and persistent pair source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
