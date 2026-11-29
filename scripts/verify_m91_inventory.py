#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""M9.1 source boundary; the actual mTLS/persistence contract runs via CTest."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    return (ROOT / path).read_text(encoding='utf-8')


def main():
    source = read('src/core/asset_inventory.cpp')
    header = read('include/knetsentry/core/asset_inventory.hpp')
    registry = read('src/core/enrollment.cpp')
    for marker in ('lock_registry(dir)', 'lookup_locked(dir.value, id)',
                   'session.authenticated_agent()', 'approved.pin != proof',
                   'previous.pin == *proof', 'sequence <= previous.record.sequence',
                   'approved.pin != stored.pin', 'O_NOFOLLOW', 'O_EXCL',
                   'st_nlink == 1', 'assets.v1.pending', 'fsync(dir)', 'renameat(',
                   'permitted(metadata, approved_interfaces, approved_capabilities)'):
        require(marker in source, 'missing inventory safeguard: ' + marker)
    for signature, guard in (
            ('Status admit(', 'if (dir.value < 0) { session.abort(); return Status::Unsafe; }'),
            ('Result inspect(', 'if (dir.value < 0) { return {Status::Unsafe}; }')):
        body = source.split(signature, 1)[1]
        require(body.index('Fd dir(openat(') < body.index(guard) <
                body.index('const auto ready_status = ready(dir.value);'),
                'explicit directory reopen guard missing: ' + signature)
    require('return lock(directory)' in registry and 'LOCK_EX | LOCK_NB' in registry,
            'shared enrollment transaction boundary missing')
    require('max_interfaces = 8' in header and 'std::array<char, 64>' in header,
            'metadata bounds missing')
    for forbidden in ('socket(', 'connect(', 'listen(', 'system(', 'popen('):
        require(forbidden not in source, 'unexpected inventory operation: ' + forbidden)
    for path in ('apps/manager/CMakeLists.txt', 'apps/agent/CMakeLists.txt',
                 'apps/desktop/CMakeLists.txt', 'src/service/CMakeLists.txt'):
        require('AssetInventory' not in read(path), 'premature operational linkage: ' + path)
    require('knetsentry_asset_inventory_contract' in CORE_TESTS and
            'NAME knetsentry_asset_inventory_contract' in read('tests/CMakeLists.txt'),
            'mandatory native inventory test missing')
    for marker in ('M9.1 authenticated inventory persistence, policy and replay rejection: PASS',
                   'M9.1 private inventory, interrupted publication, rotation and revocation: PASS',
                   'M9.1 invalid directory descriptors rejected without publication: PASS'):
        require(marker in read('tests/enrollment_m44.cpp'), 'test marker missing')
    require('ASSET_INVENTORY_M91.md' in read('docs/README.md'), 'Wiki index missing')
    print('M9.1 asset inventory source contract: PASS (runtime qualification separate)')


if __name__ == '__main__':
    main()
