#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""M9.2 source contract; actual authority and collision tests run through CTest."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS

ROOT = Path(__file__).resolve().parent.parent


def read(path):
    return (ROOT / path).read_text(encoding='utf-8')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    source = read('src/core/asset_inventory.cpp')
    header = read('include/knetsentry/core/asset_inventory.hpp')
    passive, active = source.split('Correlation correlate(const Observation& observation)', 1)[1].split(
        'Correlation correlate(int registry_directory', 1)
    require('valid_observation(observation)' in passive and 'Confidence::AuthenticatedIdentity' not in passive,
            'passive attribution prohibited')
    require(active.index('if (dir.value < 0)') < active.index('ready(dir.value)') <
            active.index('lookup_locked(dir.value, id)') < active.index('load(dir.value, id, stored)') <
            active.index('Confidence::AuthenticatedIdentity'), 'correlation authority/descriptor order')
    for marker in ('approved.pin != proof', 'session.authenticated_agent() != proof',
                   'stored.pin != *proof', 'valid_observation(observation)', 'Agreement::Differs',
                   'Agreement::NotReported', 'session.abort()'):
        require(marker in active, 'missing correlation safeguard: ' + marker)
    for forbidden in ('publish(', 'write(', 'renameat(', 'unlinkat(', 'admit(', 'observation.address'):
        require(forbidden not in active, 'correlation must not publish or key on addresses: ' + forbidden)
    require('inet_pton(AF_INET,' in source and 'inet_pton(AF_INET6,' in source and
            'address.size() >= text.size()' in source and 'address.find(' in source,
            'bounded numeric address validation missing')
    require('enum class Confidence { None, AuthenticatedIdentity }' in header and
            'Agreement::NotCompared' in header, 'explicit confidence defaults missing')
    require('knetsentry_asset_correlation_contract' in CORE_TESTS and
            'NAME knetsentry_asset_correlation_contract' in read('tests/CMakeLists.txt'), 'CTest missing')
    for marker in ('M9.2 address reuse, hostname changes and metadata-only hints: PASS',
                   'M9.2 current credential, fail-closed storage and read-only correlation: PASS'):
        require(marker in read('tests/enrollment_m44.cpp'), 'runtime marker missing')
    require('ASSET_CORRELATION_M92.md' in read('docs/README.md'), 'Wiki index missing')
    print('M9.2 asset correlation source contract: PASS (runtime qualification separate)')


if __name__ == '__main__':
    main()
