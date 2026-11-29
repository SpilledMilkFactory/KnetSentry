#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""M9.8 regression registration and completion markers; not runtime evidence."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    name = 'knetsentry_network_intelligence_contract'
    require(name in CORE_TESTS and 'NAME ' + name in (ROOT / 'tests/CMakeLists.txt').read_text(),
            'native CTest registration missing')
    for path, markers in (
        ('tests/network_intelligence_m98.cpp', ('M9.8 distinct loopback TCP and UDP metadata, rejection recovery and no identity attribution: PASS',
                                               'M9.8 passive address changes, evidence namespace and fail-closed composition: PASS')),
        ('tests/enrollment_m44.cpp', ('M9.8 duplicate enrollment and authenticated address churn: PASS',)),
        ('tests/relationships_runtime_m96.py', ('M9.8 conflicting registry identities and repeated relationship view: PASS',)),
    ):
        content = (ROOT / path).read_text()
        require(all(marker in content for marker in markers), 'missing completion marker: ' + path)
    require('NETWORK_INTELLIGENCE_TESTS_M98.md' in (ROOT / 'docs/README.md').read_text(), 'documentation index missing')
    print('M9.8 network intelligence regression source contract: PASS (runtime qualification separate)')


if __name__ == '__main__':
    main()
