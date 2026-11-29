#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""M9.7 offline detection source contract; runtime qualification is separate."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    source = (ROOT / 'src/agent/network_activity.cpp').read_text()
    header = (ROOT / 'include/knetsentry/detection/network_activity.hpp').read_text()
    body = source.split('Report evaluate(', 1)[1]
    require(body.index('!policy.enabled') < body.index('!snapshot.authorized_verified') <
            body.index('agent::passive::valid_event') < body.index('report.status = Status::Evaluated') <
            body.index('emit(report'), 'consent and whole-batch validation must precede findings')
    for token in ('max_observations = 128', 'max_window_ms = 600000', 'bool enabled{}',
                  'std::uint32_t version{1}', 'snapshot_revision', 'evidence_ids'):
        require(token in header, 'missing contract: ' + token)
    for token in ('WatchedLocalService', 'WatchedExternalService', 'ProhibitedExternalService',
                  'LocalPeerFanout', 'PacketBurst'):
        require('Pattern::' + token in source, 'missing rule: ' + token)
    for forbidden in ('socket(', 'connect(', 'send(', 'recv(', 'system(', 'fstream', 'getaddrinfo('):
        require(forbidden not in source, 'unexpected I/O: ' + forbidden)
    require('knetsentry_network_activity_contract' in CORE_TESTS and
            'NAME knetsentry_network_activity_contract' in (ROOT / 'tests/CMakeLists.txt').read_text(),
            'CTest registration missing')
    for app in ('agent', 'manager', 'desktop'):
        require('NetworkActivity' not in (ROOT / 'apps' / app / 'CMakeLists.txt').read_text(),
                'unexpected operational application linkage')
    require('NETWORK_ACTIVITY_M97.md' in (ROOT / 'docs/README.md').read_text(), 'documentation index missing')
    print('M9.7 network activity source contract: PASS (runtime qualification separate)')


if __name__ == '__main__':
    main()
