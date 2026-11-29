#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""M9.3 source contract; actual kernel socket qualification is separate."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    source = (ROOT / 'src/agent/connection_telemetry.cpp').read_text()
    body = source.split('Result collect(', 1)[1]
    require(body.index('policy.peer_metadata_allowed') < body.index('established(socket_fd)') <
            body.index('socket_endpoint(socket_fd, false)') < body.index('attached(*local') <
            body.index('socket_endpoint(socket_fd, true)'), 'consent and local scope must precede peer read')
    for token in ('SO_NETNS_COOKIE', 'AF_UNIX', 'SO_PROTOCOL', 'TCP_ESTABLISHED', 'getifaddrs',
                  'if_nametoindex', 'count > 4096U', 'freeifaddrs', 'CLOCK_REALTIME'):
        require(token in source, 'missing kernel evidence or bound: ' + token)
    for forbidden in ('connect(', 'send(', 'recv(', 'read(', 'getaddrinfo(', 'AF_PACKET', 'SOCK_RAW'):
        require(forbidden not in source, 'unexpected active or payload operation: ' + forbidden)
    require(body.count('same_namespace(socket_fd)') == 2 and body.count('attached(*local') == 2,
            'missing sampled scope recheck')
    test = (ROOT / 'tests/connection_telemetry_m93.cpp').read_text()
    for marker in ('M9.3 real IPv4 and IPv6 TCP connection metadata and privacy: PASS',
                   'M9.3 denied scope, stale consent and invalid sockets: PASS'):
        require(marker in test, 'missing runtime marker')
    require('knetsentry_connection_telemetry_contract' in CORE_TESTS and
            'NAME knetsentry_connection_telemetry_contract' in (ROOT / 'tests/CMakeLists.txt').read_text(),
            'CTest registration missing')
    for app in ('agent', 'manager', 'desktop'):
        require('ConnectionTelemetry' not in (ROOT / 'apps' / app / 'CMakeLists.txt').read_text(),
                'unexpected operational application linkage')
    require('CONNECTION_TELEMETRY_M93.md' in (ROOT / 'docs/README.md').read_text(), 'Wiki index missing')
    print('M9.3 connection telemetry source contract: PASS (runtime qualification separate)')


if __name__ == '__main__':
    main()
