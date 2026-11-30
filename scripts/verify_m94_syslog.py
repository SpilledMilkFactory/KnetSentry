#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""M9.4 source contract; actual UDP runtime qualification is separate."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    source = (ROOT / 'src/agent/syslog_ingestion.cpp').read_text()
    header = (ROOT / 'include/knetsentry/agent/syslog_ingestion.hpp').read_text()
    body = source.split('Result receive(', 1)[1]
    require(body.index('policy.allow_unauthenticated_udp') < body.index('bound_socket(fd') <
            body.index('attached(policy') < body.index('recvmsg(') < body.index('Status::SenderDenied') <
            body.index('priority(datagram') < body.index('Event event'), 'consent/scope/sender order')
    for token in ('SO_NETNS_COOKIE', 'SO_DOMAIN', 'IP_PKTINFO', 'MSG_DONTWAIT', 'MSG_TRUNC',
                  'MSG_CTRUNC', 'ipi_ifindex', 'ipi_addr', 'ipi_spec_dst', 'getifaddrs',
                  'count > 4096U', 'freeifaddrs', 'CLOCK_REALTIME', 'policy.retain_text'):
        require(token in source, 'missing kernel evidence or bound: ' + token)
    for forbidden in ('bind(', 'listen(', 'connect(', 'sendto(', 'sendmsg(', 'getaddrinfo(', 'AF_PACKET', 'SOCK_RAW'):
        require(forbidden not in source, 'unexpected listener or active network operation: ' + forbidden)
    require(body.count('bound_socket(fd') == 2 and body.count('attached(policy') == 2, 'missing sampled scope recheck')
    for token in ('max_datagram = 1024', 'max_senders = 64', 'UnauthenticatedUdp', 'bool retain_text{}'):
        require(token in header, 'missing privacy or size contract: ' + token)
    test = (ROOT / 'tests/syslog_ingestion_m94.cpp').read_text()
    for marker in ('M9.4 real UDP sender and scope qualification: PASS',
                   'M9.4 bounded syslog envelope, privacy and rejection: PASS'):
        require(marker in test, 'missing runtime marker')
    require('knetsentry_syslog_ingestion_contract' in CORE_TESTS and
            'NAME knetsentry_syslog_ingestion_contract' in (ROOT / 'tests/CMakeLists.txt').read_text(),
            'CTest registration missing')
    for app in ('agent', 'manager', 'desktop'):
        require('SyslogIngestion' not in (ROOT / 'apps' / app / 'CMakeLists.txt').read_text(),
                'unexpected direct application linkage')
    require('KnetSentry::SyslogIngestion' in (ROOT / 'src/service/CMakeLists.txt').read_text(),
            'missing explicitly scoped manager service linkage')
    require('SYSLOG_INGESTION_M94.md' in (ROOT / 'docs/README.md').read_text(), 'Wiki index missing')
    print('M9.4 syslog source contract: PASS (runtime qualification separate)')


if __name__ == '__main__':
    main()
