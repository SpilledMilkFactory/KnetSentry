#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""M9.5 source contract; native fixture and operational acquisition are separate."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    source = (ROOT / 'src/agent/passive_sensor.cpp').read_text()
    header = (ROOT / 'include/knetsentry/agent/passive_sensor.hpp').read_text()
    body = source.split('Result collect(', 1)[1]
    require(body.index('policy.collection_enabled') < body.index('parse_prefix(') <
            body.index('source.binding()') < body.index('source.read(header)') <
            body.index('header.binding') < body.index('decode(header') <
            body.index('policy.external_peer_metadata_allowed') < body.index('return {Status::Accepted, event}'),
            'consent, source, parsing and scope order')
    require(body.count('source.read(header)') == 1 and body.count('source.binding()') == 2,
            'one read and sampled source recheck required')
    for token in ('max_header = 44', 'bool collection_enabled{}', 'bool external_peer_metadata_allowed{}',
                  'namespace_cookie', 'UnauthenticatedObservation'):
        require(token in header, 'missing privacy/binding contract: ' + token)
    for forbidden in ('socket(', 'bind(', 'connect(', 'sendto(', 'sendmsg(', 'recvmsg(', 'AF_PACKET',
                      'SOCK_RAW', 'pcap_', 'getaddrinfo(', 'system('):
        require(forbidden not in source, 'unexpected acquisition or network operation: ' + forbidden)
    require('std::array' not in header.split('struct Event final', 1)[1].split('struct Result final', 1)[0],
            'unexpected raw array in event')
    fixture = (ROOT / 'tests/passive_sensor_m95.cpp').read_text()
    require('Invalid = 255' in header and 'ReadStatus::Invalid' in fixture,
            'explicit invalid source outcome regression required')
    require(body.index('source.read(header)') < body.index('status != ReadStatus::Ready') <
            body.index('decode(header'), 'non-ready outcomes must be rejected before decoding')
    for marker in ('M9.5 default denial and exact passive source binding: PASS',
                   'M9.5 IPv4/IPv6 metadata and explicit segment/peer scope: PASS',
                   'M9.5 bounded header parsing and payload exclusion: PASS'):
        require(marker in fixture, 'runtime marker missing')
    require('knetsentry_passive_sensor_contract' in CORE_TESTS and
            'NAME knetsentry_passive_sensor_contract' in (ROOT / 'tests/CMakeLists.txt').read_text(),
            'CTest registration missing')
    for app in ('agent', 'manager', 'desktop'):
        cmake = (ROOT / 'apps' / app / 'CMakeLists.txt').read_text()
        if app == 'agent':
            # LIVE2 links the decoder only into the dedicated optional helper.
            permitted = 'target_link_libraries(knetsentry-live2-sensor PRIVATE KnetSentry::LivePacket KnetSentry::PassiveSensor)'
            require(cmake.count(permitted) == 1, 'dedicated LIVE2 linkage missing')
            cmake = cmake.replace(permitted, '')
            lan = 'target_link_libraries(knetsentry-live7-sensor PRIVATE KnetSentry::LivePacket KnetSentry::PassiveSensor)'
            require(cmake.count(lan) == 1, 'dedicated LIVE7 linkage missing')
            cmake = cmake.replace(lan, '')
        require('PassiveSensor' not in cmake, 'unexpected operational application linkage')
    require('PASSIVE_SENSOR_M95.md' in (ROOT / 'docs/README.md').read_text(), 'Wiki index missing')
    print('M9.5 passive sensor source contract: PASS (runtime qualification separate)')


if __name__ == '__main__':
    main()
