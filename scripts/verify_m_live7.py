#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE7 structural contract; actual acquisition requires the isolated fixture."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    helper = (ROOT / 'apps/agent/lan_packet_main.cpp').read_text()
    kernel = (ROOT / 'src/agent/live_packet.cpp').read_text()
    old = (ROOT / 'apps/agent/live_packet_main.cpp').read_text()
    fixture = (ROOT / 'scripts/live7_packet_fixture.py').read_text()
    test = (ROOT / 'tests/live_packet_contract.cpp').read_text()
    cmake = (ROOT / 'apps/agent/CMakeLists.txt').read_text()
    stages = ('::socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)',
              'packet::lock_segment_filter(fd, selected, true, true, ipv6_prefix)', 'PACKET_ADD_MEMBERSHIP',
              '!drop_capabilities()', 'knetsentry::core::LinuxTopology topology', '::bind(fd',
              '!packet::confine(fd, true)', 'passive::collect(source, policy', 'passive::valid_event(')
    positions = [helper.index(token) for token in stages]
    require(positions == sorted(positions), 'LIVE7 filter/membership/binding/confinement order')
    for token in ('--approved-lan-session', '::getuid() == 0', 'only_raw_capability()',
                  'PR_SET_PDEATHSIG', 'PR_SET_DUMPABLE', 'SYS_close_range', 'S_ISFIFO',
                  'PACKET_MR_PROMISC', 'PACKET_OTHERHOST', 'SO_NETNS_COOKIE',
                  'examined < 256', 'topology.check_changes()', 'O_NONBLOCK', 'SO_RCVBUF'):
        require(token in helper, 'missing LIVE7 boundary: ' + token)
    for token in ('SOCK_RAW', 'sendto(', 'sendmsg(', 'system(', 'popen('):
        require(token not in helper, 'unexpected sensor capability: ' + token)
    require(helper.count('::send(') == 1 and '::send(STDIN_FILENO, "R"' in helper and
            helper.index('::send(') < helper.index('!packet::confine(fd, true)'), 'unexpected barrier transmission')
    require('PACKET_MR_PROMISC' not in old and '--approved-lan-session' not in old,
            'legacy consent expanded')
    require('segment_header_filter' in kernel and 'BPF_ALU | BPF_AND | BPF_K, binding.mask' in kernel and
            'SO_LOCK_FILTER' in kernel, 'kernel scope or immutable filter missing')
    require('knetsentry-live7-sensor lan_packet_main.cpp' in cmake and
            'knetsentry_apply_project_options(knetsentry-live7-sensor)' in cmake, 'helper registration')
    require('!segment_qualification()' in test and 'LIVE7 approved-prefix metadata filter and wire contract: PASS' in test,
            'runtime regression missing')
    for token in ('os.unshare(os.CLONE_NEWNET)', 'isolated({\'lo\'})', 'membership() == baseline + 1',
                  'membership() == baseline', 'sensor.wait(timeout=6) == 4', '41004, None', 'expected[41005]',
                  'CapEff', 'NoNewPrivs', 'Seccomp'):
        require(token in fixture, 'actual isolated fixture boundary: ' + token)
    index = (ROOT / 'docs/README.md').read_text()
    require('LIVE_LAN_PACKET_METADATA_LIVE7.md' in index and 'LAN_THREAT_ROADMAP.md' in index, 'Wiki index missing')
    print('LIVE7 separate consent, prefix filter, socket-local membership and confinement: PASS (source only)')


if __name__ == '__main__':
    main()
