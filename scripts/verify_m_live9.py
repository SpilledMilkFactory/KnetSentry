#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Implemented LIVE9 subset boundary inventory; not milestone acceptance."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'apps/agent/lan_packet_main.cpp': ('PACKET_STATISTICS', 'ipv6_observation_current(selected, addressless, ipv6_prefix)', 'packet::confine(fd, true)', '--approved-lan-mirror-session', '--coordinated', 'parse_lan_ipv6', 'parse_lan_arp'),
        'src/agent/live_packet.cpp': ('valid_accounting', 'SYS_getsockopt', 'PACKET_STATISTICS', 'SO_LOCK_FILTER', 'arp_header_filter', 'ipv6_header_filter', 'parse_discovery'),
        'src/core/live_lan.cpp': ('observation_current', 'AF_INET6', 'ARPHRD_ETHER', 'IFF_LOOPBACK'),
        'src/service/manager_network.cpp': ('scope.starts_with("mirror:")', 'add_turn(*counts)', 'store.append(input_row)', 'store.index(raw.id)', 'scope.addressless', 'parse_network_scopes', 'start_discovery', 'SO_BINDTODEVICE', 'SO_DONTROUTE', 'discovery_on_link'),
        'src/service/local_ipc.cpp': ('IpcAction::NetworkAccounting', 'NetworkAccountingAuthorized', 'audit.persistent()'),
        'src/agent/normalization.cpp': ('KSNE/1 ', 'KSNE/2 ', 'KSNE/3 ', 'KSNE/4 ', 'KSNE/5 ', 'KSNE/6 ', 'KSNE/7 ', 'evidence.addressless'),
        'tests/live_packet_contract.cpp': ('LIVE9 scoped capture accounting and statistics syscall confinement: PASS', 'PACKET_VERSION', 'LIVE9 scoped ARP kernel truncation and typed validation: PASS', 'LIVE9 scoped IPv6 kernel truncation and typed validation: PASS', 'LIVE9 typed discovery outcome and passive producer refusal: PASS'),
        'tests/split_storage_m610.cpp': ('LIVE9 durable addressless provenance and conflicting receipt refusal: PASS', 'LIVE9 conflicting mirror provenance', 'LIVE9 IPv6 durable evidence and independent index recovery: PASS', 'LIVE9 discovery durable evidence and independent index recovery: PASS'),
        'tests/event_explorer_m68.cpp': ('LIVE9 addressless provenance IPC round trip: PASS', 'LIVE9 IPv6 historical IPC round trip: PASS', 'LIVE9 discovery historical IPC round trip: PASS'),
        'scripts/live7_packet_fixture.py': ('scoped unsupported/kernel accounting mismatch',),
        'scripts/live8_manager_fixture.py': ('--addressless', 'manager durable accounting mismatch', 'address-change withdrawal: PASS', '--multi', 'IPv6 fixture send failed', 'ARP fixture send failed'),
        'scripts/live9_discovery_fixture.py': ('peer namespace setup failed', 'open/refused evidence missing', 'unrequested discovery rearm'),
        'docs/development/LIVE_NETWORK_VISIBILITY_LIVE9.md': ('Remaining mandatory LIVE9 implementation', 'Discovery is not automatically enabled'),
    }
    for name, tokens in checks.items():
        source = (ROOT / name).read_text(encoding='utf-8')
        for token in tokens:
            if token not in source:
                raise ValueError(f'{name}: missing {token}')
    print('LIVE9 implemented accounting, sensor groups, ARP, scoped IPv6 and IPv4 discovery contracts: PASS (source only; milestone incomplete)')


if __name__ == '__main__':
    main()
