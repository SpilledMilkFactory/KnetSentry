#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE9 implementation boundary inventory; runtime qualification is separate."""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'apps/agent/lan_packet_main.cpp': ('PACKET_STATISTICS', 'ipv6_observation_current(selected, addressless, ipv6_prefix)', 'packet::confine(fd, true)', '--approved-lan-mirror-session', '--coordinated', 'parse_lan_observation', 'PACKET_AUXDATA', 'format_lan_ndp', 'append_vlan'),
        'src/agent/live_packet.cpp': ('valid_accounting', 'SYS_getsockopt', 'PACKET_STATISTICS', 'SO_LOCK_FILTER', 'arp_header_filter', 'ipv6_header_filter', 'parse_discovery', 'ndp_header_filter', 'vlan_header_filter', 'classify_service_greeting'),
        'src/core/live_lan.cpp': ('observation_current', 'AF_INET6', 'ARPHRD_ETHER', 'IFF_LOOPBACK'),
        'src/service/manager_network.cpp': ('scope.starts_with("mirror:")', 'add_turn(*counts)', 'store.append(input_row)', 'store.index(raw.id)', 'scope.addressless', 'parse_network_scopes', 'start_discovery', 'SO_BINDTODEVICE', 'SO_DONTROUTE', 'discovery_on_link', 'reachable_neighbor', 'discovery_hosts', 'job_deadline', 'historical_candidates'),
        'src/service/local_ipc.cpp': ('IpcAction::NetworkAccounting', 'NetworkAccountingAuthorized', 'audit.persistent()', 'KSIPC/1 DISCOVERY_HOSTS '),
        'src/agent/normalization.cpp': ('KSNE/1 ', 'KSNE/2 ', 'KSNE/3 ', 'KSNE/4 ', 'KSNE/5 ', 'KSNE/6 ', 'KSNE/7 ', 'KSNE/8 ', 'evidence.addressless', 'format_lan_ndp'),
        'tests/live_packet_contract.cpp': ('LIVE9 scoped capture accounting and statistics syscall confinement: PASS', 'PACKET_VERSION', 'LIVE9 scoped ARP kernel truncation and typed validation: PASS', 'LIVE9 scoped IPv6 kernel truncation and typed validation: PASS', 'LIVE9 typed discovery outcome and passive producer refusal: PASS', 'LIVE9 scoped VLAN filter, metadata and receive confinement: PASS', 'LIVE9 scoped NDP metadata and kernel truncation: PASS', 'LIVE9 IPv6 discovery, neighbor evidence and bounded greeting signatures: PASS'),
        'tests/split_storage_m610.cpp': ('LIVE9 durable addressless provenance and conflicting receipt refusal: PASS', 'LIVE9 conflicting mirror provenance', 'LIVE9 IPv6 durable evidence and independent index recovery: PASS', 'LIVE9 discovery durable evidence and independent index recovery: PASS', 'LIVE9 NDP, IPv6 service and neighbor durable evidence recovery: PASS'),
        'tests/event_explorer_m68.cpp': ('LIVE9 addressless provenance IPC round trip: PASS', 'LIVE9 IPv6 historical IPC round trip: PASS', 'LIVE9 discovery historical IPC round trip: PASS', 'LIVE9 NDP and IPv6 service historical IPC round trip: PASS'),
        'scripts/live7_packet_fixture.py': ('scoped unsupported/kernel accounting mismatch',),
        'scripts/live8_manager_fixture.py': ('--addressless', 'manager durable accounting mismatch', 'address-change withdrawal: PASS', '--multi', 'IPv6 fixture send failed', 'ARP fixture send failed', 'LIVE9 actual VLAN, scoped NDP and bounded burst accounting: PASS'),
        'scripts/live9_discovery_fixture.py': ('peer namespace setup failed', 'IPV6_FILTER], stdin=subprocess.PIPE', 'input=sys.argv[3],text=True,check=True', 'open/refused evidence missing', 'unrequested discovery rearm', 'LIVE9 actual IPv6 discovery, greeting, quiet neighbor, uncertainty and durable restart: PASS'),
        'docs/development/LIVE_NETWORK_VISIBILITY_LIVE9.md': ('Completion candidate and qualification boundaries', 'Discovery is not automatically enabled'),
    }
    for name, tokens in checks.items():
        source = (ROOT / name).read_text(encoding='utf-8')
        for token in tokens:
            if token not in source:
                raise ValueError(f'{name}: missing {token}')
    # Validate the literal passed to the peer and compile its embedded Python
    # separately: compiling the outer fixture does not compile the child code.
    # This is a source contract, not a replacement for actual nft execution.
    fixture = ast.parse((ROOT / 'scripts/live9_discovery_fixture.py').read_text(encoding='utf-8'))
    literals = {node.targets[0].id: ast.literal_eval(node.value)
                for node in ast.walk(fixture) if isinstance(node, ast.Assign)
                and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id in ('IPV6_FILTER', 'peer_code')}
    expected_filter = (
        'create table inet ksfixture\n'
        'create chain inet ksfixture input { type filter hook input priority 0; policy accept; }\n'
        'add rule inet ksfixture input ip6 daddr fd00:250::3 tcp dport { 41000, 41001 } drop\n'
    )
    if literals['IPV6_FILTER'] != expected_filter:
        raise ValueError('LIVE9 peer filter must retain separate newline-delimited fixture-only commands')
    compile(literals['peer_code'], '<LIVE9 discovery peer>', 'exec')
    print('LIVE9 capture, VLAN/NDP, IPv4/IPv6 discovery and bounded coverage contracts: PASS (source only; target qualification separate)')


if __name__ == '__main__':
    main()
