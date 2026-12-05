#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE10 bounded indexed network intelligence source contract; runtime separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    checks = {
        'src/service/network_intelligence.cpp': ('rows.size() > max_records', 'parse_network_evidence(wire)', 'mac_conflict', 'out.conversations', 'out.minutes', 'DiscoveryNeighbor', 'p.ndp_target6'),
        'src/agent/event_store.cpp': ('valid_network_filter', 'matches_network_filter', 'inet_pton'),
        'src/agent/split_event_store.cpp': ('matches_network_filter(q.network, e.network)',),
        'src/service/event_query.cpp': ('network_kind', 'network_address', 'matches_network_filter'),
        'src/service/health_client.cpp': ('decode_network_accounting', 'DISCOVERY_HOSTS', 'bounded_sum'),
        'apps/desktop/network_intelligence_model.cpp': ('ni::project', 'first coherent page only', 'refreshCoverage', 'expiry_.setInterval(30000)', 'refresh_.setInterval(15000)'),
        'apps/desktop/NetworkIntelligence.qml': ('Observed network intelligence', 'Discovery only', 'selectPeer', 'Query indexed history', 'SnapshotBars'),
        'apps/desktop/SectionPage.qml': ('searchNetwork', 'sourceComponent: NetworkIntelligence'),
        'apps/desktop/CMakeLists.txt': ('network_intelligence_model.cpp', 'NetworkIntelligence.qml'),
        'tests/event_explorer_m68.cpp': ('LIVE10 bounded scoped topology, service history and accounting validation: PASS', 'LIVE10 actual indexed network query and accounting IPC: PASS'),
        'tests/split_storage_m610.cpp': ('LIVE10 sealed index exact address and discovery filtering: PASS',),
        'tests/event_explorer_runtime_m68.py': ('LIVE10 actual indexed network query and accounting IPC: PASS',),
        'docs/development/LIVE_DEVICE_INTELLIGENCE_LIVE10.md': ('not milestone acceptance', 'not** a durable, exhaustive device catalog'),
    }
    for name, tokens in checks.items():
        text = (ROOT / name).read_text(encoding='utf-8')
        for token in tokens:
            if token not in text:
                raise ValueError(f'{name}: missing {token}')
    print('LIVE10 bounded indexed topology, exact network queries and accounting contract: PASS (source only; runtime separate)')


if __name__ == '__main__':
    main()
