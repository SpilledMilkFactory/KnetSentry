#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE10 retained catalog and network intelligence source contract; runtime separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    checks = {
        'src/service/network_intelligence.cpp': ('rows.size() > max_records', 'parse_network_evidence(wire)', 'mac_conflict', 'out.conversations', 'out.minutes', 'DiscoveryNeighbor', 'p.ndp_target6', 'InventoryBuilder::append', 'max_assets', 'max_services', 'RollingTraffic::snapshot', 'conflicted_domains', 'MaterializedCatalog::step', 'catalog_delta(after_)', 'delta.pending', 'expired_indexes', 'published_.reset()'),
        'src/agent/event_store.cpp': ('valid_network_filter', 'matches_network_filter', 'inet_pton', 'NetworkKind::Inventory', 'received_from_ms'),
        'src/agent/split_event_store.cpp': ('matches_network_filter(q.network, e.network)', 'received_from_ms', 'VolumeEventStore::catalog_delta', 'expired_indexes'),
        'src/service/event_query.cpp': ('network_kind', 'network_address', 'matches_network_filter', 'traffic_window', 'view->east_west', 'query_catalog', 'traffic_details', 'materialized_catalog'),
        'src/service/health_client.cpp': ('decode_network_accounting', 'DISCOVERY_HOSTS', 'bounded_sum', 'NETWORK_RATES'),
        'apps/desktop/network_intelligence_model.cpp': ('ni::project', 'first coherent page only', 'refreshCoverage', 'expiry_.setInterval(30000)', 'refresh_.setInterval(15000)', 'catalog_.append', 'continueTraffic', 'traffic_query_.revision', 'startMaterializedCatalog', 'startTrafficDetails'),
        'apps/desktop/NetworkIntelligence.qml': ('Observed network intelligence', 'Discovery only', 'selectPeer', 'Query indexed history', 'SnapshotBars', 'startCatalog(true)', 'continueTraffic', 'graph.nodeCount', 'startMaterializedCatalog', 'startTrafficDetails'),
        'apps/desktop/SectionPage.qml': ('searchNetwork', 'sourceComponent: NetworkIntelligence'),
        'apps/desktop/CMakeLists.txt': ('network_intelligence_model.cpp', 'NetworkIntelligence.qml'),
        'tests/event_explorer_m68.cpp': ('LIVE10 bounded scoped topology, service history and accounting validation: PASS', 'LIVE10 actual indexed network query and accounting IPC: PASS', 'LIVE10 retained catalog cumulative reconstruction and cursor refusal: PASS', 'LIVE10 independent inventory, receiver rollup and rolling rate contracts: PASS', 'LIVE10 actual inventory attribution, rollup and rate IPC: PASS', 'LIVE10 actual manager catalog and detailed history IPC: PASS', 'LIVE10 detailed retained traffic and incremental catalog contracts: PASS', 'LIVE10 materialized catalog publication and expiry invalidation: PASS'),
        'tests/split_storage_m610.cpp': ('LIVE10 sealed index exact address and discovery filtering: PASS', 'LIVE10 retained inventory and receiver-time filter: PASS', 'LIVE10 verified catalog delta, pending barrier and index expiry: PASS'),
        'tests/event_explorer_runtime_m68.py': ('LIVE10 actual indexed network query and accounting IPC: PASS', 'LIVE10 actual inventory attribution, rollup and rate IPC: PASS', 'LIVE10 actual unregistered rate endpoint refusal after restart: PASS', 'require_unregistered_rates'),
        'apps/manager/main.cpp': ('(network_requested || discovery_binding) && !ipc.set_network(network)',),
        'src/service/local_ipc.cpp': ('!network_ || !audit.persistent()', 'IpcAction::NetworkAccounting'),
        'src/service/manager_network.cpp': ('live_rates.note', 'ManagerNetwork::rates'),
        'scripts/live8_manager_fixture.py': ('LIVE10 actual confirmed admission rates, unsupported exclusion and withdrawal: PASS', 'expected_rates', 'WITHDRAWN', 'refused_query', "result.stdout == b''", 'restart did not audit unregistered accounting refusal'),
        'docs/development/LIVE_DEVICE_INTELLIGENCE_LIVE10.md': ('not milestone acceptance', 'not** a separately maintained materialized inventory', '19:35:21Z'),
    }
    for name, tokens in checks.items():
        text = (ROOT / name).read_text(encoding='utf-8')
        for token in tokens:
            if token not in text:
                raise ValueError(f'{name}: missing {token}')
    print('LIVE10 bounded indexed topology, exact network queries and accounting contract: PASS (source only; runtime separate)')


if __name__ == '__main__':
    main()
