#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX18-H explicit multi-peer and isolated workload source contracts."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
checks = {
    'include/knetsentry/service/manager_ingress.hpp': ('ingress_peer_limit = 4', 'parse_ingress_policy'),
    'src/service/manager_ingress.cpp': ('version != "KSI3"', 'count > ingress_peer_limit', 'old.address == p.address || old.endpoint == p.endpoint', 'p.pin == approved_pin', 'lookup.pin != p.pin', 'first_peer = (first_peer + 1) % peers.size()', 'p.receiver->step(true', 'SO_BINDTODEVICE', 'if (::geteuid() == 0) return false'),
    'tests/service_ipc_m23.cpp': ('UX18-H bounded explicit multi-peer profile and negative authorization parsing: PASS',),
    'tests/enrollment_m44.cpp': ('--ux18h-seed', '--ux18h-sender1', '--ux18h-sender2', '--ux18h-conflict', 'lost ACK dequeued a record', 'multi lost ACK reset', 'first-ten'),
    'scripts/check_ux18h_concurrent_ingress.py': ('CLONE_NEWNET', 'CLONE_NEWNS', 'TOTAL = 160', 'both TLS sessions must be trusted before sending', 'automatic distinct raw capacity rollover', 'automatic indexed reconstruction', 'ACK authority blocked during missing history', 'manager page/raw/index ID reconciliation', 'UX18-H simultaneous authenticated senders, lost ACK restart, manual and automatic handoffs, degraded recovery and exact evidence reconciliation: PASS'),
    'docs/README.md': ('UI_REFINEMENT_UX18_H.md',),
}
for name, markers in checks.items():
    source = (ROOT/name).read_text(encoding='utf-8')
    if not all(marker in source for marker in markers):
        raise ValueError(f'UX18-H missing contract: {name}')
print('UX18-H explicit bounded multi-peer ingress source contract: PASS (runtime separate)')
