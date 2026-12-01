#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Source registration only; native and isolated runtime evidence are separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'include/knetsentry/storage/split_receipt_sink.hpp': ('endpoint != endpoint_', 'binding != binding_',
            'store_.append', 'Durability::Durable', 'StoreStatus::ExactRetry'),
        'src/agent/split_event_store.cpp': ('SplitEventStore::capacity()', 'index_cap(policy)', 'raw->reference.usage()'),
        'src/service/manager_ingress.cpp': ('storage::SplitReceiptSink', 'std::visit', 'AuditEvent::IngressReceiptCommitted'),
        'src/service/local_ipc.cpp': ('enable_split_index', 'split_index_->capacity()', 'StoragePressure',
            'StoragePressureCleared', 'state.index_reserve_available', 'split_index_->index(page.ids.front())'),
        'apps/manager/main.cpp': ('ipc.enable_split_index(*split_store)', 'ingress.start(ingress_profile, enrollment_dir, *split_store, audit)',
            'independent_locations', 'load_approval('),
        'tests/split_storage_m610.cpp': ('UX11 split receipt, restart projection, capacity refusal and exact retry: PASS',),
        'scripts/live_manager_ingress_fixture.py': ('--split-storage', 'legacy fallback wrote evidence',
            'UX11 isolated authenticated split receipt, SQLite projection and reopening: PASS'),
        'docs/README.md': ('UI_REFINEMENT_UX11.md',),
    }
    for name, tokens in checks.items():
        body = (ROOT / name).read_text()
        if not all(token in body for token in tokens):
            raise ValueError(f'UX11 contract missing: {name}')
    ipc = (ROOT / 'src/service/local_ipc.cpp').read_text()
    worker = ipc[ipc.index('bool LocalIpcServer::process_split'):ipc.index('bool LocalIpcServer::index_pending')]
    if not worker.index('AuditEvent::PendingIndexAuthorized') < worker.index('split_index_->index(') < worker.index('AuditEvent::PendingIndexed'):
        raise ValueError('UX11 audit ordering')
    print('UX11 split receipt, projection and capacity source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
