#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Scoped executable indexing source contract; actual runtime is separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(path):
    return (ROOT / path).read_text()


def require(condition, label):
    if not condition:
        raise ValueError(label)


def main():
    manager = read('apps/manager/main.cpp')
    ipc = read('src/service/local_ipc.cpp')
    audit = read('src/service/audit.cpp')
    for token in ('value == "yes"', 'index_pending && ((event_dir.empty() && approval_path.empty())',
                  'StorageOpenMode::ExistingV4', 'ipc.enable_pending_index(*event_store)'):
        require(token in manager, token)
    for token in ('event_store_ != &store', 'store.durability() != storage::Durability::Durable',
                  'index_interval_ms = 1000', 'pending(0, std::nullopt, 1)',
                  '!audit.persistent()', 'result.durability != Durability::Durable',
                  'next_index = Clock::now() + interval'):
        require(token in ipc, token)
    worker = ipc[ipc.index('bool LocalIpcServer::index_pending'):ipc.index('bool LocalIpcServer::set_alert_scope')]
    require(worker.index('audit.record(AuditEvent::PendingIndexAuthorized)') <
            worker.index('index_store_->index(page.ids.front())') <
            worker.index('audit.record(AuditEvent::PendingIndexed)'), 'audit ordering')
    serve = ipc[ipc.index('bool LocalIpcServer::serve'):]
    require(serve.index('::read(signal_fd_') < serve.index('index_pending(audit)') <
            serve.index('::accept4'), 'shutdown priority')
    require('pending_index_authorized' in audit and 'pending_indexed' in audit, 'fixed audit events')
    require('LIVE6D.4.1 executable pending indexing, audit, restart and refusal: PASS' in
            read('tests/event_explorer_runtime_m68.py'), 'runtime marker missing')
    require('LIVE_MANAGER_INDEX_LIVE6D4_1.md' in read('docs/README.md'), 'documentation missing')
    print('LIVE6D.4.1 explicit manager indexing source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
