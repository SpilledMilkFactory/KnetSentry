#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Scoped split-store investigation source contract; runtime evidence separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'apps/manager/main.cpp': ('ipc.set_split_event_store(*split_store)', 'ipc.enable_split_index(*split_store)'),
        'src/service/event_query.cpp': ('query_events_impl', 'const storage::SplitStoreOwner& store', 'page = store->search(query)'),
        'src/service/local_ipc.cpp': ('split_events_ != &store', 'prepare_event_session()', 'split_events_ ? query_events(*split_events_',
                                      '(!event_store_ && !split_events_)', 'IpcAction::Events'),
        'src/agent/split_event_store.cpp': ('impl_->read_index(*raw)', 'raw->reference.search(query)'),
        'tests/event_explorer_m68.cpp': ('UX12 split event protocol, pagination, pending exclusion and unavailable index refusal: PASS',),
        'scripts/live_manager_ingress_fixture.py': ('UX12 isolated split event IPC, authorization, filtering and restart: PASS',
                                                   'foreign UID accepted split query', 'split old session accepted'),
        'apps/desktop/timeline_model.cpp': ('refreshEventsOnly()', 'event_only_timeline(events_)', 'Alerts not requested.', 'Phase::Alerts; requestAlert({})'),
        'apps/desktop/SectionPage.qml': ('page.timelineModel.refreshEventsOnly()', 'page.timelineModel.refresh()'),
        'apps/desktop/main.cpp': ('UX12 rendered event-only investigation and clearing: PASS',),
        'tests/investigation_timeline_m84.cpp': ('UX12 explicit event-only chronology and refusal: PASS',),
        'docs/README.md': ('UI_REFINEMENT_UX12.md',),
    }
    for name, tokens in checks.items():
        body = (ROOT / name).read_text()
        if not all(token in body for token in tokens):
            raise ValueError(f'UX12 contract missing: {name}')
    ipc = (ROOT / 'src/service/local_ipc.cpp').read_text()
    handler = ipc[ipc.index('if (payload.starts_with(events_prefix))'):ipc.index('const bool is_health')]
    if not handler.index('authorize_local_peer') < handler.index('AuditEvent::EventsAuthorized') < handler.index('query_events('):
        raise ValueError('UX12 event authorization ordering')
    print('UX12 split event investigation source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
