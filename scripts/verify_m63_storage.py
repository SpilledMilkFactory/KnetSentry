#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Check registration and the non-durable reference storage boundary."""
from pathlib import Path
from verify_m17_suites import CORE_TESTS

ROOT = Path(__file__).resolve().parent.parent


def main():
    name = 'knetsentry_event_storage_contract'
    tests = (ROOT / 'tests/CMakeLists.txt').read_text()
    header = (ROOT / 'include/knetsentry/storage/event_store.hpp').read_text()
    source = (ROOT / 'src/agent/event_store.cpp').read_text()
    hardening = (ROOT / 'scripts/verify_m12_hardening.py').read_text()
    if name not in CORE_TESTS or f'NAME {name}' not in tests:
        raise ValueError('missing mandatory storage regression')
    for token in ('class EventStore', 'class MemoryEventStore final : public EventStore', 'Durability::Volatile',
                  'preview_retention', 'apply_retention', 'PendingPage'):
        if token not in header:
            raise ValueError('missing storage interface: ' + token)
    # LIVE8 shares canonical evidence dispatch without granting the reference
    # backend durable receipt authority. Check both the caller and dispatcher.
    if 'Durability::Durable' in source or not all(token in source for token in (
            'agent::evidence_cursor(input.canonical_row, input.unit, input.mode)',
            'if (!parsed) { return {}; }', 'agent::normalize_event(raw.canonical_row, raw.binding, raw.unit, raw.mode)',
            'if (!event) { return {}; }', 'Durability::Volatile')):
        raise ValueError('reference backend must remain volatile with canonical validation')
    normalizer = (ROOT / 'src/agent/normalization.cpp').read_text()
    cursor = normalizer.split('std::optional<std::string> evidence_cursor(', 1)[1].split(
        'std::optional<NormalizedEvent> normalize_event(', 1)[0]
    for token in ('mode == JournalMode::NetworkObservation', 'if (unit != network_source) return std::nullopt;',
                  'parse_network_evidence(row)', 'if (!evidence) return std::nullopt;',
                  'parse_delivery_row(row, unit, mode)', 'if (!record) return std::nullopt;'):
        if token not in cursor:
            raise ValueError('missing typed canonical evidence validation: ' + token)
    if 'static_assert(!std::is_base_of_v<ReceiptSink, MemoryEventStore>)' not in (ROOT / 'tests/event_storage_m63.cpp').read_text():
        raise ValueError('missing volatile receipt separation regression')
    if 'MemoryEventStore' in (ROOT / 'src/agent/ingestion.cpp').read_text():
        raise ValueError('volatile reference store must not enter durable ingestion')
    if 'event_store.cpp' not in (ROOT / 'src/agent/CMakeLists.txt').read_text() or 'event_storage_m63.cpp' not in hardening or 'knetsentry_event_storage_test' not in hardening:
        raise ValueError('missing storage build or hardening registration')
    if 'EVENT_STORAGE_M63.md' not in (ROOT / 'docs/README.md').read_text():
        raise ValueError('missing storage documentation index')
    print('M6.3 database-independent volatile storage contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
