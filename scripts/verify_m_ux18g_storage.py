#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX18-G transition, generation, receipt-index and routine scrub contract; runtime qualification separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'src/agent/split_event_store.cpp': ('KNETSENTRY-VOLUMES-V4', 'history_fanout = 32',
            'history_page_cap = 2200', 'history_append', 'history_import', 'history_audit',
            'history_extends', 'digest(bytes) == hash', 'number(take(input)) == offset',
            'KNETSENTRY-VOLUMES-V5', 'KNETSENTRY-GENERATION-CATALOG-1', 'KNETSENTRY-GENERATION-1',
            'catalog_put', 'catalog_at', 'generation_record_cap = 14000', 'sync_catalog()',
            'catalog.count == entries.size()', 'return catalog_at(*loc_, ref_, n)', 'entries.inline_count() == 0',
            'legacy_transition_limit = 4096', 'impl_->append_transition', 'history_count() == history_max',
            'KNETSENTRY-GENERATION-2', 'KNETSENTRY-SEALED-PAIR-1', 'release_sealed()', 'Lease lease(',
            'generation_max', 'updated.set(n, std::move(entry))', 'config.expected_seal', 'seal_legacy_history()',
            'sealing = sealing && new_seal', 'KNETSENTRY-GENERATION-3',
            'KNETSENTRY-RECEIPT-KEY-1', 'KNETSENTRY-RECEIPT-NODE-1', 'receipt_node_cap = 1200',
            'receipt_insert', 'receipt_lookup', 'receipt_audit', 'receipt_fault = true',
            'extend_receipts', 'verified.root == next.at(n).receipt_root',
            'verified.count == next.at(n).receipt_count', 'lookup_receipt(input)',
            'historical_count == impl_->entries.at(impl_->entries.size() - 2).receipt_count',
            'local.revision = local_revision', 'class GenerationInventory',
            'std::map<std::size_t, std::unique_ptr<SplitEventStore>> stores',
            'std::vector<VolumeGeneration>{}.swap(legacy_)', 'if (catalog.count > legacy_generation_limit) require(stores.size() <= 1)',
            'VolumeEventStore::recover_capacity', 'recovery = recover_locations()', 'return owner->capacity()',
            'catalog_visit', 'check_configured_inventory()', 'Db scratch(true)', 'PRAGMA cache_size=-256',
            'VolumeEventStore::maintain_capacity', 'scrub_batch = 16', 'if (!scrub_failed) sealed_audit_fault = false',
            'scrub_catalog != catalog', 'impl_->require_ready()'),
        'include/knetsentry/service/health_client.hpp': ('std::int64_t after', 'std::int64_t total'),
        'src/service/local_ipc.cpp': ('cursor.size() > 19', 'volume_store_->transitions(after, 1)', 'volume_store_->maintain_capacity(recovery, next_pending)'),
        'src/service/health_client.cpp': ('std::numeric_limits<std::int64_t>::max()', 'cursor > total'),
        'apps/desktop/daemon_control.hpp': ('std::int64_t volume_cursor_',),
        'tests/split_storage_m610.cpp': ('paged_transition_contract();', 'owner.transition_count() == 4098',
            'missing referenced history page refuses restart', 'paged transition interrupted commit',
            'generation_catalog_contract();', 'compact manifest at 34 real generations',
            'V5 linked catalog migration recovered', 'missing referenced catalog record refuses restart',
            'legacy_seal_migration_contract();', 'seal-only linked recovery preserves history without rotation',
            'bounded_generation_ownership_contract();', 'coherent historical rollback refused after restart',
            'generation_child_stream_contract();', 'resident descriptors independent of generation count',
            'persistent_receipt_index_contract();', 'targeted receipt lookup does not open unrelated locked pair',
            'corrupt receipt root never permits false absence', 'known receipt fault blocks unrelated admission',
            'receipt-only linked migration preserves revision, history and IDs',
            'ascending cross-generation cursor', 'descending cross-generation cursor',
            'combined cycle refuses corrupt historical evidence', 'combined cycle recovers original history',
            'UX18-G.4 catalog-backed ownership and combined recovery capacity: PASS',
            'UX18-G.4 streamed startup duplicate pair and path refusal: PASS',
            'UX18-G.4 bounded routine scrub, sticky fault and active pending resolution: PASS',
            'known scrub fault remains sticky after original lock release'),
        'tests/service_health_client_m26.cpp': ('UX18-G wide transition cursor and overflow refusal: PASS',),
        'scripts/check_ux18a_volume_manager.py': ('UX18-G actual manager legacy journal migration and wide cursor IPC: PASS',
            'UX18-G.4 actual manager 131 generations, bounded descriptors, restart and distant recovery: PASS',
            'range(1, 128)', 'resource.RLIMIT_NOFILE', 'bounded scrub detects distant loss'),
        'docs/README.md': ('UI_REFINEMENT_UX18_G.md',),
    }
    for name, markers in checks.items():
        source = (ROOT / name).read_text(encoding='utf-8')
        if not all(marker in source for marker in markers):
            raise ValueError(f'UX18-G missing transition contract: {name}')
    # Explicit terminating guards at all catalog dereference boundaries.
    # Generic require(bool) is not reliably modeled by the target analyzer.
    source = (ROOT / 'src/agent/split_event_store.cpp').read_text(encoding='utf-8')
    guard = 'if (!loc_) throw Failure{StoreStatus::IntegrityFailure};'
    for call in ('return catalog_at(*loc_, ref_, n);',
                 'catalog_visit(*loc_, ref_.root, history_level(ref_.count), 0, ref_.count, limit, visitor);',
                 'ref_ = catalog_put(*loc_, ref_, n, e);',
                 'ref_ = catalog_put(*loc_, ref_, ref_.count, e);'):
        if f'{guard}\n        {call}' not in source:
            raise ValueError(f'UX18-G.4.1 missing explicit catalog guard: {call}')
    if 'require(loc_ != nullptr)' in source:
        raise ValueError('UX18-G.4.1 generic catalog null guard regression')
    print('UX18-G.4.1 explicit catalog null guards: PASS (source only)')
    print('UX18-G paged transition source contract: PASS (G.4 streamed startup and bounded routine scrub; explicit full-history validation retained)')


if __name__ == '__main__':
    main()
