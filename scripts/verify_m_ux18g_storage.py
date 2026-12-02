#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Partial UX18-G transition, generation and receipt-index contract; runtime qualification separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'src/agent/split_event_store.cpp': ('KNETSENTRY-VOLUMES-V4', 'history_fanout = 32',
            'history_page_cap = 2200', 'history_append', 'history_import', 'history_audit',
            'history_extends', 'digest(bytes) == hash', 'number(take(input)) == offset',
            'KNETSENTRY-VOLUMES-V5', 'KNETSENTRY-GENERATION-CATALOG-1', 'KNETSENTRY-GENERATION-1',
            'catalog_put', 'catalog_at', 'generation_record_cap = 8600', 'sync_catalog()',
            'catalog.count == entries.size()', 'catalog_at(*history, catalog, n) == entries[n]',
            'legacy_transition_limit = 4096', 'impl_->append_transition', 'history_count() == history_max',
            'KNETSENTRY-GENERATION-2', 'KNETSENTRY-SEALED-PAIR-1', 'release_sealed()', 'Lease lease(',
            'generation_max', 'dirty_seals', 'config.expected_seal', 'seal_legacy_history()',
            'sealing = sealing && new_seal', 'KNETSENTRY-GENERATION-3',
            'KNETSENTRY-RECEIPT-KEY-1', 'KNETSENTRY-RECEIPT-NODE-1', 'receipt_node_cap = 1200',
            'receipt_insert', 'receipt_lookup', 'receipt_audit', 'receipt_fault = true',
            'extend_receipts', 'verified.root == next[n].receipt_root',
            'verified.count == next[n].receipt_count', 'lookup_receipt(input)',
            'historical_count == impl_->entries[impl_->stores.size() - 2].receipt_count',
            'local.revision = local_revision'),
        'include/knetsentry/service/health_client.hpp': ('std::int64_t after', 'std::int64_t total'),
        'src/service/local_ipc.cpp': ('cursor.size() > 19', 'volume_store_->transitions(after, 1)'),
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
            'ascending cross-generation cursor', 'descending cross-generation cursor'),
        'tests/service_health_client_m26.cpp': ('UX18-G wide transition cursor and overflow refusal: PASS',),
        'scripts/check_ux18a_volume_manager.py': ('UX18-G actual manager legacy journal migration and wide cursor IPC: PASS',),
        'docs/README.md': ('UI_REFINEMENT_UX18_G.md',),
    }
    for name, markers in checks.items():
        source = (ROOT / name).read_text(encoding='utf-8')
        if not all(marker in source for marker in markers):
            raise ValueError(f'UX18-G missing transition contract: {name}')
    print('UX18-G paged transition source contract: PASS (partial scope; bounded catalog memory and manager audit scalability outstanding)')


if __name__ == '__main__':
    main()
