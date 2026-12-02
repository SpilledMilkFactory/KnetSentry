#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Durable volume handoff source contract; runtime qualification remains separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'src/agent/split_event_store.cpp': ('KNETSENTRY-VOLUMES-V2', 'VolumeEventStore::set_handoff',
            'if (receipt.status == StoreStatus::ExactRetry) return impl_->append_at', 'if (impl_->handoff) return', 'legacy_transition_limit = 4096',
            'posix_fallocate', 'release_head_reserve', 'SplitOpenMode::ResumeInitial', '"initial.v1"',
            'metadata_only', 'generation_name(child.substr(slash + 1))'),
        'src/service/local_ipc.cpp': ('store.handoff()', 'volume_store_->set_handoff(intent)', 'KSIPC/1 VOLUMELOG ',
            'volume_store_->transitions(after, 1)', 'volume_store_->set_handoff(std::nullopt)'),
        'src/service/health_client.cpp': ('decode_volume_log', 'cursor != static_cast<std::uint64_t>(after) + 1'),
        'apps/desktop/daemon_control.cpp': ('volume_cursor_', 'result->event_raw', '"bootstrap"', 'configureIngress'),
        'apps/desktop/main.cpp': ('/knetsentry-ingress', '/knetsentry-enrollment'),
        'apps/manager/main.cpp': ('const bool absent', 'const auto resolved = std::filesystem::canonical(ancestor'),
        'tests/split_storage_m610.cpp': ('initial_establishment_contract();', 'durable_handoff_contract();',
            'direct_layout_handoff_contract();', 'FixturePressure pressure', 'initial publication recovered before admission'),
        'scripts/check_ux18a_volume_manager.py': ('pending handoff shutdown', 'ordered transition replay'),
        'scripts/live_manager_ingress_fixture.py': ('--volume-handoff', 'first durable sender receipt', 'durable transition IPC'),
        'docs/README.md': ('UI_REFINEMENT_UX18_E.md',),
    }
    for name, markers in checks.items():
        source = (ROOT / name).read_text(encoding='utf-8')
        if not all(marker in source for marker in markers):
            raise ValueError(f'UX18-E missing contract: {name}')
    source = (ROOT / 'src/agent/split_event_store.cpp').read_text()
    admission = source[source.index('AppendResult VolumeEventStore::append_with_overflow'):source.index('IndexResult VolumeEventStore::index')]
    if not admission.index('if (receipt.status == StoreStatus::ExactRetry) return impl_->append_at') < admission.index('if (impl_->handoff)') < admission.index('const auto capacity'):
        raise ValueError('Exact retry must precede the admission barrier')
    print('UX18-E durable handoff and ordered transition source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
