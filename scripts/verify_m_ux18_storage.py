#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX18 native candidate registration only; runtime evidence remains separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'include/knetsentry/storage/split_event_store.hpp': ('class VolumeEventStore final', 'probe_receipt', 'generation_limit = 128', 'append_with_overflow'),
        'src/agent/split_event_store.cpp': ('KNETSENTRY-VOLUMES-V1', 'VolumeEventStore::rotate', 'VolumeEventStore::search', 'VolumeEventStore::pending', 'global_id', 'poisoned = true', 'publish(state, volume_manifest', 'circular_order', 'StoreStatus::IndexPending'),
        'tests/split_storage_m610.cpp': ('volume_generations();', 'actual wrap to slot zero', 'no spare capacity', 'cross-volume conflict', 'corrupt manifest refused', 'UX18 native generations, manifest, global retries, queries and quota rollover: PASS'),
        'docs/README.md': ('UI_REFINEMENT_UX18.md',),
        'docs/development/UI_REFINEMENT_UX18.md': ('Remaining mandatory UX18 work', 'not wired into the running', 'UX19', 'UX20'),
    }
    for name, tokens in checks.items():
        source = (ROOT / name).read_text(encoding='utf-8')
        for token in tokens:
            if token not in source:
                raise ValueError(f'UX18 missing {token}: {name}')
    print('UX18 native multi-volume generation candidate: PASS (runtime and integration separate)')


if __name__ == '__main__':
    main()
