#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Source contract for pending projection relocation and receipt failure safety."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'src/agent/split_event_store.cpp': ('SplitEventStore::relocate_projection', 'previous.size() < raw->committed',
            'load_index(*replacement', 'VolumeEventStore::relocate_index', 'check_entry(entry, true)',
            'owner->relocate_projection(destination, true, missing_index, authority)', 'publication_error(errno)',
            'probe.status != StoreStatus::NotFound', 'impl_->eligible(path, index_cap(impl_->policy), device',
            'owner->relocate_projection(destination, false, old_pending.ids.empty(), authority, next.back().index_binding)'),
        'src/service/local_ipc.cpp': ('split_retry_', 'volume_store_->active() != *before', 'AuditEvent::StorageRotated'),
        'tests/CMakeLists.txt': ('LINKER:--wrap=write',),
        'tests/split_storage_m610.cpp': ('pending_relocation_contract();', 'corrupt relocation refused without publication',
            'raw head ENOSPC recovered on original generation', 'index ENOSPC same-device refusal',
            'UX18-C pending projection relocation, interrupted publication and ENOSPC receipt safety: PASS'),
        'docs/README.md': ('UI_REFINEMENT_UX18_C.md',),
    }
    for name, markers in checks.items():
        source = (ROOT / name).read_text(encoding='utf-8')
        if not all(marker in source for marker in markers):
            raise ValueError(f'UX18-C contract missing: {name}')
    print('UX18-C projection relocation and publication safety source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
