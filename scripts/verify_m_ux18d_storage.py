#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Source contract; executable and physical qualification remain separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'src/agent/split_event_store.cpp': ('finish_pending(', '"head.pending"', '"projection.sqlite3.pending"',
            'result->records.size() == result->committed + 1', 'ids.size() == old_ids.size() + 1',
            'publish(raw_location, "head", candidate, 0, true)', 'impl_->read_index(*raw, true)'),
        'src/service/local_ipc.cpp': ('pending_rotation_ && state.usage.pending == 0', 'request.raw.value_or(current.raw_slot)',
            'request.index.value_or(current.index_slot)', 'pending_rotation_ = PendingRotation',
            'result = split_index_->index(page.ids.front())'),
        'src/service/health_client.cpp': ('result != "OK" && result != "REFUSED" && result != "PENDING"',),
        'apps/desktop/daemon_control.cpp': ('Storage switch queued', 'active_raw_ = result->raw'),
        'tests/CMakeLists.txt': ('LINKER:--wrap=renameat', 'LINKER:--wrap=fstatvfs'),
        'tests/split_storage_m610.cpp': ('linked_publication_recovery();', 'non-extending projection refused',
            'non-extending head refused', 'reserve restricted to existing head recovery', 'raw same-device spare skipped', 'automatic distinct indexed rollover',
            'UX18-D linked head and index publication recovery, exact retry and refusal: PASS'),
        'scripts/check_ux18a_volume_manager.py': ('--pending-handoff', 'combined handoff queued',
            'UX18-D actual manager queued primary handoff and historical IPC: PASS'),
        'scripts/check_ux18d_distinct_volumes.py': ('os.unshare(os.CLONE_NEWNS)', "'--make-rprivate'", '32 * 1024 * 1024',
            'user=uid', 'fixture mount still present'),
        'docs/README.md': ('UI_REFINEMENT_UX18_D.md',),
    }
    for name, markers in checks.items():
        source = (ROOT / name).read_text(encoding='utf-8')
        if not all(marker in source for marker in markers):
            raise ValueError(f'UX18-D missing contract: {name}')
    print('UX18-D linked recovery and queued handoff source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
