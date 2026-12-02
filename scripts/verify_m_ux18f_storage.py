#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Storage unavailability source contract; executable and mount tests separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'src/agent/split_event_store.cpp': ('KNETSENTRY-VOLUMES-V3', 'storage_binding', 'parent_ready',
            'VolumeEventStore::recover_locations', 'impl_->require_ready()', 'recover_pending()',
            'relocate_index(*slot, impl_->index_pool[*slot], true)', 'raw_read_only', 'index_read_only',
            'if (fd < 0) { throw Failure{StoreStatus::Unavailable}; }\n    auto* stream = fdopendir(fd);'),
        'src/service/local_ipc.cpp': ('volume_store_->recover_locations()', 'AuditEvent::StorageUnavailable',
            'AuditEvent::StorageRecovered', '"DEGRADED"'),
        'src/service/health_client.cpp': ('status.degraded', '"DEGRADED"'),
        'apps/desktop/daemon_control.cpp': ('storageAvailabilityChanged',),
        'apps/desktop/main.cpp': ('storageAvailabilityChanged',),
        'tests/split_storage_m610.cpp': ('unavailable_volume_contract();', 'unavailable_index_contract();',
            'unavailable_pending_manifest_contract();', 'volume_v2_migration_contract();',
            'directory_enumeration_failure_contract();', 'UX18-F.1 directory enumeration failure, descriptor cleanup and exact retry: PASS'),
        'tests/CMakeLists.txt': ('LINKER:--wrap=openat', 'LINKER:--wrap=fdopendir'),
        'tests/service_health_client_m26.cpp': ('UX18-F degraded volume status and journal decoder: PASS',),
        'scripts/check_ux18f_storage_recovery.py': ('os.unshare(os.CLONE_NEWNS)', "'--make-rprivate'",
            'user=uid', "query('UNAVAILABLE')", "remount('raw0', 'ro')", "mount('raw0')"),
        'docs/README.md': ('UI_REFINEMENT_UX18_F.md',),
    }
    for name, markers in checks.items():
        source = (ROOT / name).read_text(encoding='utf-8')
        if not all(marker in source for marker in markers):
            raise ValueError(f'UX18-F missing source contract: {name}')
    print('UX18-F verified binding, degraded recovery and status source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
