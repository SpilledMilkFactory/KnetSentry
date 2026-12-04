#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""Source contract for the opt-in volume manager; runtime qualification separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'apps/manager/main.cpp': ('--storage-volume-state', '--storage-volume-init', 'ipc.enable_volume_control(*volume_store, retention)', 'volume storage unavailable (no fallback)', 'std::filesystem::canonical(paths[i]'),
        'src/agent/split_event_store.cpp': ('VolumeEventStore::rotate_slots', 'append_with_overflow(input, impl_->raw_pool', 'next.size() == entries.size() + 1', 'capacity.value->usage.records == 0', 'renameat(state.fd(), "volumes.v1.pending"'),
        'src/service/local_ipc.cpp': ('IpcAction::Storage', 'volume_store_->rotate_slots(raw, index)', 'AuditEvent::StorageRotationAuthorized', 'AuditEvent::StorageRotated', 'KSIPC/1 VOLUMES ', 'KSIPC/1 ROTATE '),
        'src/service/manager_ingress.cpp': ('dynamic_cast<storage::VolumeEventStore*>', 'AuditEvent::StorageRotated', 'AuditEvent::IngressReceiptCommitted'),
        'tests/split_storage_m610.cpp': ('configured_volume_contract();', 'recover canonical pending extension', 'historical slot removal refused', 'UX18-A configured owner receipt, rollover and interrupted manifest recovery: PASS'),
        'scripts/check_ux18a_volume_manager.py': ('UX18-A actual manager manifest, slot rotation, historical IPC and restart: PASS', 'existing manifest reinitialization accepted', 'history after rotation'),
    }
    for name, markers in checks.items():
        source = (ROOT / name).read_text()
        for marker in markers:
            if marker not in source:
                raise ValueError(f'UX18-A missing {marker}: {name}')
    ipc = (ROOT / 'src/service/local_ipc.cpp').read_text()
    handler = ipc[ipc.index('if (payload.starts_with(volume_prefix)'):ipc.index('constexpr std::string_view events_prefix')]
    if not handler.index('authorize_local_peer') < handler.index('AuditEvent::StorageRotationAuthorized') < handler.index('volume_store_->rotate_slots') < handler.index('AuditEvent::StorageRotated'):
        raise ValueError('UX18-A rotation authorization/audit ordering')
    print('UX18-A configured manager and recovery source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
