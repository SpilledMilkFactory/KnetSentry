#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX14 personal storage contract; executable qualification remains separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    panel = (ROOT / 'apps/desktop/StoragePanel.qml').read_text()
    model = (ROOT / 'apps/desktop/storage_preview_model.cpp').read_text()
    control = (ROOT / 'apps/desktop/daemon_control.cpp').read_text()
    window = (ROOT / 'apps/desktop/Main.qml').read_text()
    for token in ('storageInspectRaw', 'storageInspectIndex', 'storagePrepareButton',
                  'storageSaveButton', 'storageClearButton', 'Check again', 'administrator', '30 seconds'):
        if token in panel:
            raise ValueError('UX14 obsolete storage workflow: ' + token)
    for token in ('rawExpiry_', 'indexExpiry_', '30000', 'UNSUBMITTED STORAGE'):
        if token in model:
            raise ValueError('UX14 expiry or draft restored: ' + token)
    if 'window.storageModel.clear()' in window or '--approved-storage-file' in control:
        raise ValueError('UX14 personal selection must not depend on navigation or approval')
    desktop = (ROOT / 'apps/desktop/main.cpp').read_text()
    if 'search_control(*window, "storageRawPath")' in desktop:
        raise ValueError('UX14 storage field is a named child, not a SectionPage alias')
    checks = {
        'apps/desktop/main.cpp': ('page->findChild<QObject*>(QStringLiteral("storageRawPath"))',
            'UX14 owned storage self-test: FAIL', 'submitRaw(QString{})', 'clear-restart', 'restore-restart'),
        'apps/desktop/StoragePanel.qml': ('NTFS/NTFS3', 'NTFS-3G', 'FAT32', 'exFAT', 'NFS/NFS4', 'SMB/CIFS',
            'Automounted locations', 'do not yet support evidence writing'),
        'apps/desktop/storage_preview.cpp': ('operation == "validate"', 'faccessat(selected.fd()', 'allowed_storage_filesystem(fs.f_type)'),
        'apps/desktop/storage_preview_model.cpp': ('restoreNext', 'persist(', 'save_locations(', 'load_locations('),
        'apps/desktop/daemon_control.cpp': ('--storage-raw', '--storage-index', 'applyStorageSelection', 'storage_restart_', 'if (restart) startManager()'),
        'apps/manager/main.cpp': ('personal_storage_locations(', 'SplitOpenMode::OpenOrCreate', 'geteuid() == 0', 'personal_storage &&'),
        'src/agent/split_event_store.cpp': ('personal_storage_locations', 'mkdirat(parent.get(), name, 0700)',
            'RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV', 'names(raw_location).empty() && names(*index_location).empty()',
            'flock(fd(), LOCK_EX | LOCK_NB)', 'present(raw_fd, "store.id")'),
        'tests/split_storage_m610.cpp': ('UX14 personal storage initialization, reopening and partial pair refusal: PASS',),
        'scripts/live_manager_ingress_fixture.py': ('approval.unlink()', 'UX14 isolated personal store initialization without approval: PASS',
            'UX14 rendered automatic storage apply and clear: PASS', 'UX14 owned storage desktop exit:', 'owned.stderr.splitlines()'),
        'docs/README.md': ('UI_REFINEMENT_UX14.md',),
    }
    for name, tokens in checks.items():
        body = (ROOT / name).read_text()
        for token in tokens:
            if token not in body:
                raise ValueError(f'UX14 {name}: missing {token}')
    print('UX14 automatic personal storage source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
