#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""M8.10 source boundary and required test registration; runtime is separate."""
from pathlib import Path
import re
from verify_m17_suites import DESKTOP_TESTS, NONSAN_DESKTOP_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError('M8.10: ' + message)


def main():
    checks = {
        'apps/desktop/storage_preview.cpp': ('/proc/self/mountinfo', 'max_mount_bytes', 'max_choices = 64',
            'max_scan = 4096', 'RESOLVE_NO_SYMLINKS', 'RESOLVE_NO_MAGICLINKS', 'RESOLVE_NO_XDEV',
            'STATX_MNT_ID', 'fstatvfs', 'selected.verify(path)', 'std::cin.read', 'geteuid() != 0',
            'matches_filesystem(expected.filesystem, fs.f_type)', 'AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT',
            'filesystem == "nfs4"', 'filesystem == "smb3"', 'filesystem == "fuseblk"'),
        'apps/desktop/storage_preview_model.cpp': ('QCoreApplication::applicationFilePath()', 'process_.write(pendingPath_)',
            'process_.closeWriteChannel()', 'deadline_.start(3000)', 'rawExpiry_.start(30000)',
            'indexExpiry_.start(30000)', 'UNSUBMITTED STORAGE LOCATION REQUEST', 'operation_ = Operation::None',
            'storage_preview::independent', 'QProcess::nullDevice()', 'workerActive_ = true',
            'workerActive_ = false', 'completionCode_ = success', 'Q_EMIT changed(); return;',
            'storage_preview::supported(fields.at(6).toStdString())'),
        'apps/desktop/storage_preview_model.hpp': ('return workerActive_ || pickerActive_', 'completionCode() const'),
        'apps/desktop/main.cpp': ('index-submit', 'index-completion', 'raw-reinspection',
            'post-cancel-inspection', 'M8.10 sequential worker completion and cancellation recovery: PASS'),
        'apps/desktop/StoragePanel.qml': ('Dialogs.FolderDialog', 'storageBrowseRaw', 'storageBrowseIndex', 'objectName: "storageInspectIndex"',
            'storageInspectRaw', 'Check again', 'Prepare administrator review draft (not submitted)',
            'readOnly: true', 'TextEdit.PlainText', 'maximumLength: 4095',
            'Saving does not activate a manager evidence store.', 'Administrator approval is separate;',
            'Current evidence integrity, service-level access and operational storage health are not established by this preview.',
            'expire after 30 seconds'),
        'apps/desktop/Main.qml': ('window.storageModel.clear()', 'required property StoragePreviewModel storageModel'),
        'apps/desktop/SectionPage.qml': ('StoragePanel', 'active: page.sectionId === "settings"'),
        'apps/desktop/CMakeLists.txt': ('storage_preview.cpp', 'storage_preview_model.cpp', 'StoragePanel.qml'),
        'include/knetsentry/storage/location_policy.hpp': ('allowed_storage_filesystem', 'EXT4_SUPER_MAGIC',
            'XFS_SUPER_MAGIC', 'BTRFS_SUPER_MAGIC', 'F2FS_SUPER_MAGIC'),
        'src/agent/split_event_store.cpp': ('allowed_storage_filesystem(fs.f_type)', 'STATX_MNT_ID_UNIQUE', 'O_TMPFILE'),
        'tests/CMakeLists.txt': ('NAME knetsentry_storage_preview_contract', 'NAME knetsentry_gui_storage_preview_runtime'),
        'tests/storage_preview_m810.py': ('refusal without path disclosure', 'os.statvfs', 'fixture invariance',
            'M8.10 rendered storage selection, draft and clearing: PASS', 'workspace invariance',
            "worker('inspect', root / 'index')", 'sequential worker completion and cancellation recovery',
            'outcome in codes', 'filesystem-identified preview or explicit refusal'),
        'tests/storage_preview_m810.cpp': ('expanded preview policy and unchanged writer eligibility',
            '!knetsentry::storage::allowed_storage_filesystem(entry.magic)', 'preview::select_mount(removable'),
        'docs/README.md': ('STORAGE_GUI_M810.md',),
    }
    for path, markers in checks.items():
        source = (ROOT / path).read_text()
        for marker in markers:
            require(marker in source, f'{path}: missing {marker}')
    require('knetsentry_storage_preview_contract' in DESKTOP_TESTS and
            'knetsentry_gui_storage_preview_runtime' in NONSAN_DESKTOP_TESTS, 'required CTest inventory')
    writer = (ROOT / 'include/knetsentry/storage/location_policy.hpp').read_text()
    for extra in ('ntfs', 'NTFS', 'vfat', 'MSDOS', 'exfat', 'EXFAT', 'nfs', 'NFS', 'cifs', 'CIFS', 'FUSE', 'SMB'):
        require(extra not in writer, 'preview-only filesystem leaked into writer policy: ' + extra)
    native = (ROOT / 'apps/desktop/storage_preview.cpp').read_text()
    model = (ROOT / 'apps/desktop/storage_preview_model.cpp').read_text()
    for prohibited in ('O_WRONLY', 'O_RDWR', 'O_CREAT', 'O_TMPFILE', 'sqlite3_', 'SplitEventStore'):
        require(prohibited not in native, 'write/activation boundary: ' + prohibited)
    require(not re.search(r'\b(?:system|mount|umount|mkdir|rename|unlink)\s*\(', native), 'mutation syscall boundary')
    require('&QProcess::stateChanged' not in model, 'process state must not publish premature readiness')
    for prohibited in ('arguments.append(path)', 'QSettings', 'QFile(', 'QClipboard', 'startDetached', 'sudo', 'pkexec'):
        require(prohibited not in model, 'path/privacy boundary: ' + prohibited)
    desktop = (ROOT / 'apps/desktop/CMakeLists.txt').read_text()
    require('KnetSentry::SplitStorage' not in desktop, 'desktop must not link storage writer')
    print('M8.10 storage preview and request-draft boundary: PASS (runtime separate)')


if __name__ == '__main__':
    main()
