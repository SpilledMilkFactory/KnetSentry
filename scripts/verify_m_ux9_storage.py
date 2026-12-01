#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX9 source contract; native and rendered runtime qualification separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'apps/desktop/StoragePanel.qml': ('storageRawHelpTip', 'storageIndexHelpTip', 'rawGlyph.hovered || rawGlyph.activeFocus', 'indexGlyph.hovered || indexGlyph.activeFocus', 'Math.min(440', 'onEditingFinished', 'storageModel.rawPath',
            'storageModel.indexPath', 'browseNative(true)', 'browseNative(false)', 'Locations are saved automatically'),
        'apps/desktop/storage_preview_model.cpp': ('/usr/bin/kdialog', '/usr/bin/zenity', 'picker_.setArguments',
            'pickerDeadline_.start(600000)', 'pickerOutput_.size() > 4096', 'pickerCanceled_ = true',
            'persist(', 'inspectedPath_', 'save_locations(', 'load_locations('),
        'apps/desktop/storage_locations.hpp': ('KSP1', 'O_NOFOLLOW', 'O_EXCL', 'private_workspace_file',
            '::fsync(file.get())', '::renameat(', '::fsync(directory.get())', 'storage_preview::independent'),
        'apps/desktop/main.cpp': ('ux14-refusal', 'ux14-restore', 'UX9 saved storage locations and invalid selection refusal: PASS'),
        'tests/storage_preview_m810.cpp': ('UX9 private storage preferences, atomic replacement and unsafe file refusal: PASS',),
        'docs/README.md': ('UI_REFINEMENT_UX9.md',),
    }
    for file, tokens in checks.items():
        source = (ROOT / file).read_text()
        for token in tokens:
            if token not in source:
                raise ValueError(f'UX9 {file}: missing {token}')
    model = (ROOT / 'apps/desktop/storage_preview_model.cpp').read_text()
    if any(token in model for token in ('/bin/sh', 'startDetached', 'pkexec', 'sudo', 'QSettings')):
        raise ValueError('UX9 unexpected privilege or shell boundary')
    print('UX9 native chooser and durable desired location source contract: PASS (runtime separate)')


if __name__ == '__main__':
    main()
