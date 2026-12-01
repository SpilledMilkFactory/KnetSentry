#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX15 capacity presentation and independent sampling source contract."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'apps/desktop/StoragePanel.qml': ('storageRoleSeparator', 'panel.compactStorage ? 1 : 3',
            'columnSpacing: 16', '0.28)', 'panel.storageModel.rawCapacity', 'panel.storageModel.indexCapacity',
            'Free space: unavailable'),
        'apps/desktop/Main.qml': ('footerStorageCapacityWarning', 'setCapacityVisible(window.visible',
            'window.storageModel.capacityWarning', 'window.storageModel.capacityCritical'),
        'apps/desktop/storage_preview_model.hpp': ('NOTIFY capacityChanged', 'return workerActive_ || pickerActive_'),
        'apps/desktop/storage_preview_model.cpp': ('visible_capacity_interval = 10000',
            'background_capacity_interval = 60000', 'capacityDeadline_.start(3000)',
            'sampledGeneration_ == capacityGeneration_', 'Free space: %1 MB (%2 GB)',
            'capacityPaths_[0].isEmpty() && capacityPaths_[1].isEmpty()', 'capacityProcess_.write(capacityInput_)'),
        'apps/desktop/storage_preview.cpp': ('operation == "capacity"', 'fstatvfs(selected.fd()',
            'space.f_bavail', 'parse_capacity', 'capacity_pressure', 'std::from_chars'),
        'tests/storage_preview_m810.cpp': ('UX15 bounded capacity response and pressure thresholds: PASS',),
        'tests/storage_preview_m810.py': ("worker('capacity', root / role)",
            'UX15 rendered capacity, separator and selection isolation: PASS'),
        'apps/desktop/main.cpp': ('ux15-capacity', 'ux15-clear',
            'UX15 rendered capacity, separator and selection isolation: PASS'),
        'docs/README.md': ('UI_REFINEMENT_UX15.md',),
    }
    for path, markers in checks.items():
        body = (ROOT / path).read_text()
        for marker in markers:
            if marker not in body:
                raise ValueError(f'UX15 {path}: missing {marker}')
    model = (ROOT / 'apps/desktop/storage_preview_model.cpp').read_text()
    sampling = model.split('void StoragePreviewModel::syncCapacitySelection()', 1)[1].split(
        'void StoragePreviewModel::restoreNext()', 1)[0]
    for forbidden in ('persist(', 'save_locations(', 'rawState_ = ', 'indexState_ = ', 'Q_EMIT changed()'):
        if forbidden in sampling:
            raise ValueError('UX15 capacity must not change selection or restart manager: ' + forbidden)
    print('UX15 independent capacity sampling and presentation: PASS (runtime separate)')


if __name__ == '__main__':
    main()
