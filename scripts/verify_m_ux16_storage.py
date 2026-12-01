#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX16 numbered storage preferences and capacity notice source contract."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent


def main():
    checks = {
        'apps/desktop/storage_locations.hpp': ('KSP1', 'KSP2', 'storage_slot_limit = 128',
            'raw_primary', 'index_primary', 'read_primary', 'valid_locations(result)', '::fsync(directory.get())'),
        'apps/desktop/storage_preview_model.cpp': ('preferSelectedSlot', 'preferred_ = nextPreferred',
            'slot(inspectedSlot_).state', 'sampledGeneration_ == capacityGeneration_', 'reportCapacityNotice',
            'independentOfOthers', 'slots_[role].size() >= storage_slot_limit'),
        'apps/desktop/storage_preview_model.hpp': ('slots_[0].front().saved', 'slots_[1].front().saved',
            'selectedRawSlot', 'selectedIndexSlot', 'preferredRawSlot', 'preferredIndexSlot'),
        'apps/desktop/StoragePanel.qml': ('storageAddRaw', 'storageAddIndex', 'columnsPerRow',
            'storageRawPreferredPrimary', 'storageIndexPreferredPrimary', 'Preferred primary',
            'does not switch the active writer yet', 'id: rawRow', 'id: rawGlyph',
            'id: indexRow', 'id: indexGlyph', 'rawRow.first + index', 'indexRow.first + index'),
        'apps/desktop/main.cpp': ('&knetsentry::desktop::AlertModel::recordStorageNotice',
            'const auto children = visual->childItems();', 'for (auto* child : children)',
            'ux16-primary', 'UX16 rendered storage slots, primary isolation and notice history: PASS'),
        'apps/desktop/alert_model.cpp': ('recordStorageNotice', 'if (!notifications_enabled_',
            'notification_history_.size() >= 8', 'drive full'),
        'tests/storage_preview_m810.cpp': ('UX16 ordered storage pools, legacy migration and bounds: PASS',),
        'tests/storage_preview_m810.py': ('UX16 rendered storage slots, primary isolation and notice history: PASS',),
        'docs/README.md': ('UI_REFINEMENT_UX16.md',),
    }
    for path, markers in checks.items():
        source = (ROOT / path).read_text()
        for marker in markers:
            if marker not in source:
                raise ValueError(f'UX16 {path}: missing {marker}')
    # StoragePanel has one component with role-specific bound delegates.
    # Keep declared IDs unique in this file; this is not a general QML parser.
    panel = (ROOT / 'apps/desktop/StoragePanel.qml').read_text()
    ids = re.findall(r'^\s*id:\s*([A-Za-z_][A-Za-z0-9_]*)\b', panel, re.MULTILINE)
    if len(ids) != len(set(ids)):
        raise ValueError('UX16 StoragePanel.qml: duplicate declared QML id')
    desktop = (ROOT / 'apps/desktop/main.cpp').read_text()
    if 'for (auto* child : visual->childItems())' in desktop:
        raise ValueError('UX16 visual traversal must use const Qt list iteration')
    print('UX16 numbered storage preferences and notice history: PASS (runtime separate)')


if __name__ == '__main__':
    main()
