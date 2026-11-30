#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""LIVE5 source separation and projection contract; rendered/runtime checks separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def require(condition, label):
    if not condition:
        raise ValueError(label)


def read(path):
    return (ROOT / path).read_text()


def main():
    native = read('src/core/live_lan.cpp').split('std::optional<RelationshipSnapshot> relationships(', 1)[1].split('std::optional<Snapshot> sample(', 1)[0]
    for token in ('!approved', '!valid(binding)', 'max_neighbors', 'max_rows', 'is_sorted', 'adjacent_find', 'peer_in_scope'):
        require(token in native, 'missing projection validation: ' + token)
    for token in ('socket(', 'open(', 'system(', 'connect(', 'candidates()'):
        require(token not in native, 'unexpected projection authority: ' + token)
    model = read('apps/desktop/live_lan_model.cpp')
    require(model.index('topology_->check_changes() != core::TopologyState::Current) {\n        clear(tr("Local observations unavailable — scope or kernel sample failed') < model.index('relationships_ = core::live_lan::relationships'), 'projection before validation')
    require('relationships_.reset();' in model and 'relationshipsAvailable() ? static_cast<int>' in model, 'withdrawal or unknown count missing')
    main_qml = read('apps/desktop/Main.qml')
    page = read('apps/desktop/SectionPage.qml')
    assets = read('apps/desktop/NetworkRelationships.qml')
    board = read('apps/desktop/Wallboard.qml')
    attention = read('apps/desktop/WallboardAttention.qml')
    require(main_qml.count('liveLanModel: window.liveLanModel') == 2 and page.count('liveLanModel: page.liveLanModel') == 2, 'missing live model wiring')
    require('panel.demoActive ? [] : panel.liveLanModel.cachedAddresses' in assets and 'Numeric prefix membership only' in assets and 'no verified device identity' in assets, 'relationship provenance or demo isolation')
    require('board.liveLanModel.detectionAttention' in board and 'board.liveLanModel.cachedNeighborCount < 0' in board and 'dashboardModel.wallboardActiveSeverities' in board, 'missing independent wallboard sources')
    require('attention.localActive && attention.localReview' in attention and 'Not a verified incident' in attention and 'Security posture unknown' in attention, 'attention semantics missing')
    require('Current local review — not stored alerts' in page and 'live5DashboardLocal' in page, 'missing local review presentation')
    for source, name, condition in (
        (page, 'live5ReviewLoader', 'page.liveLanModel.sessionEnabled && (page.sectionId === "alerts" || page.sectionId === "detections")'),
        (page, 'live5DashboardLoader', 'page.sectionId === "dashboard" && page.dashboardTabIndex === 0 && page.liveLanModel.sessionEnabled'),
        (page, 'detectionCapabilityLoader', 'page.sectionId === "detections"'),
        (assets, 'live5CachedAddressLoader', '!panel.demoActive && panel.liveLanModel.relationshipsAvailable'),
    ):
        loader = source.split('objectName: "' + name + '"', 1)[1].split('sourceComponent:', 1)[0]
        require('active: ' + condition in loader and 'visible: active' in loader and
                'asynchronous: false' in loader, 'missing synchronous conditional construction: ' + name)
    require('loader_matches' in read('apps/desktop/main.cpp') and 'EXPECTED_ROUTES' in read('tests/gui_performance_m89.py'),
            'missing runtime construction or timing diagnostics')
    require('LIVE5 genuine isolated numeric relationship projection: PASS' in read('tests/live_lan_contract.cpp') and 'LIVE5 local and stored attention separation and withdrawal: PASS' in read('apps/desktop/main.cpp'), 'missing runtime qualification')
    require('LIVE_PRESENTATION_LIVE5.md' in read('docs/README.md'), 'missing documentation')
    print('LIVE5 bounded numeric projection and separated presentation: PASS (runtime separate)')


if __name__ == '__main__':
    main()
