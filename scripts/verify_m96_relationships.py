#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""M9.6 presentation-only source contract; real rendered qualification separate."""
from pathlib import Path
from verify_m17_suites import NONSAN_DESKTOP_TESTS

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    qml = (ROOT / 'apps/desktop/NetworkRelationships.qml').read_text()
    page = (ROOT / 'apps/desktop/SectionPage.qml').read_text()
    model = (ROOT / 'apps/desktop/service_health_model.cpp').read_text()
    header = (ROOT / 'apps/desktop/service_health_model.hpp').read_text()
    for token in ('checked: false', 'DEMONSTRATION ONLY', 'visible: !panel.demoActive',
                  'visible: panel.demoActive', 'unauthenticated observation', 'prefix membership only',
                  'No relationship is asserted', 'not zero', 'No verified address',
                  'displayedEdgeCount: !demoActive ? -1', 'columns: panel.wide ? 3 : 1',
                  '192.0.2.10', '192.0.2.20', '192.0.2.0/24'):
        require(token in qml, 'missing presentation contract: ' + token)
    for forbidden in ('XMLHttpRequest', 'Qt.openUrlExternally', 'Canvas', 'WorkerScript', 'WebSocket'):
        require(forbidden not in qml, 'unexpected acquisition or rendering dependency: ' + forbidden)
    require('active: page.sectionId === "assets"' in page and 'sourceComponent: NetworkRelationships' in page,
            'Assets-only component lifecycle required')
    require('NetworkRelationships.qml' in (ROOT / 'apps/desktop/CMakeLists.txt').read_text(), 'QML not embedded')
    require('return available() && agent_client_.state() == service::HealthQueryState::Available' in model and
            'relationshipRegistryReady() ? roster_ids(agent_client_, true) : QStringList{}' in model and
            'relationshipRegistryReady() ? roster_ids(agent_client_, false) : QStringList{}' in model,
            'unavailable registry must expose no identities')
    for name in ('relationshipRegistryReady', 'approvedIdentityIds', 'revokedIdentityIds'):
        require(f'READ {name} NOTIFY changed FINAL)' in header, 'missing read-only property: ' + name)
    require('knetsentry_gui_relationships_runtime' in NONSAN_DESKTOP_TESTS and
            'NAME knetsentry_gui_relationships_runtime' in (ROOT / 'tests/CMakeLists.txt').read_text(), 'CTest missing')
    fixture = (ROOT / 'tests/relationships_runtime_m96.py').read_text()
    for token in ("check_view('unavailable')", "check_view('empty'", "check_view('registry'", 'registry changed',
                  'registry identity or pin logged'):
        require(token in fixture, 'missing fixture contract: ' + token)
    require('NETWORK_RELATIONSHIPS_M96.md' in (ROOT / 'docs/README.md').read_text(), 'documentation index missing')
    print('M9.6 relationship presentation source contract: PASS (runtime qualification separate)')


if __name__ == '__main__':
    main()
