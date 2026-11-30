#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX6 shell location and preserved authority contract; runtime remains separate."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent


def require(ok, message):
    if not ok:
        raise ValueError('UX6: ' + message)


def main():
    window = (ROOT / 'apps/desktop/Main.qml').read_text()
    page = (ROOT / 'apps/desktop/SectionPage.qml').read_text()
    cpp = (ROOT / 'apps/desktop/main.cpp').read_text()
    header = window.split('    header: Controls.ToolBar {', 1)[1].split('    footer: Controls.ToolBar {', 1)[0]
    footer = window.split('    footer: Controls.ToolBar {', 1)[1]
    require('Kirigami.GlobalDrawer' not in window and 'drawerOpen' not in window and
            'id: toolbarRow' not in window and 'M8 · UI refinement 5' not in window,
            'obsolete shell row, drawer or development label remains')
    require(header.index('id: wideNavigation') < header.index('visible: window.liveLanModel.sessionEnabled'),
            'primary navigation must precede observation and coverage controls')
    require('visible: !window.wallboardFullscreen\n' in header and ' ? 7\n' in header and ' ? 4 : 3' in header,
            'compact primary navigation or fullscreen withdrawal missing')
    require(re.findall(r'onClicked: window\.navigateTo\("([^\"]+)"\)', header) ==
            ['dashboard', 'assets', 'events', 'detections', 'alerts', 'investigations', 'settings'],
            'primary tab routes changed')
    require('window.navigationFocusControl.forceActiveFocus(Qt.BacktabFocusReason)' in window and
            'fullscreenButton.forceActiveFocus(Qt.BacktabFocusReason)' in window,
            'keyboard navigation target missing')
    for marker in ('id: indicator', 'id: heartbeat', 'id: startButton', 'id: stopButton',
                   'enabled: window.daemonControl.canStart', 'enabled: window.daemonControl.canStop',
                   'onClicked: window.daemonControl.startManager()', 'onClicked: window.daemonControl.stopManager()',
                   'window.toolbarPulse && window.motionAllowed', 'window.daemonControl.status',
                   'window.toggleWallboardFullscreen()', 'id: requestFeedback'):
        require(marker in footer and marker not in header, 'global footer ownership: ' + marker)
    require(window.count('onReduceMotionRequested: function(reduced) { window.reduceMotion = reduced }') == 2 and
            window.count('reduceMotion: window.reduceMotion') == 2 and
            'property bool reduceMotion: true' in window and 'platformMotionDuration <= 1' in window,
            'window-owned session motion state or page binding changed')
    require('text: qsTr("Reduce motion")' not in window and
            page.index('id: preferencesPanel') < page.index('id: motionToggle') and
            'visible: page.sectionId === "settings"' in page.split('id: preferencesPanel', 1)[1] and
            'checked: page.reduceMotion' in page and 'onToggled: page.reduceMotionRequested(checked)' in page,
            'Settings-only motion control missing')
    require('UX6 compact navigation, Settings motion and global footer controls: PASS' in cpp and
            'motionToggle = root->property("reduceMotionControl").value<QObject*>()' in cpp and
            'within(managerGroup, footer)' in cpp and 'within(button, primaryNav)' in cpp,
            'rendered regression or page-lifetime re-resolution missing')
    require('UI_REFINEMENT_UX6.md' in (ROOT / 'docs/README.md').read_text(), 'documentation missing')
    print('UX6 streamlined navigation and footer contract: PASS (source only; rendered qualification separate)')


if __name__ == '__main__':
    main()
