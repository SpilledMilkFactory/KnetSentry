#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX7 presentation and consent routing; positive graphical review is separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def require(condition, message):
    if not condition:
        raise ValueError('UX7: ' + message)


def main():
    window = (ROOT / 'apps/desktop/Main.qml').read_text()
    page = (ROOT / 'apps/desktop/SectionPage.qml').read_text()
    cpp = (ROOT / 'apps/desktop/main.cpp').read_text()
    header = window.split('    header: Controls.ToolBar {', 1)[1].split('    footer: Controls.ToolBar {', 1)[0]
    footer = window.split('    footer: Controls.ToolBar {', 1)[1]
    require('window.liveLanModel.summary' not in header and 'qsTr("Local LAN")' not in window,
            'obsolete observation/control row remains')
    require('id: localObservation' in footer and 'window.liveLanModel.summary' in footer and
            'Local observations unavailable in this session' in footer and
            'Local observations active — see Wallboard' in footer,
            'footer observations or unavailable state missing')
    require(all(marker in header for marker in ('id: coverageBand', 'id: storedAttentionBand',
            'window.liveLanModel.detectionSummary', 'window.liveLanModel.detectionAttention')),
            'persistent security attention was removed')
    require('text: window.daemonControl.status' not in footer and
            'readonly property string statusDetails: window.monitoringStatusText + "\\n" + window.daemonControl.status' in footer and
            'Accessible.name: statusDetails' in footer and 'activeFocusOnTab: true' in footer and
            'indicatorHover.hovered || indicator.activeFocus' in footer and
            'Controls.ToolTip.text: indicator.statusDetails' in footer,
            'combined manager status and accessible tooltip missing')
    scope = page.split('id: scopePanel', 1)[1].split('id: workspaceControls', 1)[0]
    require('id: localLanButton' in scope and 'visible: page.sectionId === "settings" && page.liveLanModel.sessionEnabled' in scope and
            'enabled: visible' in scope and 'onClicked: page.localLanRequested()' in scope,
            'Local LAN button is not scoped to an eligible Settings session')
    require(window.count('onLocalLanRequested: window.openLocalLan()') == 2 and
            'function openLocalLan(): void {\n        if (window.liveLanModel.sessionEnabled)\n            liveLanDialog.open()' in window and
            window.count('liveLanDialog.open()') == 1 and 'Component.onCompleted: window.openLocalLan()' in window,
            'guarded window-owned dialog routing or initial prompt changed')
    require(window.count('window.liveLanModel.approve(') == 1 and
            window.count('window.liveLanModel.stop()') == 1 and
            'window.liveLanModel.approve(liveScope.currentIndex, passiveConsent.checked, evidenceConsent.checked)' in window,
            'consent workflow changed')
    require('within(observation, footer)' in cpp and 'lanButton->isVisible() || lanButton->isEnabled()' in cpp and
            'UX7 footer observations, combined status and denied-session LAN control: PASS' in cpp,
            'rendered relocation and denied-session regression missing')
    require('UI_REFINEMENT_UX7.md' in (ROOT / 'docs/README.md').read_text(), 'documentation missing')
    print('UX7 consolidated status and LAN settings contract: PASS (source only; runtime separate)')


if __name__ == '__main__':
    main()
