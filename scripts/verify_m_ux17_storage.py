#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX17 storage presentation source contract; rendered checks remain separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def require(source: str, token: str) -> None:
    if token not in source:
        raise ValueError(f'UX17 missing presentation contract: {token}')


def main() -> None:
    panel = (ROOT / 'apps/desktop/StoragePanel.qml').read_text()
    require(panel, 'readonly property real iconFramePadding: 6')
    require(panel, 'readonly property real helpTipWidth: Math.min(440')
    for role in ('raw', 'index'):
        start = panel.index(f'id: {role}Glyph')
        end = panel.index('\n            Controls.Label {\n                text: qsTr(', start)
        delegate = panel[start:end]
        for token in ('padding: 0', 'anchors.centerIn: parent',
                      'onHoveredChanged: if (hovered) tipDismissed = false',
                      'onVisualFocusChanged: if (visualFocus) tipDismissed = false',
                      'onPressed: tipDismissed = true',
                      'onClicked: {\n                                    tipDismissed = true',
                      f'width: {role}Artwork.width + 2 * panel.iconFramePadding',
                      f'height: {role}Artwork.height + 2 * panel.iconFramePadding',
                      f'visible: {role}Glyph.enabled && !{role}Glyph.pressed && !{role}Glyph.tipDismissed',
                      f'&& ({role}Glyph.hovered || {role}Glyph.visualFocus)',
                      f'color: {role}Glyph.enabled && ({role}Glyph.hovered || {role}Glyph.visualFocus)',
                      '? Kirigami.Theme.highlightColor : Kirigami.Theme.textColor',
                      f'Math.ceil({role}TipMetrics.advanceWidth) + leftPadding + rightPadding + 4',
                      f'font: {role}HelpTip.font', 'wrapMode: Text.WordWrap'):
            require(delegate, token)
        if f'visible: {role}Glyph.hovered || {role}Glyph.activeFocus' in delegate:
            raise ValueError('UX17 mouse-acquired focus must not retain tooltips')
    marker = 'UX17 rendered frame padding and activation dismissal: PASS'
    desktop = (ROOT / 'apps/desktop/main.cpp').read_text()
    for token in ('ux17-frame-padding', 'artwork->mapToItem(frame', 'property("tipDismissed")', marker):
        require(desktop, token)
    require((ROOT / 'tests/storage_preview_m810.py').read_text(), marker)
    require((ROOT / 'docs/README.md').read_text(), 'UI_REFINEMENT_UX17.md')
    print('UX17 storage frame, tooltip and accent presentation: PASS (runtime separate)')


if __name__ == '__main__':
    main()
