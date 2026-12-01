#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""UX8 source contracts; rendered and native chooser qualification separate."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def require(ok, message):
    if not ok:
        raise ValueError('UX8: ' + message)


def main():
    panel = (ROOT / 'apps/desktop/StoragePanel.qml').read_text()
    model = (ROOT / 'apps/desktop/storage_preview_model.cpp').read_text()
    page = (ROOT / 'apps/desktop/SectionPage.qml').read_text()
    window = (ROOT / 'apps/desktop/Main.qml').read_text()
    cpp = (ROOT / 'apps/desktop/main.cpp').read_text()
    require(panel.count('Dialogs.FolderDialog {') == 2 and panel.count('localDirectory(') == 2,
            'two independent directory pickers required')
    require(all(token not in panel for token in ('storageRefreshButton', 'storageChoices', 'storageBrowsePath',
            'storageModel.refresh()', 'storageModel.browse(')), 'obsolete browsing UI remains')
    for role, raw in (('Raw', 'true'), ('Index', 'false')):
        lower = role.lower()
        require(all(token in panel for token in (f'storage{role}Icon', f'storage{role}Path',
                f'storageBrowse{role}', f'storage{role}StateLabel', f'{lower}Folder.open()',
                f'onAccepted: panel.inspectField({lower}Path.text, {raw})',
                f'panel.storageModel.invalidate({raw})', f'panel.storageModel.{lower}State')),
                role + ' independent selection, inspection or state missing')
    require(all(token in model for token in ('url.isLocalFile()', 'url.host().isEmpty()',
            'url.toLocalFile()', 'rawState_ = success ? 2 : 3', 'indexState_ = success ? 2 : 3',
            'rawState_ = 4', 'indexState_ = 4', 'rawState_ = 0', 'indexState_ = 0')),
            'URL or preview state boundary missing')
    require(all(token in panel for token in ('positiveTextColor', 'negativeTextColor', '#808080',
            'Directory inspected — not approved', 'Preview expired — check again', 'SQLite does not automatically compress',
            'Prepare administrator review draft (not submitted)')), 'status or authorization wording missing')
    require(page.count('Layout.preferredHeight: 2 * tokens.spaceL + 1') == 2 and
            'settingsNetworkSeparator' in page and 'settingsPreferencesSeparator' in page,
            'Settings section separators missing')
    footer = window.split('    footer: Controls.ToolBar {', 1)[1]
    require('contentItem: RowLayout' in footer and 'topPadding: 4' in footer and 'bottomPadding: 4' in footer and
            footer.count('Layout.alignment: Qt.AlignVCenter') >= 4, 'centered footer content missing')
    require('UX8 vertically centered global footer: PASS' in cpp and
            'UX8 independent storage controls, URL refusal and preview states: PASS' in cpp,
            'rendered regression missing')
    require('UI_REFINEMENT_UX8.md' in (ROOT / 'docs/README.md').read_text(), 'documentation missing')
    print('UX8 Settings and footer contract: PASS (source only; runtime separate)')


if __name__ == '__main__':
    main()
