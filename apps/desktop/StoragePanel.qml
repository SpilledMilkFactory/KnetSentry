// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import QtQuick.Dialogs as Dialogs
import org.kde.kirigami as Kirigami
import io.github.spilledmilkfactory.KnetSentry

ColumnLayout {
    id: panel
    required property StoragePreviewModel storageModel
    required property real textScale
    spacing: 8
    readonly property bool compactStorage: width < 1000 * Math.max(1, textScale)
    Controls.Label {
        text: qsTr("Storage locations — saved preferences and preview")
        font.pixelSize: Math.round(18 * panel.textScale)
        font.weight: Font.DemiBold
        Accessible.role: Accessible.Heading
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
    }
    Controls.Label {
        text: qsTr("Save your preferred raw and indexed directories. Saving does not activate a manager evidence store. Administrator approval is separate; the UX13 project guide explains approved desktop manager startup. Current evidence integrity, service-level access and operational storage health are not established by this preview. Mounted ext4, XFS, Btrfs, F2FS, NTFS, FUSE block volumes, FAT, exFAT, NFS and SMB/CIFS are eligible for preview. The system folder picker and inspection may contact network mounts using existing OS credentials; the picker may activate mounts through the desktop. The inspection worker does not deliberately activate dormant automounts. Additional filesystems are not approved evidence stores.")
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
    }
    Controls.Label {
        text: qsTr("To use saved paths, an administrator must publish a matching existing-store approval and provision a private audit directory (see UX13 guide). The next ordinary manager start uses the approved pair; Stop and Play apply saved changes. Saving alone does not change the running store. A refused approval does not fall back to another evidence store.")
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
    }
    readonly property string rawHelp: qsTr("Raw evidence retains original authorized records for processing and investigations. A future packet capture spool can fill a drive quickly. Choose a location with enough capacity. Saved paths are not active storage approval.")
    readonly property string indexHelp: qsTr("Indexed evidence is a searchable SQLite database of selected, processed and normalized evidence for review. It can retain more useful records in less space than full raw evidence; SQLite does not automatically compress raw data. Saved paths are not active storage approval.")
    property string rawPickerError: ""
    property string indexPickerError: ""
    function stateLabel(path: string, state: int): string {
        if (path.length === 0) return qsTr("No directory selected")
        switch (state) {
        case 1: return qsTr("Checking directory…")
        case 2: return qsTr("Directory inspected — not approved")
        case 3: return qsTr("Invalid or unavailable directory")
        case 4: return qsTr("Preview expired — check again")
        default: return qsTr("Directory not checked — press Enter or Check again")
        }
    }
    function stateColor(state: int): color {
        return state === 2 ? Kirigami.Theme.positiveTextColor
            : state === 3 ? Kirigami.Theme.negativeTextColor : "#808080"
    }
    function inspectField(path: string, rawRole: bool): void {
        if (!panel.storageModel.busy && path.length > 0)
            panel.storageModel.inspect(path, rawRole)
    }
    Component.onCompleted: {
        rawPath.text = panel.storageModel.savedRaw
        indexPath.text = panel.storageModel.savedIndex
    }
    Connections {
        target: panel.storageModel
        function onDirectorySelected(path: string, rawRole: bool): void {
            if (rawRole) {
                rawPath.text = path
                panel.inspectField(rawPath.text, true)
            } else {
                indexPath.text = path
                panel.inspectField(indexPath.text, false)
            }
        }
    }
    // Use the platform directory chooser when the Qt platform theme supports it.
    // The Qt fallback still returns a URL, never an external command or shell string.
    Dialogs.FolderDialog {
        id: rawFolder
        objectName: "storageRawFolder"
        title: qsTr("Choose raw evidence directory")
        onAccepted: {
            const path = panel.storageModel.localDirectory(rawFolder.selectedFolder)
            if (path.length > 0) {
                rawPath.text = path
                panel.inspectField(rawPath.text, true)
            } else {
                panel.rawPickerError = qsTr("Choose a mounted local directory; remote URLs are not accepted.")
            }
        }
    }
    Dialogs.FolderDialog {
        id: indexFolder
        objectName: "storageIndexFolder"
        title: qsTr("Choose indexed evidence directory")
        onAccepted: {
            const path = panel.storageModel.localDirectory(indexFolder.selectedFolder)
            if (path.length > 0) {
                indexPath.text = path
                panel.inspectField(indexPath.text, false)
            } else {
                panel.indexPickerError = qsTr("Choose a mounted local directory; remote URLs are not accepted.")
            }
        }
    }
    GridLayout {
        Layout.fillWidth: true
        columns: panel.compactStorage ? 1 : 2
        columnSpacing: 24
        rowSpacing: 20
        ColumnLayout {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.preferredWidth: 400
            Layout.alignment: Qt.AlignTop
            spacing: 8
            Item {
                id: rawGlyph
                objectName: "storageRawIcon"
                Layout.alignment: Qt.AlignHCenter
                Layout.preferredWidth: 64
                Layout.preferredHeight: 58
                readonly property int previewState: panel.storageModel.rawState
                readonly property color ink: panel.stateColor(previewState)
                activeFocusOnTab: true
                Accessible.role: Accessible.StaticText
                Accessible.name: panel.rawHelp
                HoverHandler { id: rawHover }
                Controls.ToolTip {
                    id: rawHelpTip
                    objectName: "storageRawHelpTip"
                    parent: rawGlyph
                    visible: rawHover.hovered || rawGlyph.activeFocus
                    delay: 350
                    width: Math.min(440, Math.max(160, panel.width - 24))
                    text: panel.rawHelp
                    contentItem: Controls.Label {
                        text: rawHelpTip.text
                        textFormat: Text.PlainText
                        wrapMode: Text.WordWrap
                    }
                }
                Rectangle { anchors.fill: parent; color: "transparent"; border.color: Kirigami.Theme.highlightColor; visible: rawGlyph.activeFocus; radius: 4 }
                Rectangle { x: 14; y: 3; width: 36; height: 51; radius: 4; color: "transparent"; border.width: 3; border.color: rawGlyph.ink }
                Rectangle { x: 21; y: 16; width: 22; height: 3; radius: 1; color: rawGlyph.ink }
                Rectangle { x: 21; y: 26; width: 22; height: 3; radius: 1; color: rawGlyph.ink }
                Rectangle { x: 21; y: 36; width: 16; height: 3; radius: 1; color: rawGlyph.ink }
            }
            Controls.Label {
                text: qsTr("Raw evidence")
                font.weight: Font.DemiBold
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.WordWrap
                Accessible.role: Accessible.Heading
            }
            RowLayout {
                Layout.fillWidth: true
                Controls.TextField {
                    id: rawPath
                    objectName: "storageRawPath"
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    maximumLength: 4095
                    placeholderText: qsTr("Directory path (Enter to check)")
                    Accessible.name: qsTr("Raw evidence directory")
                    enabled: !panel.storageModel.busy
                    onTextChanged: {
                        panel.rawPickerError = ""
                        panel.storageModel.invalidate(true)
                    }
                    onAccepted: panel.inspectField(rawPath.text, true)
                }
                Controls.Button {
                    objectName: "storageBrowseRaw"
                    text: qsTr("Browse…")
                    Accessible.name: qsTr("Browse for raw evidence")
                    Accessible.description: panel.rawHelp
                    enabled: !panel.storageModel.busy
                    onClicked: {
                        panel.rawPickerError = ""
                        if (!panel.storageModel.browseNative(true)) rawFolder.open()
                    }
                }
            }
            Controls.Label {
                visible: text.length > 0
                text: panel.rawPickerError
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: Kirigami.Theme.negativeTextColor
            }
            Controls.Label {
                objectName: "storageRawStateLabel"
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: panel.stateLabel(rawPath.text, panel.storageModel.rawState)
                color: Kirigami.Theme.textColor
                Accessible.name: text
            }
            Controls.Button {
                objectName: "storageInspectRaw"
                text: qsTr("Check again")
                Accessible.name: qsTr("Check raw evidence directory again")
                enabled: !panel.storageModel.busy && rawPath.text.length > 0
                onClicked: panel.inspectField(rawPath.text, true)
            }
            Controls.Label {
                text: panel.storageModel.rawPreview
                visible: text.length > 0
                textFormat: Text.PlainText
                Layout.fillWidth: true
                wrapMode: Text.Wrap
            }
        }
        ColumnLayout {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.preferredWidth: 400
            Layout.alignment: Qt.AlignTop
            spacing: 8
            Item {
                id: indexGlyph
                objectName: "storageIndexIcon"
                Layout.alignment: Qt.AlignHCenter
                Layout.preferredWidth: 64
                Layout.preferredHeight: 58
                readonly property int previewState: panel.storageModel.indexState
                readonly property color ink: panel.stateColor(previewState)
                activeFocusOnTab: true
                Accessible.role: Accessible.StaticText
                Accessible.name: panel.indexHelp
                HoverHandler { id: indexHover }
                Controls.ToolTip {
                    id: indexHelpTip
                    objectName: "storageIndexHelpTip"
                    parent: indexGlyph
                    visible: indexHover.hovered || indexGlyph.activeFocus
                    delay: 350
                    width: Math.min(440, Math.max(160, panel.width - 24))
                    text: panel.indexHelp
                    contentItem: Controls.Label {
                        text: indexHelpTip.text
                        textFormat: Text.PlainText
                        wrapMode: Text.WordWrap
                    }
                }
                Rectangle { anchors.fill: parent; color: "transparent"; border.color: Kirigami.Theme.highlightColor; visible: indexGlyph.activeFocus; radius: 4 }
                Rectangle { x: 9; y: 12; width: 46; height: 38; radius: 7; color: "transparent"; border.width: 3; border.color: indexGlyph.ink }
                Rectangle { x: 9; y: 4; width: 46; height: 17; radius: 8; color: Kirigami.Theme.backgroundColor; border.width: 3; border.color: indexGlyph.ink }
                Rectangle { x: 12; y: 28; width: 40; height: 3; radius: 1; color: indexGlyph.ink }
                Rectangle { x: 12; y: 39; width: 40; height: 3; radius: 1; color: indexGlyph.ink }
            }
            Controls.Label {
                text: qsTr("Indexed evidence (SQLite database)")
                font.weight: Font.DemiBold
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.WordWrap
                Accessible.role: Accessible.Heading
            }
            RowLayout {
                Layout.fillWidth: true
                Controls.TextField {
                    id: indexPath
                    objectName: "storageIndexPath"
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    maximumLength: 4095
                    placeholderText: qsTr("Directory path (Enter to check)")
                    Accessible.name: qsTr("Indexed evidence (SQLite database) directory")
                    enabled: !panel.storageModel.busy
                    onTextChanged: {
                        panel.indexPickerError = ""
                        panel.storageModel.invalidate(false)
                    }
                    onAccepted: panel.inspectField(indexPath.text, false)
                }
                Controls.Button {
                    objectName: "storageBrowseIndex"
                    text: qsTr("Browse…")
                    Accessible.name: qsTr("Browse for indexed evidence (sqlite database)")
                    Accessible.description: panel.indexHelp
                    enabled: !panel.storageModel.busy
                    onClicked: {
                        panel.indexPickerError = ""
                        if (!panel.storageModel.browseNative(false)) indexFolder.open()
                    }
                }
            }
            Controls.Label {
                visible: text.length > 0
                text: panel.indexPickerError
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                color: Kirigami.Theme.negativeTextColor
            }
            Controls.Label {
                objectName: "storageIndexStateLabel"
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: panel.stateLabel(indexPath.text, panel.storageModel.indexState)
                color: Kirigami.Theme.textColor
                Accessible.name: text
            }
            Controls.Button {
                objectName: "storageInspectIndex"
                text: qsTr("Check again")
                Accessible.name: qsTr("Check indexed evidence (sqlite database) directory again")
                enabled: !panel.storageModel.busy && indexPath.text.length > 0
                onClicked: panel.inspectField(indexPath.text, false)
            }
            Controls.Label {
                text: panel.storageModel.indexPreview
                visible: text.length > 0
                textFormat: Text.PlainText
                Layout.fillWidth: true
                wrapMode: Text.Wrap
            }
        }
    }
    Controls.Label {
        text: qsTr("Capacity and permission hints expire after 30 seconds and apply to the desktop UID, not the service UID. Saved directory paths do not expire. Check both directories once before saving; an expired capacity snapshot does not prevent saving an unchanged checked path. Some filesystems synthesize UID, mode and inode information. No disk diagnostics, reserved capacity, mount approval or evidence integrity is asserted.")
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
    }
    Controls.Label {
        objectName: "storageSavedStatus"
        text: panel.storageModel.saveStatus
        visible: text.length > 0
        Layout.fillWidth: true
        textFormat: Text.PlainText
        wrapMode: Text.WordWrap
    }
    Controls.Label {
        visible: panel.storageModel.savedRaw.length > 0
        text: qsTr("Saved raw: %1\nSaved index: %2").arg(panel.storageModel.savedRaw).arg(panel.storageModel.savedIndex)
        Layout.fillWidth: true
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
    }
    Controls.Button {
        objectName: "storageSaveButton"
        text: qsTr("Save storage locations")
        enabled: panel.storageModel.canSave && rawPath.text !== indexPath.text
        onClicked: panel.storageModel.save(rawPath.text, indexPath.text)
    }
    Controls.Button {
        objectName: "storagePrepareButton"
        text: qsTr("Prepare administrator review draft (not submitted)")
        enabled: !panel.storageModel.busy && rawPath.text.length > 0 && indexPath.text.length > 0
        onClicked: panel.storageModel.prepare(rawPath.text, indexPath.text)
    }
    Controls.Label {
        objectName: "storageStatusLabel"
        text: panel.storageModel.status
        textFormat: Text.PlainText
        Layout.fillWidth: true
        wrapMode: Text.Wrap
    }
    TextEdit {
        objectName: "storageDraftText"
        color: Kirigami.Theme.textColor
        selectionColor: "#365a8b"
        selectedTextColor: "#ffffff"
        font.pixelSize: Math.round(14 * panel.textScale)
        activeFocusOnTab: visible
        Accessible.role: Accessible.EditableText
        Accessible.readOnly: true
        visible: panel.storageModel.draft.length > 0
        text: panel.storageModel.draft
        textFormat: TextEdit.PlainText
        readOnly: true
        selectByMouse: true
        Accessible.name: qsTr("Unsubmitted administrator review draft")
        Layout.fillWidth: true
        Layout.preferredHeight: contentHeight + 12
        wrapMode: TextEdit.Wrap
    }
    Controls.Button {
        objectName: "storageClearButton"
        text: qsTr("Reset fields to saved locations")
        onClicked: {
            panel.rawPickerError = ""
            panel.indexPickerError = ""
            rawPath.text = panel.storageModel.savedRaw
            indexPath.text = panel.storageModel.savedIndex
            panel.storageModel.clear()
        }
    }
}
