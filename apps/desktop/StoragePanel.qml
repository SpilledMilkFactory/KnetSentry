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
        text: qsTr("Storage locations")
        font.pixelSize: Math.round(18 * panel.textScale)
        font.weight: Font.DemiBold
        Accessible.role: Accessible.Heading
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
    }
    Controls.Label {
        text: qsTr("Choose two separate writable directories on ext4, XFS, Btrfs or F2FS (including mounted external drives). Locations are saved automatically. A running manager restarts to use changed locations. Clear a field to remove its location. NTFS/NTFS3, NTFS-3G (FUSE block volumes), FAT32, exFAT, NFS/NFS4 and SMB/CIFS (Samba) are recognized by filesystem inspection but do not yet support evidence writing. Automounted locations must already be mounted and use a supported writer filesystem.")
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
    }
    readonly property string rawHelp: qsTr("Raw evidence retains original authorized records for processing and investigations. A future packet capture spool can fill a drive quickly. Choose a location with enough capacity.")
    readonly property string indexHelp: qsTr("Indexed evidence is a searchable SQLite database of selected, processed and normalized evidence for review. It can retain more useful records in less space than full raw evidence; SQLite does not automatically compress raw data.")
    property string rawPickerError: ""
    property string indexPickerError: ""
    function stateLabel(path: string, state: int): string {
        if (path.length === 0) return qsTr("No directory selected")
        switch (state) {
        case 1: return qsTr("Checking directory…")
        case 2: return qsTr("Directory selected")
        case 3: return qsTr("Invalid or unavailable directory")
        default: return qsTr("No directory selected")
        }
    }
    function stateColor(state: int): color {
        return state === 2 ? Kirigami.Theme.positiveTextColor
            : state === 3 ? Kirigami.Theme.negativeTextColor : "#808080"
    }
    function inspectField(path: string, rawRole: bool): void {
        if (!panel.storageModel.busy)
            panel.storageModel.inspect(path, rawRole)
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
                panel.inspectField(path, true)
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
                panel.inspectField(path, false)
            } else {
                panel.indexPickerError = qsTr("Choose a mounted local directory; remote URLs are not accepted.")
            }
        }
    }
    GridLayout {
        Layout.fillWidth: true
        columns: panel.compactStorage ? 1 : 3
        columnSpacing: 16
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
                readonly property int previewState: rawPath.text === panel.storageModel.rawPath ? panel.storageModel.rawState : (rawPath.text.length === 0 ? 0 : 1)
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
                    placeholderText: qsTr("Directory path")
                    Accessible.name: qsTr("Raw evidence directory")
                    enabled: !panel.storageModel.busy
                    text: panel.storageModel.rawPath
                    onTextEdited: if (rawPath.text.length === 0) panel.inspectField(rawPath.text, true)
                    onEditingFinished: {
                        panel.rawPickerError = ""
                        panel.inspectField(rawPath.text, true)
                    }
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
                text: panel.stateLabel(rawPath.text, rawGlyph.previewState) + "  •  "
                    + (rawGlyph.previewState === 2 ? panel.storageModel.rawCapacity : qsTr("Free space: unavailable"))
                textFormat: Text.PlainText
                color: Kirigami.Theme.textColor
                Accessible.name: text
            }

        }
        Item {
            objectName: "storageRoleSeparator"
            Layout.fillHeight: !panel.compactStorage
            Layout.fillWidth: panel.compactStorage
            Layout.preferredWidth: panel.compactStorage ? 0 : 1
            Layout.preferredHeight: panel.compactStorage ? 1 : 0
            Accessible.ignored: true
            Rectangle {
                anchors.fill: parent
                color: Qt.rgba(Kirigami.Theme.textColor.r, Kirigami.Theme.textColor.g,
                               Kirigami.Theme.textColor.b, 0.28)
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
                readonly property int previewState: indexPath.text === panel.storageModel.indexPath ? panel.storageModel.indexState : (indexPath.text.length === 0 ? 0 : 1)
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
                    placeholderText: qsTr("Directory path")
                    Accessible.name: qsTr("Indexed evidence (SQLite database) directory")
                    enabled: !panel.storageModel.busy
                    text: panel.storageModel.indexPath
                    onTextEdited: if (indexPath.text.length === 0) panel.inspectField(indexPath.text, false)
                    onEditingFinished: {
                        panel.indexPickerError = ""
                        panel.inspectField(indexPath.text, false)
                    }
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
                text: panel.stateLabel(indexPath.text, indexGlyph.previewState) + "  •  "
                    + (indexGlyph.previewState === 2 ? panel.storageModel.indexCapacity : qsTr("Free space: unavailable"))
                textFormat: Text.PlainText
                color: Kirigami.Theme.textColor
                Accessible.name: text
            }

        }
    }
    Controls.Label {
        text: panel.storageModel.saveStatus.length > 0 ? panel.storageModel.saveStatus : panel.storageModel.status
        visible: text.length > 0
        Layout.fillWidth: true
        textFormat: Text.PlainText
        wrapMode: Text.WordWrap
        color: Kirigami.Theme.negativeTextColor
    }
}
