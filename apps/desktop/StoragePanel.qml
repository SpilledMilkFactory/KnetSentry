// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.spilledmilkfactory.KnetSentry

ColumnLayout {
    id: panel
    required property StoragePreviewModel storageModel
    required property real textScale
    spacing: 8
    readonly property bool compactStorage: width < 1000 * Math.max(1, textScale)
    Controls.Label {
        text: qsTr("Storage locations — desktop preview")
        font.pixelSize: Math.round(18 * panel.textScale)
        font.weight: Font.DemiBold
        Accessible.role: Accessible.Heading
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
    }
    Controls.Label {
        text: qsTr("Active raw/index locations, evidence integrity, manager access and operational storage health are unavailable. Preview is read-only and is not an approval. Mounted ext4, XFS, Btrfs, F2FS, NTFS, FUSE block volumes, FAT, exFAT, NFS and SMB/CIFS are eligible for preview. Browsing or inspecting a network mount may contact its server using existing OS credentials. No dormant automount is deliberately activated. Additional filesystems are not approved evidence stores.")
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
    }
    GridLayout {
        Layout.fillWidth: true
        columns: panel.compactStorage ? 1 : 2
        columnSpacing: 12
        rowSpacing: 8
        Controls.Button {
            objectName: "storageRefreshButton"
            text: qsTr("Refresh visible mounts")
            enabled: !panel.storageModel.busy
            onClicked: panel.storageModel.refresh()
        }
        Controls.ComboBox {
            id: choices
            objectName: "storageChoices"
            Layout.fillWidth: true
            Accessible.name: qsTr("Visible mount or child directory")
            model: panel.storageModel.choices
            enabled: !panel.storageModel.busy && count > 0
            onActivated: function(index) { browsePath.text = choices.textAt(index) }
        }
        Controls.TextField {
            id: browsePath
            objectName: "storageBrowsePath"
            Layout.fillWidth: true
            maximumLength: 4095
            placeholderText: qsTr("Absolute directory to browse")
            Accessible.name: placeholderText
            enabled: !panel.storageModel.busy
        }
        Controls.Button {
            objectName: "storageBrowseButton"
            text: qsTr("Browse immediate child directories")
            enabled: !panel.storageModel.busy && browsePath.text.length > 0
            onClicked: panel.storageModel.browse(browsePath.text)
        }
    }
    GridLayout {
        Layout.fillWidth: true
        columns: panel.compactStorage ? 1 : 2
        Controls.Button {
            text: qsTr("Use browsed path for raw candidate")
            enabled: !panel.storageModel.busy && browsePath.text.length > 0
            onClicked: rawPath.text = browsePath.text
        }
        Controls.Button {
            text: qsTr("Use browsed path for index candidate")
            enabled: !panel.storageModel.busy && browsePath.text.length > 0
            onClicked: indexPath.text = browsePath.text
        }
    }
    GridLayout {
        Layout.fillWidth: true
        columns: panel.compactStorage ? 1 : 2
        columnSpacing: 16
        rowSpacing: 8
        ColumnLayout {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.preferredWidth: 400
            Layout.alignment: Qt.AlignTop
            spacing: 8
            Controls.Label {
                text: qsTr("Raw evidence candidate")
                font.weight: Font.DemiBold
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                Accessible.role: Accessible.Heading
            }
            Controls.TextField {
                id: rawPath
                objectName: "storageRawPath"
                Layout.fillWidth: true
                maximumLength: 4095
                placeholderText: qsTr("Raw evidence directory candidate")
                Accessible.name: placeholderText
                enabled: !panel.storageModel.busy
                onTextChanged: panel.storageModel.invalidate(true)
            }
            Controls.Button {
                objectName: "storageInspectRaw"
                text: qsTr("Inspect raw candidate")
                enabled: !panel.storageModel.busy && rawPath.text.length > 0
                onClicked: panel.storageModel.inspect(rawPath.text, true)
            }
            Controls.Label {
                text: panel.storageModel.rawPreview.length > 0 ? panel.storageModel.rawPreview : qsTr("Raw candidate preview unavailable.")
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
            Controls.Label {
                text: qsTr("Indexed evidence candidate")
                font.weight: Font.DemiBold
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                Accessible.role: Accessible.Heading
            }
            Controls.TextField {
                id: indexPath
                objectName: "storageIndexPath"
                Layout.fillWidth: true
                maximumLength: 4095
                placeholderText: qsTr("Indexed evidence directory candidate")
                Accessible.name: placeholderText
                enabled: !panel.storageModel.busy
                onTextChanged: panel.storageModel.invalidate(false)
            }
            Controls.Button {
                objectName: "storageInspectIndex"
                text: qsTr("Inspect index candidate")
                enabled: !panel.storageModel.busy && indexPath.text.length > 0
                onClicked: panel.storageModel.inspect(indexPath.text, false)
            }
            Controls.Label {
                text: panel.storageModel.indexPreview.length > 0 ? panel.storageModel.indexPreview : qsTr("Index candidate preview unavailable.")
                textFormat: Text.PlainText
                Layout.fillWidth: true
                wrapMode: Text.Wrap
            }
        }
    }
    Controls.Label {
        text: qsTr("Capacity and permission hints expire after 30 seconds and apply to the desktop UID, not the service UID. Some filesystems synthesize UID, mode and inode information. No disk diagnostics, reserved capacity, mount approval or evidence integrity is asserted.")
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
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
        text: qsTr("Clear storage selection and preview")
        onClicked: {
            browsePath.clear()
            rawPath.clear()
            indexPath.clear()
            panel.storageModel.clear()
        }
    }
}
