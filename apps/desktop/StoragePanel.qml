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
    readonly property real iconFramePadding: 6
    readonly property real helpTipWidth: Math.min(440, Math.max(160, panel.width - 24))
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
        text: qsTr("Choose separate writable directories on ext4, XFS, Btrfs, F2FS or NTFS3 (including mounted external drives). Locations are saved automatically. Selecting an icon only changes the displayed fields. In desktop-owned volume mode, Primary reflects the manager’s committed location. Changes to the configured pool restart the owned manager; historical locations must remain configured. If no writer is connected, primary switching is unavailable. Clear an unused field to remove its location. Private NTFS-3G block-backed, FAT32 and exFAT directories are direct storage candidates; the manager verifies the provisioned mount and retains native control metadata separately. These mounts must present private owner-only directory and file modes. Legacy read-only NTFS locations do not yet support evidence writing. NFS/NFS4 and SMB/CIFS (Samba) network storage are deferred and cannot be selected. Existing native containers remain selectable through their mounted native directories. Automounted locations must already be mounted and use a supported writer filesystem.")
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
            Column {
                id: rawPool
                Layout.alignment: Qt.AlignHCenter
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                spacing: 6
                readonly property int tileWidth: Math.max(72, Math.ceil(64 + 26 * panel.textScale))
                readonly property int columnsPerRow: Math.max(1, Math.floor(width / tileWidth))
                readonly property var slotValues: panel.storageModel.rawSlotStates
                readonly property int selectedSlot: panel.storageModel.selectedRawSlot
                readonly property int tileCount: slotValues.length + 1
                Repeater {
                    model: Math.ceil(rawPool.tileCount / rawPool.columnsPerRow)
                    delegate: Row {
                        id: rawRow
                        required property int index
                        anchors.horizontalCenter: rawPool.horizontalCenter
                        readonly property int first: index * rawPool.columnsPerRow
                        Repeater {
                            model: Math.min(rawPool.columnsPerRow, rawPool.tileCount - rawRow.first)
                            delegate: Controls.AbstractButton {
                                id: rawGlyph
                                required property int index
                                readonly property int number: rawRow.first + index
                                readonly property bool addButton: number === rawPool.slotValues.length
                                readonly property bool selected: number === rawPool.selectedSlot
                                readonly property int previewState: addButton ? 0 : Number(rawPool.slotValues[number])
                                readonly property color ink: panel.stateColor(previewState)
                                objectName: addButton ? "storageAddRaw" : number === 0 ? "storageRawIcon" : "storageRawIcon" + number
                                width: rawPool.tileWidth
                                height: Math.max(70, Math.ceil(12 + 24 * panel.textScale))
                                padding: 0
                                property bool tipDismissed: false
                                onHoveredChanged: if (hovered) tipDismissed = false
                                onVisualFocusChanged: if (visualFocus) tipDismissed = false
                                onPressed: tipDismissed = true
                                hoverEnabled: true
                                enabled: !panel.storageModel.busy
                                Accessible.name: addButton ? qsTr("Add raw evidence location") : qsTr("raw evidence location %1").arg(number)
                                Accessible.description: panel.rawHelp
                                onClicked: {
                                    tipDismissed = true
                                    if (panel.storageModel.busy) return
                                    if (addButton) panel.storageModel.addSlot(true)
                                    else panel.storageModel.selectSlot(true, number)
                                    rawPath.text = panel.storageModel.rawPath
                                }
                                background: Item {}
                                contentItem: Item {
                                    Rectangle {
                                        objectName: rawGlyph.number === 0 ? "storageRawSelectionFrame" : ""
                                        anchors.centerIn: parent
                                        width: rawArtwork.width + 2 * panel.iconFramePadding
                                        height: rawArtwork.height + 2 * panel.iconFramePadding
                                        color: "transparent"
                                        border.color: Kirigami.Theme.highlightColor
                                        border.width: rawGlyph.selected || rawGlyph.activeFocus ? 1 : 0
                                        radius: 4
                                    }
                                    Item {
                                        id: rawArtwork
                                        objectName: rawGlyph.number === 0 ? "storageRawArtwork" : ""
                                        visible: !rawGlyph.addButton
                                        anchors.centerIn: parent
                                        width: 40 + Math.ceil(rawNumber.implicitWidth)
                                        height: Math.max(51, Math.ceil(rawNumber.implicitHeight))
                                        Rectangle { x: 0; y: 0; width: 36; height: 51; radius: 4; color: "transparent"; border.width: 3; border.color: rawGlyph.ink }
                                        Rectangle { x: 7; y: 13; width: 22; height: 3; radius: 1; color: rawGlyph.ink }
                                        Rectangle { x: 7; y: 23; width: 22; height: 3; radius: 1; color: rawGlyph.ink }
                                        Rectangle { x: 7; y: 33; width: 16; height: 3; radius: 1; color: rawGlyph.ink }
                                        Controls.Label {
                                            id: rawNumber
                                            anchors.right: parent.right
                                            anchors.bottom: parent.bottom
                                            text: String(rawGlyph.number)
                                            color: rawGlyph.ink
                                            font.pixelSize: Math.round(12 * panel.textScale)
                                        }
                                    }
                                    Controls.Label {
                                        anchors.centerIn: parent
                                        visible: rawGlyph.addButton
                                        text: "+"
                                        color: rawGlyph.enabled && (rawGlyph.hovered || rawGlyph.visualFocus)
                                            ? Kirigami.Theme.highlightColor : Kirigami.Theme.textColor
                                        font.pixelSize: Math.round(28 * panel.textScale)
                                    }
                                }
                                TextMetrics {
                                    id: rawTipMetrics
                                    font: rawHelpTip.font
                                    text: rawHelpTip.text
                                }
                                Controls.ToolTip {
                                    id: rawHelpTip
                                    objectName: rawGlyph.number === 0 ? "storageRawHelpTip" : ""
                                    visible: rawGlyph.enabled && !rawGlyph.pressed && !rawGlyph.tipDismissed
                                        && (rawGlyph.hovered || rawGlyph.visualFocus)
                                    delay: 350
                                    width: rawGlyph.addButton
                                        ? Math.min(panel.helpTipWidth, Math.ceil(rawTipMetrics.advanceWidth) + leftPadding + rightPadding + 4)
                                        : panel.helpTipWidth
                                    text: rawGlyph.addButton ? qsTr("Add another raw evidence location") : panel.rawHelp
                                    contentItem: Controls.Label {
                                        text: rawHelpTip.text
                                        font: rawHelpTip.font
                                        textFormat: Text.PlainText
                                        wrapMode: Text.WordWrap
                                    }
                                }
                            }
                        }
                    }
                }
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
                    Connections {
                        target: panel.storageModel
                        function onChanged(): void {
                            if (rawPath.text !== panel.storageModel.rawPath && !rawPath.activeFocus)
                                rawPath.text = panel.storageModel.rawPath
                        }
                    }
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
            GridLayout {
                columns: panel.compactStorage ? 1 : 2
                Layout.fillWidth: true
                Controls.Label {
                    objectName: "storageRawStateLabel"
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    wrapMode: Text.WordWrap
                    text: panel.stateLabel(rawPath.text, rawPath.text === panel.storageModel.rawPath ? panel.storageModel.rawState : (rawPath.text.length === 0 ? 0 : 1)) + "  •  "
                        + (rawPath.text === panel.storageModel.rawPath && panel.storageModel.rawState === 2 ? panel.storageModel.rawCapacity : qsTr("Free space: unavailable"))
                    textFormat: Text.PlainText
                    color: Kirigami.Theme.textColor
                    Accessible.name: text
                }
                Controls.CheckBox {
                    id: rawPrimary
                    objectName: "storageRawPreferredPrimary"
                    text: panel.storageModel.volumeMode ? qsTr("Primary") : qsTr("Preferred primary")
                    checked: panel.storageModel.selectedRawSlot === panel.storageModel.preferredRawSlot
                    enabled: !panel.storageModel.busy && panel.storageModel.rawState === 2 && !checked && (!panel.storageModel.volumeMode || panel.storageModel.volumeReady)
                    nextCheckState: function() { return rawPrimary.checkState }
                    Accessible.description: panel.storageModel.volumeMode ? qsTr("Request a manager-confirmed storage switch.") : qsTr("Save the preferred primary; does not switch the active writer yet.")
                    onClicked: panel.storageModel.preferSelectedSlot(true)
                }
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
            Column {
                id: indexPool
                Layout.alignment: Qt.AlignHCenter
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                spacing: 6
                readonly property int tileWidth: Math.max(72, Math.ceil(64 + 26 * panel.textScale))
                readonly property int columnsPerRow: Math.max(1, Math.floor(width / tileWidth))
                readonly property var slotValues: panel.storageModel.indexSlotStates
                readonly property int selectedSlot: panel.storageModel.selectedIndexSlot
                readonly property int tileCount: slotValues.length + 1
                Repeater {
                    model: Math.ceil(indexPool.tileCount / indexPool.columnsPerRow)
                    delegate: Row {
                        id: indexRow
                        required property int index
                        anchors.horizontalCenter: indexPool.horizontalCenter
                        readonly property int first: index * indexPool.columnsPerRow
                        Repeater {
                            model: Math.min(indexPool.columnsPerRow, indexPool.tileCount - indexRow.first)
                            delegate: Controls.AbstractButton {
                                id: indexGlyph
                                required property int index
                                readonly property int number: indexRow.first + index
                                readonly property bool addButton: number === indexPool.slotValues.length
                                readonly property bool selected: number === indexPool.selectedSlot
                                readonly property int previewState: addButton ? 0 : Number(indexPool.slotValues[number])
                                readonly property color ink: panel.stateColor(previewState)
                                objectName: addButton ? "storageAddIndex" : number === 0 ? "storageIndexIcon" : "storageIndexIcon" + number
                                width: indexPool.tileWidth
                                height: Math.max(70, Math.ceil(12 + 24 * panel.textScale))
                                padding: 0
                                property bool tipDismissed: false
                                onHoveredChanged: if (hovered) tipDismissed = false
                                onVisualFocusChanged: if (visualFocus) tipDismissed = false
                                onPressed: tipDismissed = true
                                hoverEnabled: true
                                enabled: !panel.storageModel.busy
                                Accessible.name: addButton ? qsTr("Add indexed evidence location") : qsTr("indexed evidence location %1").arg(number)
                                Accessible.description: panel.indexHelp
                                onClicked: {
                                    tipDismissed = true
                                    if (panel.storageModel.busy) return
                                    if (addButton) panel.storageModel.addSlot(false)
                                    else panel.storageModel.selectSlot(false, number)
                                    indexPath.text = panel.storageModel.indexPath
                                }
                                background: Item {}
                                contentItem: Item {
                                    Rectangle {
                                        objectName: indexGlyph.number === 0 ? "storageIndexSelectionFrame" : ""
                                        anchors.centerIn: parent
                                        width: indexArtwork.width + 2 * panel.iconFramePadding
                                        height: indexArtwork.height + 2 * panel.iconFramePadding
                                        color: "transparent"
                                        border.color: Kirigami.Theme.highlightColor
                                        border.width: indexGlyph.selected || indexGlyph.activeFocus ? 1 : 0
                                        radius: 4
                                    }
                                    Item {
                                        id: indexArtwork
                                        objectName: indexGlyph.number === 0 ? "storageIndexArtwork" : ""
                                        visible: !indexGlyph.addButton
                                        anchors.centerIn: parent
                                        width: 50 + Math.ceil(indexNumber.implicitWidth)
                                        height: Math.max(51, Math.ceil(indexNumber.implicitHeight))
                                        Rectangle { x: 0; y: 8; width: 46; height: 43; radius: 7; color: "transparent"; border.width: 3; border.color: indexGlyph.ink }
                                        Rectangle { x: 0; y: 0; width: 46; height: 17; radius: 8; color: Kirigami.Theme.backgroundColor; border.width: 3; border.color: indexGlyph.ink }
                                        Rectangle { x: 3; y: 25; width: 40; height: 3; radius: 1; color: indexGlyph.ink }
                                        Rectangle { x: 3; y: 37; width: 40; height: 3; radius: 1; color: indexGlyph.ink }
                                        Controls.Label {
                                            id: indexNumber
                                            anchors.right: parent.right
                                            anchors.bottom: parent.bottom
                                            text: String(indexGlyph.number)
                                            color: indexGlyph.ink
                                            font.pixelSize: Math.round(12 * panel.textScale)
                                        }
                                    }
                                    Controls.Label {
                                        anchors.centerIn: parent
                                        visible: indexGlyph.addButton
                                        text: "+"
                                        color: indexGlyph.enabled && (indexGlyph.hovered || indexGlyph.visualFocus)
                                            ? Kirigami.Theme.highlightColor : Kirigami.Theme.textColor
                                        font.pixelSize: Math.round(28 * panel.textScale)
                                    }
                                }
                                TextMetrics {
                                    id: indexTipMetrics
                                    font: indexHelpTip.font
                                    text: indexHelpTip.text
                                }
                                Controls.ToolTip {
                                    id: indexHelpTip
                                    objectName: indexGlyph.number === 0 ? "storageIndexHelpTip" : ""
                                    visible: indexGlyph.enabled && !indexGlyph.pressed && !indexGlyph.tipDismissed
                                        && (indexGlyph.hovered || indexGlyph.visualFocus)
                                    delay: 350
                                    width: indexGlyph.addButton
                                        ? Math.min(panel.helpTipWidth, Math.ceil(indexTipMetrics.advanceWidth) + leftPadding + rightPadding + 4)
                                        : panel.helpTipWidth
                                    text: indexGlyph.addButton ? qsTr("Add another indexed evidence location") : panel.indexHelp
                                    contentItem: Controls.Label {
                                        text: indexHelpTip.text
                                        font: indexHelpTip.font
                                        textFormat: Text.PlainText
                                        wrapMode: Text.WordWrap
                                    }
                                }
                            }
                        }
                    }
                }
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
                    Connections {
                        target: panel.storageModel
                        function onChanged(): void {
                            if (indexPath.text !== panel.storageModel.indexPath && !indexPath.activeFocus)
                                indexPath.text = panel.storageModel.indexPath
                        }
                    }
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
            GridLayout {
                columns: panel.compactStorage ? 1 : 2
                Layout.fillWidth: true
                Controls.Label {
                    objectName: "storageIndexStateLabel"
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    wrapMode: Text.WordWrap
                    text: panel.stateLabel(indexPath.text, indexPath.text === panel.storageModel.indexPath ? panel.storageModel.indexState : (indexPath.text.length === 0 ? 0 : 1)) + "  •  "
                        + (indexPath.text === panel.storageModel.indexPath && panel.storageModel.indexState === 2 ? panel.storageModel.indexCapacity : qsTr("Free space: unavailable"))
                    textFormat: Text.PlainText
                    color: Kirigami.Theme.textColor
                    Accessible.name: text
                }
                Controls.CheckBox {
                    id: indexPrimary
                    objectName: "storageIndexPreferredPrimary"
                    text: panel.storageModel.volumeMode ? qsTr("Primary") : qsTr("Preferred primary")
                    checked: panel.storageModel.selectedIndexSlot === panel.storageModel.preferredIndexSlot
                    enabled: !panel.storageModel.busy && panel.storageModel.indexState === 2 && !checked && (!panel.storageModel.volumeMode || panel.storageModel.volumeReady)
                    nextCheckState: function() { return indexPrimary.checkState }
                    Accessible.description: panel.storageModel.volumeMode ? qsTr("Request a manager-confirmed storage switch.") : qsTr("Save the preferred primary; does not switch the active writer yet.")
                    onClicked: panel.storageModel.preferSelectedSlot(false)
                }
            }

        }
    }
    Controls.Label {
        visible: panel.storageModel.volumeMode
        text: qsTr("Evidence retention")
        font.pixelSize: Math.round(18 * panel.textScale)
        font.weight: Font.DemiBold
        Accessible.role: Accessible.Heading
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
    }
    Controls.Label {
        visible: panel.storageModel.volumeMode
        text: qsTr("Automatic reclamation is off by default. Zero disables a trigger. A pressure age is the minimum age eligible for deletion when that evidence drive reaches the free-space threshold. Holds and protected references are never overridden. Deletion is irreversible. Stop the owned manager before changing policy; a committed deletion intent must still finish during recovery.")
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
    }
    GridLayout {
        visible: panel.storageModel.volumeMode
        enabled: panel.storageModel.retentionEditable
        Layout.fillWidth: true
        columns: 2
        Controls.Label { text: qsTr("Raw retention (days)"); Layout.fillWidth: true; wrapMode: Text.WordWrap }
        Controls.SpinBox { id: rawAge; objectName: "retentionRawAge"; from: 0; to: 36500; editable: true; value: panel.storageModel.rawRetentionDays; Accessible.name: qsTr("Raw retention days") }
        Controls.Label { text: qsTr("Indexed retention (days)"); Layout.fillWidth: true; wrapMode: Text.WordWrap }
        Controls.SpinBox { id: indexAge; objectName: "retentionIndexAge"; from: 0; to: 36500; editable: true; value: panel.storageModel.indexRetentionDays; Accessible.name: qsTr("Indexed retention days") }
        Controls.Label { text: qsTr("Raw minimum age under pressure (days)"); Layout.fillWidth: true; wrapMode: Text.WordWrap }
        Controls.SpinBox { id: rawPressure; from: 0; to: 36500; editable: true; value: panel.storageModel.rawPressureDays; Accessible.name: qsTr("Raw pressure age days") }
        Controls.Label { text: qsTr("Indexed minimum age under pressure (days)"); Layout.fillWidth: true; wrapMode: Text.WordWrap }
        Controls.SpinBox { id: indexPressure; from: 0; to: 36500; editable: true; value: panel.storageModel.indexPressureDays; Accessible.name: qsTr("Indexed pressure age days") }
        Controls.Label { text: qsTr("Free-space threshold (%)"); Layout.fillWidth: true; wrapMode: Text.WordWrap }
        Controls.SpinBox { id: freePercent; from: 0; to: 99; editable: true; value: panel.storageModel.retentionFreePercent; Accessible.name: qsTr("Free space pressure percentage") }
        Controls.CheckBox {
            id: confirmRetention
            Layout.columnSpan: 2
            Layout.fillWidth: true
            text: qsTr("I authorize the selected retention policy on the next manager start.")
        }
        Controls.Button {
            objectName: "retentionApply"
            Layout.columnSpan: 2
            enabled: confirmRetention.checked
            text: qsTr("Save retention policy")
            onClicked: {
                panel.storageModel.saveRetentionPolicy(rawAge.value, indexAge.value, rawPressure.value,
                        indexPressure.value, freePercent.value, confirmRetention.checked)
                confirmRetention.checked = false
            }
        }
    }
    Controls.Label {
        visible: panel.storageModel.volumeMode && panel.storageModel.retentionNotice.length > 0
        Layout.fillWidth: true
        text: panel.storageModel.retentionNotice
        wrapMode: Text.WordWrap
        textFormat: Text.PlainText
    }
    Controls.Label {
        text: panel.storageModel.volumeStatus
        visible: text.length > 0
        Layout.fillWidth: true
        textFormat: Text.PlainText
        wrapMode: Text.WordWrap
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
