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
    required property NetworkIntelligenceModel intelligence
    required property real textScale
    required property bool compact
    spacing: tokens.spaceS
    DesignTokens { id: tokens; textScale: panel.textScale }
    Controls.Label {
        text: qsTr("Observed network intelligence")
        font.pixelSize: tokens.sectionSize
        font.weight: Font.DemiBold
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        Accessible.role: Accessible.Heading
    }
    Controls.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        textFormat: Text.PlainText
        text: panel.intelligence.summary
        font.pixelSize: tokens.bodySize
    }
    GridLayout {
        Layout.fillWidth: true
        columns: panel.width >= 640 * panel.textScale ? 3 : 1
        Controls.Button {
            text: qsTr("Refresh indexed evidence")
            enabled: panel.intelligence.configured && !panel.intelligence.busy
            onClicked: panel.intelligence.refresh()
        }
        Controls.Button {
            text: qsTr("Refresh capture/discovery counts")
            enabled: panel.intelligence.configured
            onClicked: panel.intelligence.refreshCoverage()
        }
        Controls.CheckBox {
            text: qsTr("Refresh every 15 s")
            checked: panel.intelligence.automatic
            enabled: panel.intelligence.configured
            onClicked: panel.intelligence.setAutomatic(checked)
        }
    }
    Controls.Label {
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        textFormat: Text.PlainText
        text: panel.intelligence.coverage
        font.pixelSize: tokens.bodySize
    }
    ColumnLayout {
        visible: !panel.compact
        Layout.fillWidth: true
        spacing: tokens.spaceS
        Controls.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: qsTr("Address entries are scoped to an observation interface, IP prefix and VLAN provenance. A target mention is not proof of reachability. Authenticated enrollment remains separate.")
        }
        GridLayout {
            Layout.fillWidth: true
            columns: panel.width >= 600 * panel.textScale ? 2 : 1
            Controls.ComboBox {
                id: kindPicker
                Layout.fillWidth: true
                model: [qsTr("All network records"), qsTr("Traffic only"), qsTr("Discovery only"), qsTr("Address resolution")]
                currentIndex: panel.intelligence.recordKind
                Accessible.name: qsTr("Indexed record class")
                enabled: !panel.intelligence.busy
            }
            Controls.TextField {
                id: exactAddress
                Layout.fillWidth: true
                maximumLength: 45
                placeholderText: qsTr("Exact IPv4 or canonical IPv6 (optional)")
                Accessible.name: placeholderText
                text: panel.intelligence.address
                enabled: !panel.intelligence.busy
            }
            Controls.Button {
                Layout.fillWidth: true
                text: qsTr("Apply historical filters")
                enabled: panel.intelligence.configured && !panel.intelligence.busy
                onClicked: panel.intelligence.setQuery(kindPicker.currentIndex, exactAddress.text)
            }
            Controls.Button {
                Layout.fillWidth: true
                text: qsTr("Older indexed records")
                enabled: panel.intelligence.olderAvailable && !panel.intelligence.busy
                onClicked: panel.intelligence.older()
            }
        }
        Controls.TextField {
            Layout.fillWidth: true
            placeholderText: qsTr("Filter sample by address or segment")
            Accessible.name: placeholderText
            maximumLength: 128
            text: panel.intelligence.filter
            onTextEdited: panel.intelligence.setFilter(text)
        }
        Controls.ComboBox {
            id: assetPicker
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Accessible.name: qsTr("Select observed address")
            model: panel.intelligence.assets
            currentIndex: panel.intelligence.selected
            enabled: count > 0
            onActivated: function(index) { panel.intelligence.select(index) }
        }
        SurfaceCard {
            Layout.fillWidth: true
            textScale: panel.textScale
            heading: qsTr("Selected address · observed connections")
            description: assetPicker.currentIndex >= 0 ? assetPicker.currentText : qsTr("No current selected address.")
            iconName: "network-workgroup"
        }
        Controls.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            visible: panel.intelligence.peers.length === 0
            text: qsTr("No observed communication links for this selection in the returned sample.")
        }
        Controls.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            visible: panel.intelligence.peers.length > 0
            text: qsTr("Solid link = observed packet metadata. Arrows show direction relative to the selected address, not a physical network path.")
        }
        RowLayout {
            visible: panel.intelligence.peers.length > 0
            Layout.fillWidth: true
            spacing: tokens.spaceS
            SurfaceCard {
                Layout.preferredWidth: Math.round(145 * panel.textScale)
                Layout.alignment: Qt.AlignVCenter
                textScale: panel.textScale
                heading: qsTr("Selected node")
                description: panel.intelligence.selectedAddress
                iconName: "network-workgroup"
            }
            Rectangle {
                Layout.preferredWidth: tokens.spaceM
                Layout.preferredHeight: 2
                color: Kirigami.Theme.textColor
                Accessible.ignored: true
            }
            Rectangle {
                Layout.preferredWidth: 2
                Layout.fillHeight: true
                Layout.topMargin: tokens.spaceM
                Layout.bottomMargin: tokens.spaceM
                color: Kirigami.Theme.textColor
                Accessible.ignored: true
            }
            ColumnLayout {
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                Repeater {
                    model: panel.intelligence.peers
                    delegate: RowLayout {
                        id: peerRow
                        required property int index
                        required property string modelData
                        Layout.fillWidth: true
                        Rectangle {
                            Layout.preferredWidth: tokens.spaceM
                            Layout.preferredHeight: 2
                            color: Kirigami.Theme.textColor
                            Accessible.ignored: true
                        }
                        ColumnLayout {
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            Controls.Label {
                                Layout.fillWidth: true
                                wrapMode: Text.WordWrap
                                textFormat: Text.PlainText
                                text: peerRow.index < panel.intelligence.peerLinks.length ? panel.intelligence.peerLinks[peerRow.index] : ""
                            }
                            Controls.Button {
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                icon.name: "network-wired"
                                text: peerRow.modelData
                                Accessible.name: text
                                onClicked: panel.intelligence.selectPeer(peerRow.index)
                            }
                        }
                    }
                }
            }
        }
        SnapshotBars {
            Layout.fillWidth: true
            heading: qsTr("Selected address — latest six observed minute buckets (IP bytes; gaps omitted)")
            labels: panel.intelligence.minuteLabels
            values: panel.intelligence.minuteBytes
            visible: panel.intelligence.minuteBytes.length > 0
        }
        Controls.Button {
            Layout.fillWidth: true
            text: qsTr("Query indexed history of selected address (all scopes)")
            enabled: panel.intelligence.selectedAddress.length > 0 && !panel.intelligence.busy
            onClicked: panel.intelligence.setQuery(0, panel.intelligence.selectedAddress)
        }
        Controls.Label {
            Layout.fillWidth: true
            text: panel.intelligence.detail
            textFormat: Text.PlainText
            wrapMode: Text.WordWrap
            font.pixelSize: tokens.bodySize
        }
    }
}
