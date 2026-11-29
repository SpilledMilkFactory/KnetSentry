// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

// Theme-aware informational card; never implies availability or live readings.
Rectangle {
    id: card
    property real textScale: 1.0
    DesignTokens { id: tokens; textScale: card.textScale }
    property string heading: ""
    property string description: ""
    property string metric: ""
    property string metricCaption: ""
    property string iconName: "dialog-information"
    readonly property bool metricCard: metric.length > 0
    readonly property int contentInset: tokens.panelInset
    readonly property int metricPixelSize: metricLabel.font.pixelSize
    implicitHeight: cardContents.implicitHeight + contentInset * 2
    radius: tokens.radiusM
    Kirigami.Theme.colorSet: Kirigami.Theme.View
    Kirigami.Theme.inherit: false
    color: Kirigami.Theme.backgroundColor
    border.width: 1
    border.color: Qt.rgba(Kirigami.Theme.textColor.r,
                          Kirigami.Theme.textColor.g,
                          Kirigami.Theme.textColor.b, 0.24)

    ColumnLayout {
        id: cardContents
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: card.contentInset
        spacing: tokens.spaceXs
        RowLayout {
            spacing: tokens.spaceXs
            Kirigami.Icon {
                source: card.iconName
                Layout.preferredWidth: 18
                Layout.preferredHeight: 18
                Accessible.ignored: true
            }
            Controls.Label {
                text: card.heading
                textFormat: Text.PlainText
                color: Kirigami.Theme.textColor
                font.pixelSize: tokens.bodySize
                font.weight: Font.DemiBold
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }
        }
        Rectangle {
            visible: card.metricCard
            Layout.fillWidth: true
            Layout.preferredHeight: 1
            color: Qt.rgba(Kirigami.Theme.textColor.r,
                           Kirigami.Theme.textColor.g,
                           Kirigami.Theme.textColor.b, 0.20)
            Accessible.ignored: true
        }
        Controls.Label {
            id: metricLabel
            visible: card.metricCard
            text: card.metric
            textFormat: Text.PlainText
            font.pixelSize: tokens.metricSize
            wrapMode: Text.WrapAnywhere
            font.weight: Font.DemiBold
            color: Kirigami.Theme.textColor
            Layout.fillWidth: true
            Accessible.name: card.metricCaption + ": " + text
        }
        Controls.Label {
            text: card.description
            textFormat: Text.PlainText
            color: Kirigami.Theme.textColor
            font.pixelSize: tokens.bodySize
            wrapMode: Text.WordWrap
            Layout.fillWidth: true
        }
    }
}
