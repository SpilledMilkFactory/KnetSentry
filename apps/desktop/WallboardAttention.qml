// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts

// Static semantic attention: never substitute stored counts for monitoring.
Rectangle {
    id: attention
    required property real textScale
    required property int highCritical
    readonly property string attentionText: attentionLabel.text
    implicitHeight: attentionContent.implicitHeight + 24
    radius: 8
    // Never green: an empty or unavailable page is not a security verdict.
    color: attention.highCritical > 0 ? "#991b2b" : "#65400c"
    ColumnLayout {
        id: attentionContent
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.top: parent.top
        anchors.margins: 12
        Controls.Label {
            id: attentionLabel
            Layout.fillWidth: true
            font.pixelSize: Math.round(28 * attention.textScale)
            font.bold: true
            color: "#ffffff"
            wrapMode: Text.WordWrap
            textFormat: Text.PlainText
            text: attention.highCritical > 0 ? qsTr("ATTENTION — %1 HIGH / CRITICAL ACTIVE STORED ALERTS").arg(attention.highCritical)
                : attention.highCritical === 0 ? qsTr("NO HIGH / CRITICAL ACTIVE ALERTS ON RETURNED PAGE")
                : qsTr("ALERT ATTENTION UNKNOWN — NO CURRENT ALERT SNAPSHOT")
            Accessible.role: Accessible.Heading
        }
        Controls.Label {
            Layout.fillWidth: true
            font.pixelSize: Math.round(18 * attention.textScale)
            color: "#ffffff"
            wrapMode: Text.WordWrap
            text: qsTr("MONITORING UNAVAILABLE · Security posture unknown · Stored evidence only, not live coverage")
        }
    }
}
