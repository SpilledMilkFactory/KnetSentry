// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts

// Separate stored alert severity and local review attention; no safety verdict.
Rectangle {
    id: attention
    required property real textScale
    required property int highCritical
    property bool localActive: false
    property bool localReview: false
    readonly property string attentionText: attentionLabel.text
    implicitHeight: attentionContent.implicitHeight + 24
    radius: 8
    // Never green: an empty or unavailable page is not a security verdict.
    color: attention.highCritical > 0 || (attention.localActive && attention.localReview) ? "#991b2b" : "#65400c"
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
                : attention.localActive && attention.localReview ? qsTr("REVIEW REQUIRED — CURRENT LOCAL FINDING")
                : attention.highCritical === 0 ? qsTr("NO HIGH / CRITICAL ACTIVE ALERTS ON RETURNED PAGE")
                : qsTr("ALERT ATTENTION UNKNOWN — NO CURRENT ALERT SNAPSHOT")
            Accessible.role: Accessible.Heading
        }
        Controls.Label {
            Layout.fillWidth: true
            font.pixelSize: Math.round(18 * attention.textScale)
            color: "#ffffff"
            wrapMode: Text.WordWrap
            text: attention.localActive
                ? (attention.localReview ? qsTr("REVIEW REQUIRED · Partial local observations · Not a verified incident · Security posture unknown")
                    : qsTr("PARTIAL LOCAL OBSERVATIONS · Security posture unknown · Complete monitoring unavailable"))
                : qsTr("MONITORING UNAVAILABLE · Security posture unknown · Stored evidence only, not live coverage")
        }
    }
}
