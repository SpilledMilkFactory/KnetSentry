// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.spilledmilkfactory.KnetSentry

// Separate live local projection and manually authorized stored Dashboard snapshot.
// No additional polling, transport, evidence writes, or record details.
ColumnLayout {
    id: board
    objectName: "socWallboard"
    required property real textScale
    required property LiveLanModel liveLanModel
    required property DashboardModel dashboardModel
    required property ServiceHealthModel healthModel
    readonly property bool wide: width >= 1080 * Math.max(1, textScale)
    readonly property list<int> events: dashboardModel.eventHistogram
    readonly property list<int> activeSeverities: dashboardModel.wallboardActiveSeverities
    readonly property int eventCount: !dashboardModel.busy && events.length === 3
        ? events[0] + events[1] + events[2] : -1
    readonly property int highCritical: activeSeverities.length === 6
        ? activeSeverities[4] + activeSeverities[5] : -1
    readonly property int activeCount: severityChart.total
    readonly property string severityCounts: severityChart.countsText
    readonly property string activityCounts: activityChart.countsText
    readonly property string attentionText: attention.attentionText
    readonly property string snapshotText: snapshotLabel.text
    readonly property alias refreshControl: refreshButton
    readonly property alias clearControl: clearButton
    function focusRefresh(): void {
        if (refreshButton.enabled)
            refreshButton.forceActiveFocus(Qt.TabFocusReason)
        else
            clearButton.forceActiveFocus(Qt.TabFocusReason)
    }
    spacing: 12

    Controls.Label {
        text: qsTr("SOC WALLBOARD")
        font.pixelSize: Math.round(32 * board.textScale)
        font.bold: true
        Layout.fillWidth: true
        color: Kirigami.Theme.textColor
        wrapMode: Text.WordWrap
        Accessible.role: Accessible.Heading
    }
    WallboardAttention {
        id: attention
        Layout.fillWidth: true
        textScale: board.textScale
        highCritical: board.highCritical
        localActive: board.liveLanModel.relationshipsAvailable
        localReview: board.liveLanModel.detectionAttention
    }
    Controls.Label {
        objectName: "live5WallboardLocal"
        visible: board.liveLanModel.sessionEnabled
        Layout.fillWidth: true
        font.pixelSize: Math.round(17 * board.textScale)
        font.bold: board.liveLanModel.detectionAttention
        color: Kirigami.Theme.textColor
        textFormat: Text.PlainText
        wrapMode: Text.WordWrap
        text: board.liveLanModel.summary + "\n" + board.liveLanModel.passiveSummary + "\n" + board.liveLanModel.detectionSummary
    }
    GridLayout {
        Layout.fillWidth: true
        columns: board.wide ? 3 : 1
        columnSpacing: 12
        rowSpacing: 8
        Controls.Button {
            id: refreshButton
            text: qsTr("Refresh stored snapshot")
            enabled: board.dashboardModel.configured && !board.dashboardModel.busy
            Accessible.name: text
            onClicked: board.dashboardModel.refresh()
        }
        Controls.Button {
            id: clearButton
            text: qsTr("Clear stored snapshot")
            Accessible.name: text
            onClicked: board.dashboardModel.clear()
        }
        Controls.Label {
            id: snapshotLabel
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            font.pixelSize: Math.round(16 * board.textScale)
            color: Kirigami.Theme.textColor
            wrapMode: Text.WordWrap
            text: board.dashboardModel.busy ? qsTr("Request in progress — previous counts hidden")
                : board.eventCount < 0 && board.activeCount < 0 ? qsTr("No current snapshot — refresh manually")
                : board.eventCount < 0 || board.activeCount < 0 ? qsTr("Partial stored snapshot — one source unavailable")
                : qsTr("Current stored snapshot — not live")
        }
    }
    GridLayout {
        Layout.fillWidth: true
        columns: board.wide ? 4 : 2
        columnSpacing: 12
        rowSpacing: 8
        SurfaceCard {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.fillHeight: true
            textScale: board.textScale * 1.15
            heading: qsTr("Stored events")
            metric: board.eventCount < 0 ? "—" : String(board.eventCount)
            metricCaption: qsTr("Stored events")
            description: board.eventCount < 0 ? qsTr("Returned event page")
                : qsTr("Returned event page · %1 failed outcomes").arg(board.events[2])
        }
        SurfaceCard {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.fillHeight: true
            textScale: board.textScale * 1.15
            heading: qsTr("Active alerts")
            metric: board.activeCount < 0 ? "—" : String(board.activeCount)
            metricCaption: qsTr("Active alerts")
            description: qsTr("Open + acknowledged on returned alert page")
        }
        SurfaceCard {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.fillHeight: true
            textScale: board.textScale * 1.15
            heading: qsTr("High / critical")
            metric: board.highCritical < 0 ? "—" : String(board.highCritical)
            metricCaption: qsTr("High / critical")
            description: qsTr("Active only, returned alert page")
        }
        SurfaceCard {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.fillHeight: true
            textScale: board.textScale * 1.15
            heading: qsTr("Cached IPv4 addresses")
            metric: board.liveLanModel.cachedNeighborCount < 0 ? qsTr("Unknown") : String(board.liveLanModel.cachedNeighborCount)
            metricCaption: qsTr("Cached IPv4 addresses")
            description: qsTr("Local kernel cache only — verified live inventory unavailable")
        }
    }
    GridLayout {
        Layout.fillWidth: true
        columns: board.wide ? 2 : 1
        columnSpacing: 12
        rowSpacing: 8
        SnapshotBars {
            id: severityChart
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.alignment: Qt.AlignTop
            font.pixelSize: Math.round(17 * board.textScale)
            heading: qsTr("Active stored alerts — severity")
            labels: [qsTr("Unspecified"), qsTr("Informational"), qsTr("Low"), qsTr("Medium"), qsTr("High"), qsTr("Critical")]
            values: board.activeSeverities
            distributionRing: true
            ringDiameter: board.wide ? 176 : 124
            severityPalette: true
        }
        SnapshotBars {
            id: activityChart
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.alignment: Qt.AlignTop
            font.pixelSize: Math.round(17 * board.textScale)
            heading: qsTr("Event receiver age — all outcomes, older to newer")
            labels: [qsTr("3 s or more"), qsTr("2 to <3 s"), qsTr("1 to <2 s"), qsTr("Less than 1 s")]
            values: board.dashboardModel.wallboardActivityCounts
            verticalBars: board.wide
            columnTrackHeight: 128
        }
    }
    GridLayout {
        Layout.fillWidth: true
        columns: board.wide ? 3 : 1
        columnSpacing: 12
        rowSpacing: 8
        SurfaceCard {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.fillHeight: true
            textScale: board.textScale
            heading: qsTr("Management daemon")
            description: board.healthModel.available ? qsTr("Verified health response available — not monitoring coverage")
                : qsTr("Health response unavailable or pending")
        }
        SurfaceCard {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.fillHeight: true
            textScale: board.textScale
            heading: qsTr("Remote telemetry")
            description: board.healthModel.operationalStatus
        }
        SurfaceCard {
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.fillHeight: true
            textScale: board.textScale
            heading: qsTr("Local evidence admission")
            description: board.liveLanModel.sessionEnabled ? board.liveLanModel.evidenceSummary
                : qsTr("Unavailable — directory previews are not operational store health")
        }
    }
    Controls.Label {
        Layout.fillWidth: true
        color: Kirigami.Theme.textColor
        font.pixelSize: Math.round(16 * board.textScale)
        wrapMode: Text.WordWrap
        text: qsTr("At most eight records per store; pages may be incomplete and are not atomic. Counts are not global totals or live rates. Receiver age is relative to the newest event on this page; the oldest bin is open-ended. No automatic evidence refresh of stored pages. Snapshots expire within 30 seconds of request and clear on leaving Dashboard.")
    }
}
