// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami

Controls.Control {
    id: chart
    required property string heading
    required property list<string> labels
    property bool verticalBars: false
    property bool distributionRing: false
    property bool severityPalette: false
    property bool outcomePalette: false
    Kirigami.Theme.colorSet: Kirigami.Theme.View
    Kirigami.Theme.inherit: false
    padding: 10
    implicitWidth: chartContent.implicitWidth + leftPadding + rightPadding
    implicitHeight: chartContent.implicitHeight + topPadding + bottomPadding
    function barColor(index: int): color {
        if (severityPalette) {
            switch (index) {
            case 0: return "#8797ae"
            case 1: return "#5599cc"
            case 2: return "#53a789"
            case 3: return "#c5a144"
            case 4: return "#df8b42"
            case 5: return "#d55568"
            }
        }
        if (outcomePalette) {
            switch (index) {
            case 0: return "#8797ae"
            case 1: return "#53a789"
            case 2: return "#d55568"
            }
        }
        return Kirigami.Theme.highlightColor
    }
    background: Rectangle {
        radius: 6
        color: Kirigami.Theme.backgroundColor
        border.color: Qt.rgba(Kirigami.Theme.textColor.r, Kirigami.Theme.textColor.g, Kirigami.Theme.textColor.b, 0.20)
    }
    required property list<int> values
    readonly property bool available: labels.length > 0 && values.length === labels.length
    // Serialize the sequence without a JavaScript numeric indexing loop.
    // Qt's AOT generator otherwise introduces double/qsizetype conversions.
    readonly property string countsText: chart.available ? chart.values.join(",") : ""
    // Explicit fixed-size access avoids generated floating-point sequence indices.
    readonly property int first: available ? values[0] : 0
    readonly property int second: available && labels.length >= 2 ? values[1] : 0
    readonly property int third: available && labels.length >= 3 ? values[2] : 0
    readonly property int fourth: available && labels.length >= 4 ? values[3] : 0
    readonly property int fifth: available && labels.length >= 5 ? values[4] : 0
    readonly property int sixth: available && labels.length >= 6 ? values[5] : 0
    readonly property int total: available ? first + second + third + fourth + fifth + sixth : -1
    readonly property color ringTrackColor: Qt.rgba(Kirigami.Theme.textColor.r, Kirigami.Theme.textColor.g, Kirigami.Theme.textColor.b, 0.22)
    contentItem: ColumnLayout {
        id: chartContent
        spacing: 6
        Controls.Label {
            color: Kirigami.Theme.textColor
            Layout.fillWidth: true
            text: chart.heading
            font.bold: true
            wrapMode: Text.WordWrap
            Accessible.role: Accessible.Heading
        }
        Controls.Label {
            color: Kirigami.Theme.textColor
            Layout.fillWidth: true
            visible: !chart.available
            text: qsTr("Unavailable — no authorized current snapshot.")
            wrapMode: Text.WordWrap
        }
        GridLayout {
            visible: chart.available && !chart.verticalBars
            Layout.fillWidth: true
            columns: chart.distributionRing && chart.width >= 470 ? 2 : 1
            columnSpacing: 12
            rowSpacing: 8
            Item {
                visible: chart.distributionRing
                Layout.preferredWidth: 124
                Layout.preferredHeight: 124
                Layout.alignment: Qt.AlignHCenter | Qt.AlignVCenter
                Canvas {
                    id: ring
                    anchors.fill: parent
                    Accessible.ignored: true
                    // A single static proportional composition; no interpolation or fake time series.
                    function drawSlice(painter: var, offset: int, count: int, index: int): void {
                        if (count <= 0 || chart.total <= 0)
                            return
                        const start = -Math.PI / 2 + 2 * Math.PI * offset / chart.total
                        const finish = -Math.PI / 2 + 2 * Math.PI * (offset + count) / chart.total
                        painter.beginPath()
                        painter.strokeStyle = chart.barColor(index)
                        painter.arc(ring.width / 2, ring.height / 2, Math.min(ring.width, ring.height) / 2 - 11, start, finish, false)
                        painter.stroke()
                    }
                    onPaint: {
                        const ctx = ring.getContext("2d")
                        ctx.clearRect(0, 0, ring.width, ring.height)
                        ctx.lineWidth = 17
                        ctx.beginPath()
                        ctx.strokeStyle = chart.ringTrackColor
                        ctx.arc(ring.width / 2, ring.height / 2, Math.min(ring.width, ring.height) / 2 - 11, 0, 2 * Math.PI, false)
                        ctx.stroke()
                        if (chart.total > 0) {
                            ring.drawSlice(ctx, 0, chart.first, 0)
                            ring.drawSlice(ctx, chart.first, chart.second, 1)
                            ring.drawSlice(ctx, chart.first + chart.second, chart.third, 2)
                            ring.drawSlice(ctx, chart.first + chart.second + chart.third, chart.fourth, 3)
                            ring.drawSlice(ctx, chart.first + chart.second + chart.third + chart.fourth, chart.fifth, 4)
                            ring.drawSlice(ctx, chart.first + chart.second + chart.third + chart.fourth + chart.fifth, chart.sixth, 5)
                        }
                    }
                    onVisibleChanged: if (ring.visible) ring.requestPaint()
                    onAvailableChanged: if (ring.available) ring.requestPaint()
                    Connections {
                        target: chart
                        function onCountsTextChanged() { ring.requestPaint() }
                        function onRingTrackColorChanged() { ring.requestPaint() }
                    }
                }
                Controls.Label {
                    anchors.centerIn: parent
                    text: String(chart.total)
                    color: Kirigami.Theme.textColor
                    font.pixelSize: Math.max(24, Math.round(chart.font.pixelSize * 1.8))
                    font.bold: true
                    Accessible.name: qsTr("%1 records in this distribution").arg(chart.total)
                }
            }
            ColumnLayout {
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                spacing: 5
                Repeater {
                    model: chart.available && !chart.verticalBars ? chart.labels.length : 0
                    delegate: RowLayout {
                        id: barRow
                        required property int index
                        readonly property int count: index < chart.values.length ? chart.values[index] : 0
                        Layout.fillWidth: true
                        Rectangle {
                            Layout.preferredWidth: 9
                            Layout.preferredHeight: 9
                            radius: 2
                            color: chart.barColor(barRow.index)
                            border.color: Kirigami.Theme.textColor
                            border.width: 1
                            Accessible.ignored: true
                        }
                        Controls.Label {
                            color: Kirigami.Theme.textColor
                            Layout.fillWidth: true
                            Layout.minimumWidth: 0
                            Layout.preferredWidth: 150
                            text: barRow.index < chart.labels.length ? chart.labels[barRow.index] : ""
                            wrapMode: Text.WordWrap
                        }
                        Rectangle {
                            id: track
                            Layout.fillWidth: true
                            Layout.preferredWidth: 180
                            Layout.minimumWidth: 20
                            Layout.preferredHeight: 12
                            radius: 3
                            color: Kirigami.Theme.backgroundColor
                            border.color: Qt.rgba(Kirigami.Theme.textColor.r, Kirigami.Theme.textColor.g, Kirigami.Theme.textColor.b, 0.35)
                            Accessible.ignored: true
                            Rectangle {
                                anchors.left: parent.left
                                anchors.verticalCenter: parent.verticalCenter
                                height: Math.max(0, track.height - 4)
                                width: Math.max(0, track.width - 2) * Math.min(8, Math.max(0, barRow.count)) / 8
                                radius: 2
                                color: chart.barColor(barRow.index)
                                border.color: Kirigami.Theme.textColor
                                border.width: width > 0 ? 1 : 0
                            }
                        }
                        Controls.Label {
                            color: Kirigami.Theme.textColor
                            text: String(barRow.count)
                            Accessible.name: qsTr("%1: %2 records").arg(barRow.index < chart.labels.length ? chart.labels[barRow.index] : "").arg(barRow.count)
                        }
                    }
                }
            }
        }
        RowLayout {
            visible: chart.available && chart.verticalBars
            Layout.fillWidth: true
            spacing: 8
            Repeater {
                model: chart.available && chart.verticalBars ? chart.labels.length : 0
                delegate: ColumnLayout {
                    id: columnBar
                    required property int index
                    readonly property int count: index < chart.values.length ? chart.values[index] : 0
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.alignment: Qt.AlignTop
                    spacing: 4
                    Controls.Label {
                        color: Kirigami.Theme.textColor
                        Layout.fillWidth: true
                        horizontalAlignment: Text.AlignHCenter
                        text: String(columnBar.count)
                        Accessible.name: qsTr("%1: %2 records").arg(columnBar.index < chart.labels.length ? chart.labels[columnBar.index] : "").arg(columnBar.count)
                    }
                    Rectangle {
                        id: columnTrack
                        Layout.fillWidth: true
                        Layout.preferredHeight: 68
                        radius: 3
                        color: Kirigami.Theme.backgroundColor
                        border.color: Qt.rgba(Kirigami.Theme.textColor.r, Kirigami.Theme.textColor.g, Kirigami.Theme.textColor.b, 0.35)
                        Accessible.ignored: true
                        Rectangle {
                            anchors.bottom: parent.bottom
                            anchors.horizontalCenter: parent.horizontalCenter
                            anchors.bottomMargin: 2
                            width: Math.max(0, columnTrack.width - 4)
                            height: Math.max(0, columnTrack.height - 4) * Math.min(8, Math.max(0, columnBar.count)) / 8
                            radius: 2
                            color: chart.barColor(columnBar.index)
                            border.color: Kirigami.Theme.textColor
                            border.width: height > 0 ? 1 : 0
                        }
                    }
                    Controls.Label {
                        color: Kirigami.Theme.textColor
                        Layout.fillWidth: true
                        horizontalAlignment: Text.AlignHCenter
                        text: columnBar.index < chart.labels.length ? chart.labels[columnBar.index] : ""
                        wrapMode: Text.WordWrap
                    }
                }
            }
        }
    }
}
