// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.spilledmilkfactory.KnetSentry

// Presentation-only visual language; stored event summaries require an explicitly enabled manager.
Kirigami.Page {
    id: page
    objectName: "knetSentrySectionPage"
    required property string sectionId
    required property real textScale
    required property int textScalePercent
    signal textScaleRequested(int percent)
    required property bool reduceMotion
    signal reduceMotionRequested(bool reduced)
    signal localLanRequested()
    readonly property alias localLanControl: localLanButton
    readonly property alias reduceMotionControl: motionToggle
    readonly property NetworkRelationships relationshipPanel: relationshipLoader.item as NetworkRelationships
    readonly property alias keyboardContent: scroller
    readonly property alias eventKeyboardList: eventList
    readonly property alias alertKeyboardList: alertList
    readonly property alias alertPageIndicator: alertPageIndicator
    readonly property alias notificationToggle: notificationToggle
    readonly property alias attentionToggle: attentionToggle
    readonly property alias clearHistoryControl: clearHistoryButton
    readonly property string notificationHistoryText: historyLabel.text
    readonly property alias timelineKeyboardList: timelineList
    readonly property alias textScaleControl: scaleControl
    font.pixelSize: Math.round(14 * textScale)

    // Keep the system palette when readable. A fully opaque matched
    // surface and a black/white fallback protect text from poor theme pairs.
    function linearChannel(channel: real): real {
        return channel <= 0.04045 ? channel / 12.92 : Math.pow((channel + 0.055) / 1.055, 2.4)
    }
    function luminance(value: color): real {
        return 0.2126 * linearChannel(value.r) + 0.7152 * linearChannel(value.g) + 0.0722 * linearChannel(value.b)
    }
    function readableRecordText(preferred: color, surface: color): color {
        const backgroundLight = luminance(surface)
        const textLight = luminance(preferred)
        const ratio = (Math.max(backgroundLight, textLight) + 0.05) / (Math.min(backgroundLight, textLight) + 0.05)
        if (preferred.a === 1 && ratio >= 4.5)
            return preferred
        return backgroundLight >= 0.179 ? Qt.rgba(0, 0, 0, 1) : Qt.rgba(1, 1, 1, 1)
    }
    function opaqueRecordSurface(preferred: color): color {
        return Qt.rgba(preferred.r, preferred.g, preferred.b, 1)
    }

    function focusPrimary(): void {
        if (page.wallboardActive && page.wallboard) {
            page.wallboard.focusRefresh()
            return
        }
        scroller.forceActiveFocus(Qt.TabFocusReason)
    }

    // Only scroll for focus inside this page's content, never for popup or
    // toolbar focus. Map coordinates rather than assuming immediate parents.
    function revealKeyboardFocus(item: Item): void {
        let ancestor = item
        while (ancestor && ancestor !== content)
            ancestor = ancestor.parent
        if (!ancestor || item === content)
            return
        const position = item.mapToItem(scroller.contentItem, 0, 0)
        const top = position.y
        const bottom = top + item.height
        if (top < scroller.contentY)
            scroller.contentY = Math.max(0, top - tokens.spaceS)
        else if (bottom > scroller.contentY + scroller.height)
            scroller.contentY = Math.min(Math.max(0, scroller.contentHeight - scroller.height),
                                         Math.max(0, Math.min(top, bottom - scroller.height + tokens.spaceS)))
    }

    required property SearchViews searchViews
    signal searchDestinationRequested(string destination)
    readonly property alias eventPresetControl: eventPreset
    readonly property alias eventSaveControl: saveEventsView
    readonly property alias eventRestoreControl: restoreEventsView
    readonly property alias eventForgetControl: forgetEventsView
    readonly property alias eventSourceControl: eventSource
    readonly property alias eventCollectorControl: eventMode
    readonly property alias eventOutcomeControl: eventOutcome
    readonly property alias eventOrderControl: eventOrder
    readonly property alias alertPresetControl: alertPreset
    readonly property alias alertSaveControl: saveAlertsView
    readonly property alias alertRestoreControl: restoreAlertsView
    readonly property alias alertForgetControl: forgetAlertsView
    readonly property alias alertSeverityControl: alertSeverity
    readonly property alias searchEventsRoute: openEventsView
    readonly property alias searchAlertsRoute: openAlertsView
    readonly property alias searchTimelineRoute: openTimelineView

    function setEventFilters(collector: int, outcome: int, descending: bool): void {
        page.eventModel.clear()
        eventSource.text = ""
        eventAddress.text = ""
        eventNetworkKind.currentIndex = 0
        eventMode.currentIndex = collector
        eventOutcome.currentIndex = outcome
        eventOrder.currentIndex = descending ? 1 : 0
    }

    function setAlertFilter(severity: int): void {
        page.alertModel.clear()
        alertSeverity.currentIndex = severity
    }
    required property StoragePreviewModel storageModel
    required property TimelineModel timelineModel
    readonly property alias timelineRefreshButton: timelineRefresh
    readonly property alias timelineEventsOnlyButton: timelineEventsOnly
    readonly property int timelineCount: timelineList.count
    readonly property string timelineDetail: timelineDetailLabel.text
    readonly property string timelineEvidence: timelineEvidenceLabel.text
    required property WorkspaceModel workspaceModel
    readonly property alias workspaceEvidenceButton: evidencePreset
    readonly property alias workspaceSaveButton: saveWorkspace
    readonly property alias workspaceResizeControl: workspaceRatio
    readonly property bool workspaceHealthVisible: healthPanel.visible
    readonly property bool dashboardOverviewVisible: workspaceGrid.visible
    readonly property bool dashboardWorkspaceVisible: workspaceControls.visible
    readonly property int dashboardTabIndex: dashboardTabs.currentIndex
    onDashboardTabIndexChanged: {
        if (page.sectionId === "dashboard" && page.dashboardTabIndex !== 0 && page.networkIntelligenceModel)
            page.networkIntelligenceModel.clear()
    }
    readonly property alias dashboardOverviewTab: overviewTab
    readonly property alias dashboardHealthTab: healthTab
    readonly property alias dashboardTelemetryTab: telemetryTab
    readonly property alias dashboardWorkspaceTab: customizationTab
    readonly property alias dashboardWallboardTab: wallboardTab
    readonly property bool wallboardActive: sectionId === "dashboard" && dashboardTabIndex === 4
    readonly property Wallboard wallboard: wallboardLoader.item as Wallboard
    readonly property bool wallboardVisible: wallboardLoader.visible && wallboard !== null && wallboard.visible
    readonly property int dashboardSeverityTotal: severityChart.total
    readonly property int dashboardOutcomeTotal: eventHistogram.total
    readonly property bool workspaceChartsVisible: chartPanel.visible
    readonly property int workspaceColumns: workspaceGrid.columns
    readonly property real workspaceOverviewWidth: overviewPanel.width
    readonly property real workspaceChartWidth: chartPanel.width
    required property LiveLanModel liveLanModel
    required property DashboardModel dashboardModel
    readonly property list<int> eventSnapshotCounts: dashboardModel.eventHistogram
    readonly property int storedPageEventCount: !dashboardModel.busy && eventSnapshotCounts.length === 3
        ? eventSnapshotCounts[0] + eventSnapshotCounts[1] + eventSnapshotCounts[2] : -1
    required property ServiceHealthModel healthModel
    readonly property string dashboardEvents: dashboardEventCard.description
    readonly property string dashboardAlerts: dashboardAlertCard.description
    readonly property string dashboardDetections: dashboardDetectionCard.description
    readonly property alias dashboardRefreshButton: dashboardRefresh
    readonly property string dashboardHistogramCounts: eventHistogram.countsText
    readonly property string dashboardActivityCounts: activityChart.countsText
    readonly property string dashboardSeverityCounts: severityChart.countsText
    readonly property alias dashboardActivityFilter: activityFilterControl
    readonly property alias dashboardSeverityFilter: severityFilterControl
    required property AlertModel alertModel
    required property EventExplorerModel eventModel
    required property NetworkIntelligenceModel networkIntelligenceModel
    readonly property int alertCount: alertList.count
    readonly property string alertDetail: alertDetailLabel.text
    readonly property string alertEvidence: alertEvidenceLabel.text
    readonly property alias alertRefreshButton: refreshAlertsButton
    readonly property alias alertAckButton: ackAlertButton
    readonly property int eventCount: eventList.count
    readonly property string eventStatus: eventStatusLabel.text
    readonly property string eventDetail: eventDetailLabel.text
    readonly property alias eventSearchButton: searchEventsButton
    readonly property alias eventNextButton: nextEventsButton
    readonly property string displayedHealthStatus: managerCard.description
    readonly property string displayedHealthResources: resourceCard.description
    readonly property string displayedHealthErrors: errorCard.description
    readonly property string displayedHealthComponents: componentCard.description
    readonly property bool telemetryVisible: telemetryPanel.visible
    readonly property string displayedTelemetryStatus: telemetryStatusCard.description
    readonly property string displayedTelemetryCollector: telemetryCollectorCard.description
    readonly property string displayedTelemetryHealth: telemetryHealthCard.description
    readonly property string displayedTelemetryRate: telemetryRateCard.description
    readonly property string displayedTelemetryQueue: telemetryQueueCard.description
    readonly property string displayedTelemetryFailure: telemetryFailureCard.description
    readonly property bool scopeVisible: scopePanel.visible
    readonly property bool agentRosterVisible: agentPanel.visible
    readonly property string displayedAgentRegistry: agentRegistryCard.description
    readonly property string displayedApprovedAgents: approvedAgentsCard.description
    readonly property string displayedRevokedAgents: revokedAgentsCard.description
    readonly property string displayedScopeState: scopeStateCard.description
    readonly property string displayedScopeNetworks: scopeNetworksCard.description
    readonly property string displayedScopeInterfaces: scopeInterfacesCard.description
    readonly property string displayedScopeDenials: scopeDenialsCard.description
    title: sectionTitle
    DesignTokens { id: tokens; textScale: page.textScale }
    readonly property string visualSystemVersion: tokens.version
    readonly property alias ux5MetricCard: storedEventMetricCard
    readonly property alias ux5Chart: eventHistogram
    readonly property int contentInset: tokens.pageInset
    readonly property bool compactLayout: width < tokens.compactBreakpoint * Math.max(1, page.textScale)

    readonly property string sectionTitle: {
        switch (sectionId) {
        case "dashboard": return qsTr("Dashboard")
        case "assets": return qsTr("Assets")
        case "events": return qsTr("Events")
        case "detections": return qsTr("Detections")
        case "alerts": return qsTr("Alerts")
        case "investigations": return qsTr("Investigations")
        case "settings": return qsTr("Settings")
        default: return qsTr("Unavailable")
        }
    }

    readonly property string sectionDescription: {
        switch (sectionId) {
        case "dashboard":
            return qsTr("Operational health, partial live local observations and explicitly requested stored summaries. Complete monitoring coverage remains unavailable.")
        case "assets":
            return qsTr("Inspect cached local addresses separately from administrator-approved endpoint identities. Verified asset inventory and remote telemetry remain unavailable.")
        case "events":
            return qsTr("Search explicitly approved stored event summaries. Results are snapshots, not live monitoring.")
        case "detections":
            return qsTr("Current local review findings are separate from offline detection foundations. Complete detection coverage and rule analytics remain unavailable.")
        case "alerts":
            return qsTr("Inspect current local review findings separately from explicitly approved stored alerts and linked evidence.")
        case "investigations":
            return qsTr("Inspect related stored events and alerts through explicit evidence references. Incident cases and verified asset mapping remain unavailable.")
        case "settings":
            return qsTr("Inspect LAN scope and network authorization below. Changes and other system settings require future authorized management APIs.")
        default:
            return qsTr("This section is not available.")
        }
    }

    // Section shortcuts never fetch evidence or change any model authority.
    function jumpToSection(target: Item): void {
        if (!target.visible)
            return
        const position = target.mapToItem(scroller.contentItem, 0, 0)
        scroller.contentY = Math.min(Math.max(0, scroller.contentHeight - scroller.height),
                                     Math.max(0, position.y - tokens.spaceS))
    }
    GridLayout {
        id: sectionLinks
        objectName: "workspaceSectionLinks"
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.leftMargin: tokens.pageInset
        anchors.rightMargin: tokens.pageInset
        visible: page.sectionId === "dashboard" || page.sectionId === "assets" || page.sectionId === "settings"
        height: visible ? implicitHeight : 0
        columns: page.compactLayout ? 2 : page.sectionId === "settings" ? 3 : page.sectionId === "assets" ? 3 : 4
        columnSpacing: tokens.spaceS
        rowSpacing: tokens.spaceXs
        Controls.TabBar {
            id: dashboardTabs
            objectName: "dashboardTabs"
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Layout.columnSpan: sectionLinks.columns
            visible: page.sectionId === "dashboard"
            currentIndex: 0
            Accessible.name: qsTr("Dashboard workspace tabs")
            onCurrentIndexChanged: {
                if (scroller)
                    scroller.contentY = 0
            }
            Controls.TabButton {
                id: overviewTab
                text: qsTr("Overview")
                Accessible.name: qsTr("Dashboard overview")
                onClicked: dashboardTabs.currentIndex = 0
            }
            Controls.TabButton {
                id: healthTab
                text: qsTr("Health")
                Accessible.name: qsTr("Management daemon health")
                enabled: page.workspaceModel.health
                onClicked: dashboardTabs.currentIndex = 1
            }
            Controls.TabButton {
                id: telemetryTab
                text: qsTr("Telemetry")
                Accessible.name: qsTr("Local endpoint telemetry")
                enabled: page.workspaceModel.telemetry
                onClicked: dashboardTabs.currentIndex = 2
            }
            Controls.TabButton {
                id: customizationTab
                text: qsTr("Workspace")
                Accessible.name: qsTr("Customize dashboard workspace")
                onClicked: dashboardTabs.currentIndex = 3
            }
            Controls.TabButton {
                id: wallboardTab
                text: qsTr("Wallboard")
                Accessible.name: qsTr("SOC Wallboard")
                onClicked: dashboardTabs.currentIndex = 4
            }
        }
        Controls.Button {
            text: qsTr("Relationships")
            icon.name: "network-workgroup"
            Layout.fillWidth: true
            Layout.minimumHeight: tokens.touchTarget
            visible: page.sectionId === "assets"
            enabled: relationshipLoader.visible
            onClicked: page.jumpToSection(relationshipLoader)
        }
        Controls.Button {
            text: qsTr("Local telemetry")
            icon.name: "network-wired"
            Layout.fillWidth: true
            Layout.minimumHeight: tokens.touchTarget
            visible: page.sectionId === "assets"
            enabled: telemetryPanel.visible
            onClicked: page.jumpToSection(telemetryPanel)
        }
        Controls.Button {
            text: qsTr("Enrollment registry")
            icon.name: "computer"
            Layout.fillWidth: true
            Layout.minimumHeight: tokens.touchTarget
            visible: page.sectionId === "assets"
            onClicked: page.jumpToSection(agentPanel)
        }
        Controls.Button {
            text: qsTr("Storage")
            icon.name: "drive-harddisk"
            Layout.fillWidth: true
            Layout.minimumHeight: tokens.touchTarget
            visible: page.sectionId === "settings"
            onClicked: page.jumpToSection(storagePanelLoader)
        }
        Controls.Button {
            text: qsTr("Network scope")
            icon.name: "security-high"
            Layout.fillWidth: true
            Layout.minimumHeight: tokens.touchTarget
            visible: page.sectionId === "settings"
            onClicked: page.jumpToSection(scopePanel)
        }
        Controls.Button {
            text: qsTr("Notifications & accessibility")
            icon.name: "preferences-desktop-accessibility"
            Layout.fillWidth: true
            Layout.minimumHeight: tokens.touchTarget
            visible: page.sectionId === "settings"
            onClicked: page.jumpToSection(preferencesPanel)
        }
    }

    // Scroll rather than truncate or overlap at smaller GNOME/KDE window sizes.
    Flickable {
        id: scroller
        anchors.top: sectionLinks.bottom
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        contentWidth: width
        contentHeight: content.implicitHeight + tokens.pageInset * 2
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        activeFocusOnTab: true
        Accessible.name: qsTr("%1 page content").arg(page.sectionTitle)
        Keys.onPressed: function(event) {
            if (event.key === Qt.Key_PageDown) {
                scroller.contentY = Math.min(Math.max(0, scroller.contentHeight - scroller.height), scroller.contentY + scroller.height)
                event.accepted = true
            } else if (event.key === Qt.Key_PageUp) {
                scroller.contentY = Math.max(0, scroller.contentY - scroller.height)
                event.accepted = true
            }
        }
        Controls.ScrollBar.vertical: Controls.ScrollBar {}

        ColumnLayout {
            id: content
            x: tokens.pageInset
            y: tokens.pageInset
            width: Math.max(0, scroller.width - tokens.pageInset * 2)
            spacing: tokens.panelGap

            Loader {
                id: wallboardLoader
                active: page.wallboardActive
                visible: active
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                sourceComponent: Wallboard {
                    textScale: page.textScale
                    liveLanModel: page.liveLanModel
                    dashboardModel: page.dashboardModel
                    healthModel: page.healthModel
                }
            }

            Controls.Label {
                visible: !page.wallboardActive
                text: page.sectionTitle
                font.pixelSize: tokens.titleSize
                font.weight: Font.Bold
                color: Kirigami.Theme.textColor
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                Accessible.role: Accessible.Heading
            }

            Controls.Label {
                visible: !page.wallboardActive
                text: page.sectionDescription
                font.pixelSize: tokens.bodySize
                color: Kirigami.Theme.textColor
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }

            Loader {
                objectName: "live5ReviewLoader"
                active: page.liveLanModel.sessionEnabled && (page.sectionId === "alerts" || page.sectionId === "detections")
                visible: active
                asynchronous: false
                Layout.fillWidth: true
                sourceComponent: SurfaceCard {
                    textScale: page.textScale
                    heading: qsTr("Current local review — not stored alerts")
                    description: page.liveLanModel.detectionSummary
                }
            }

            ColumnLayout {
                visible: page.sectionId === "investigations"
                Layout.fillWidth: true
                spacing: tokens.spaceS
                Controls.Label {
                    text: qsTr("Investigation timeline — stored pages")
                    font.pixelSize: tokens.sectionSize
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                }
                Controls.Label {
                    Layout.fillWidth: true
                    text: qsTr("Oldest to newest by event receiver time and alert creation time (Unix ms). Different clock semantics; not proof of causality. At most eight records per store, not an atomic or complete timeline. Asset identity is unavailable.")
                    wrapMode: Text.WordWrap
                }
                GridLayout {
                    Layout.fillWidth: true
                    columns: page.compactLayout ? 1 : 2
                    Controls.Button {
                        id: timelineRefresh
                        text: qsTr("Refresh events and alerts")
                        Layout.fillWidth: true
                        enabled: page.timelineModel.configured && !page.timelineModel.busy
                        onClicked: page.timelineModel.refresh()
                    }
                    Controls.Button {
                        id: timelineEventsOnly
                        text: qsTr("Refresh events only")
                        Layout.fillWidth: true
                        enabled: page.timelineModel.configured && !page.timelineModel.busy
                        onClicked: page.timelineModel.refreshEventsOnly()
                    }
                }
                Controls.Label {
                    Layout.fillWidth: true
                    text: page.timelineModel.status
                    textFormat: Text.PlainText
                    wrapMode: Text.WordWrap
                }
                GridLayout {
                    objectName: "timelineListWorkspace"
                    columns: page.compactLayout ? 1 : 2
                    Layout.fillWidth: true
                    columnSpacing: tokens.spaceL
                    rowSpacing: tokens.spaceS
                    ListView {
                        id: timelineList
                        enabled: !page.timelineModel.busy && count > 0
                        activeFocusOnTab: enabled
                        keyNavigationEnabled: true
                        keyNavigationWraps: false
                        Accessible.role: Accessible.List
                        Accessible.name: qsTr("Investigation records")
                        Accessible.description: qsTr("Up and Down move the cursor. Enter or Space inspects the current record.")
                        function inspectCurrent(): void {
                            if (enabled && currentIndex >= 0 && currentIndex < count)
                                page.timelineModel.select(currentIndex)
                        }
                        Keys.onReturnPressed: inspectCurrent()
                        Keys.onEnterPressed: inspectCurrent()
                        Keys.onSpacePressed: inspectCurrent()
                        Keys.onUpPressed: decrementCurrentIndex()
                        Keys.onDownPressed: incrementCurrentIndex()
                        Rectangle {
                            anchors.fill: parent
                            color: "transparent"
                            border.width: 2
                            border.color: Kirigami.Theme.textColor
                            visible: timelineList.activeFocus
                            parent: timelineList
                            z: 2
                            Accessible.ignored: true
                        }
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        Layout.preferredWidth: 520
                        Layout.alignment: Qt.AlignTop
                        Layout.preferredHeight: page.compactLayout ? 300 : Math.round(460 * page.textScale)
                        clip: true
                        model: page.timelineModel.entries
                        Controls.ScrollBar.vertical: Controls.ScrollBar {}
                        delegate: Controls.ItemDelegate {
                            id: timelineRow
                            readonly property color recordForeground: page.readableRecordText(highlighted ? palette.highlightedText : palette.windowText, recordBackground)
                            readonly property color recordBackground: page.opaqueRecordSurface(highlighted ? palette.highlight : palette.window)
                            required property int index
                            required property string modelData
                            width: timelineList.width
                            implicitHeight: Math.max(Math.round(44 * page.textScale), contentItem.implicitHeight + topPadding + bottomPadding)
                            activeFocusOnTab: false
                            Accessible.name: timelineRow.modelData
                            highlighted: timelineList.currentIndex === timelineRow.index && timelineList.activeFocus
                            enabled: !page.timelineModel.busy
                            // Use a matched palette pair, independent of the style's delegate background.
                            background: Rectangle {
                                color: timelineRow.recordBackground
                                border.width: timelineRow.hovered ? 1 : 0
                                border.color: timelineRow.palette.highlight
                                Rectangle {
                                    anchors.bottom: parent.bottom
                                    width: parent.width
                                    height: 1
                                    color: timelineRow.recordForeground
                                    opacity: 0.18
                                    Accessible.ignored: true
                                }
                                Rectangle {
                                    width: 2
                                    height: parent.height
                                    x: 15
                                    color: timelineRow.recordForeground
                                    opacity: 0.30
                                    Accessible.ignored: true
                                }
                                Rectangle {
                                    width: 8
                                    height: 8
                                    radius: 4
                                    x: 12
                                    anchors.verticalCenter: parent.verticalCenter
                                    color: timelineRow.recordForeground
                                    Accessible.ignored: true
                                }
                            }
                            contentItem: Controls.Label {
                                color: timelineRow.recordForeground
                                leftPadding: 24
                                text: timelineRow.modelData
                                textFormat: Text.PlainText
                                wrapMode: Text.WrapAnywhere
                            }
                            onClicked: {
                                timelineList.currentIndex = timelineRow.index
                                timelineList.forceActiveFocus(Qt.MouseFocusReason)
                                timelineList.inspectCurrent()
                            }
                        }
                    }
                    Controls.Frame {
                        objectName: "timelineInspectorFrame"
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        Layout.preferredWidth: 480
                        Layout.alignment: Qt.AlignTop
                        padding: tokens.spaceM
                        contentItem: ColumnLayout {
                            spacing: tokens.spaceS
                            Controls.Label {
                                text: qsTr("Record inspector")
                                font.pixelSize: tokens.sectionSize
                                font.weight: Font.DemiBold
                                Accessible.role: Accessible.Heading
                                Layout.fillWidth: true
                                wrapMode: Text.WordWrap
                            }
                            Controls.Label {
                                id: timelineDetailLabel
                                Layout.fillWidth: true
                                text: page.timelineModel.detail
                                textFormat: Text.PlainText
                                wrapMode: Text.WrapAnywhere
                            }
                            Controls.Label {
                                Layout.fillWidth: true
                                text: qsTr("Related records on these pages (stored ID, authentication collector and source unit; not a verified asset link)")
                                wrapMode: Text.WordWrap
                            }
                            GridLayout {
                                columns: page.width >= 1500 * Math.max(1, page.textScalePercent / 100.0) ? 2 : 1
                                Layout.fillWidth: true
                                Controls.ComboBox {
                                    id: timelineRelated
                                    Layout.fillWidth: true
                                    model: page.timelineModel.related
                                    Accessible.name: qsTr("Related timeline record")
                                    enabled: !page.timelineModel.busy && count > 0
                                }
                                Controls.Button {
                                    text: qsTr("Open related record")
                                    enabled: !page.timelineModel.busy && timelineRelated.currentIndex >= 0
                                    onClicked: page.timelineModel.follow(timelineRelated.currentIndex)
                                }
                            }
                            GridLayout {
                                columns: page.width >= 1500 * Math.max(1, page.textScalePercent / 100.0) ? 2 : 1
                                Layout.fillWidth: true
                                Controls.ComboBox {
                                    id: timelineEvidence
                                    Layout.fillWidth: true
                                    model: page.timelineModel.evidence
                                    Accessible.name: qsTr("Selected alert evidence identifier")
                                    enabled: !page.timelineModel.busy && count > 0
                                }
                                Controls.Button {
                                    text: qsTr("Verify linked evidence")
                                    enabled: !page.timelineModel.busy && timelineEvidence.currentIndex >= 0
                                    onClicked: page.timelineModel.verifyEvidence(timelineEvidence.currentIndex)
                                }
                            }
                            Controls.Label {
                                id: timelineEvidenceLabel
                                Layout.fillWidth: true
                                text: page.timelineModel.evidenceDetail
                                textFormat: Text.PlainText
                                wrapMode: Text.WrapAnywhere
                            }
                        }
                    }
                }
                Controls.Label {
                    Layout.fillWidth: true
                    text: qsTr("Evidence references may be outside the returned event page. Verification is explicit and revision-bound. Snapshots expire 30 seconds after refresh; no raw evidence or incident state is exposed.")
                    wrapMode: Text.WordWrap
                }
            }

            ColumnLayout {
                visible: page.sectionId === "alerts"
                Layout.fillWidth: true
                spacing: tokens.spaceS
                Controls.Label {
                    text: qsTr("Alerts — stored detection results")
                    font.pixelSize: tokens.sectionSize
                    Layout.fillWidth: true
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("Presets and saved severity views change filters only. Select Refresh to query approved storage. Saved views are session-only.")
                }
                GridLayout {
                    columns: page.compactLayout ? 1 : 4
                    Layout.fillWidth: true
                    Controls.ComboBox {
                        id: alertPreset
                        displayText: qsTr("Apply preset…")
                        Layout.fillWidth: true
                        model: [qsTr("All alerts"), qsTr("Medium severity"), qsTr("High severity"), qsTr("Critical severity")]
                        Accessible.name: qsTr("Alert search preset")
                        enabled: !page.alertModel.busy
                        onActivated: function(index) {
                            switch (index) {
                            case 0: page.setAlertFilter(0); break
                            case 1: page.setAlertFilter(4); break
                            case 2: page.setAlertFilter(5); break
                            case 3: page.setAlertFilter(6); break
                            }
                        }
                    }
                    Controls.Button {
                        id: saveAlertsView
                        text: qsTr("Save severity view")
                        enabled: !page.alertModel.busy && alertSeverity.currentIndex >= 0
                        onClicked: page.searchViews.saveAlerts(alertSeverity.currentIndex)
                    }
                    Controls.Button {
                        id: restoreAlertsView
                        text: qsTr("Restore view")
                        enabled: !page.alertModel.busy && page.searchViews.alertSaved
                        onClicked: page.setAlertFilter(page.searchViews.alertSeverity)
                    }
                    Controls.Button {
                        id: forgetAlertsView
                        text: qsTr("Forget view")
                        enabled: page.searchViews.alertSaved
                        onClicked: page.searchViews.forgetAlerts()
                    }
                }
                Controls.Label {
                    Layout.fillWidth: true
                    text: page.searchViews.alertSaved ? qsTr("One severity view saved for this session.") : qsTr("No saved severity view.")
                    wrapMode: Text.WordWrap
                }
                GridLayout {
                    columns: page.compactLayout ? 1 : 3
                    Layout.fillWidth: true
                    Controls.ComboBox {
                        id: alertSeverity
                        Layout.fillWidth: true
                        model: [qsTr("All severities"), qsTr("Unspecified"), qsTr("Informational"), qsTr("Low"), qsTr("Medium"), qsTr("High"), qsTr("Critical")]
                        Accessible.name: qsTr("Alert severity filter")
                        enabled: !page.alertModel.busy
                        onActivated: page.alertModel.clear()
                    }
                    Controls.Button {
                        id: refreshAlertsButton
                        text: qsTr("Refresh / first page")
                        enabled: !page.alertModel.busy
                        onClicked: page.alertModel.search(alertSeverity.currentIndex - 1)
                    }
                    Controls.Button {
                        text: qsTr("Next page")
                        enabled: page.alertModel.more && !page.alertModel.busy
                        onClicked: page.alertModel.next()
                    }
                }
                Controls.Label {
                    Layout.fillWidth: true
                    text: page.alertModel.status
                    textFormat: Text.PlainText
                    wrapMode: Text.WordWrap
                }
                Controls.Label {
                    id: alertPageIndicator
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: page.alertModel.activePageCount < 0
                        ? qsTr("Active stored alerts on current page: unavailable")
                        : qsTr("Active stored alerts on current page: %1 (not a global total or live monitoring)").arg(page.alertModel.activePageCount)
                    Accessible.name: text
                }
                GridLayout {
                    objectName: "alertListWorkspace"
                    columns: page.compactLayout ? 1 : 2
                    Layout.fillWidth: true
                    columnSpacing: tokens.spaceL
                    rowSpacing: tokens.spaceS
                    ListView {
                        id: alertList
                        enabled: !page.alertModel.busy && count > 0
                        activeFocusOnTab: enabled
                        keyNavigationEnabled: true
                        keyNavigationWraps: false
                        Accessible.role: Accessible.List
                        Accessible.name: qsTr("Stored alert records")
                        Accessible.description: qsTr("Up and Down move the cursor. Enter or Space inspects the current record.")
                        function inspectCurrent(): void {
                            if (enabled && currentIndex >= 0 && currentIndex < count)
                                page.alertModel.select(currentIndex)
                        }
                        Keys.onReturnPressed: inspectCurrent()
                        Keys.onEnterPressed: inspectCurrent()
                        Keys.onSpacePressed: inspectCurrent()
                        Keys.onUpPressed: decrementCurrentIndex()
                        Keys.onDownPressed: incrementCurrentIndex()
                        Rectangle {
                            anchors.fill: parent
                            color: "transparent"
                            border.width: 2
                            border.color: Kirigami.Theme.textColor
                            visible: alertList.activeFocus
                            parent: alertList
                            z: 2
                            Accessible.ignored: true
                        }
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        Layout.preferredWidth: 520
                        Layout.alignment: Qt.AlignTop
                        Layout.preferredHeight: page.compactLayout ? 240 : Math.round(410 * page.textScale)
                        clip: true
                        readonly property bool structuredRows: !page.compactLayout && width >= 600 * page.textScale
                        header: Item {
                            width: alertList.width
                            visible: alertList.structuredRows
                            implicitHeight: headerAlertCells.implicitHeight + tokens.spaceS * 2
                            height: visible ? implicitHeight : 0
                            RowLayout {
                                id: headerAlertCells
                                anchors.fill: parent
                                anchors.leftMargin: tokens.spaceM
                                anchors.rightMargin: tokens.spaceS
                                anchors.topMargin: tokens.spaceXs
                                anchors.bottomMargin: tokens.spaceXs
                                spacing: tokens.spaceS
                                Controls.Label {
                                    text: qsTr("ID")
                                    font.weight: Font.DemiBold
                                    font.pixelSize: tokens.captionSize
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 85
                                    wrapMode: Text.WrapAnywhere
                                }
                                Controls.Label {
                                    text: qsTr("Severity")
                                    font.weight: Font.DemiBold
                                    font.pixelSize: tokens.captionSize
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 125
                                    wrapMode: Text.WrapAnywhere
                                }
                                Controls.Label {
                                    text: qsTr("Lifecycle")
                                    font.weight: Font.DemiBold
                                    font.pixelSize: tokens.captionSize
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 145
                                    wrapMode: Text.WrapAnywhere
                                }
                                Controls.Label {
                                    text: qsTr("Source unit")
                                    font.weight: Font.DemiBold
                                    font.pixelSize: tokens.captionSize
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 225
                                    wrapMode: Text.WrapAnywhere
                                }
                            }
                        }
                        reuseItems: true
                        model: page.alertModel
                        Controls.ScrollBar.vertical: Controls.ScrollBar {}
                        delegate: Controls.ItemDelegate {
                            id: alertRow
                            readonly property color recordForeground: page.readableRecordText(highlighted ? palette.highlightedText : palette.windowText, recordBackground)
                            readonly property color recordBackground: page.opaqueRecordSurface(highlighted ? palette.highlight : palette.window)
                            required property int index
                            required property string alertLabel
                            required property string alertIdText
                            required property string alertSeverityText
                            required property string alertLifecycleText
                            required property string alertSourceText
                            width: alertList.width
                            implicitHeight: Math.max(Math.round(42 * page.textScale), contentItem.implicitHeight + topPadding + bottomPadding)
                            leftPadding: tokens.spaceM
                            rightPadding: tokens.spaceS
                            activeFocusOnTab: false
                            Accessible.name: alertRow.alertLabel
                            highlighted: alertList.currentIndex === alertRow.index && alertList.activeFocus
                            enabled: !page.alertModel.busy
                            // Use a matched palette pair, independent of the style's delegate background.
                            background: Rectangle {
                                color: alertRow.recordBackground
                                border.width: alertRow.hovered ? 1 : 0
                                border.color: alertRow.palette.highlight
                                Rectangle {
                                    anchors.bottom: parent.bottom
                                    width: parent.width
                                    height: 1
                                    color: alertRow.recordForeground
                                    opacity: 0.18
                                    Accessible.ignored: true
                                }
                                Rectangle {
                                    width: 4
                                    height: parent.height
                                    color: alertRow.alertSeverityText === "Critical" ? tokens.criticalBackground
                                        : alertRow.alertSeverityText === "High" ? tokens.highBackground
                                        : alertRow.alertSeverityText === "Medium" ? tokens.mediumBackground
                                        : alertRow.alertSeverityText === "Low" ? tokens.lowBackground : tokens.unknownBackground
                                    Accessible.ignored: true
                                }
                            }
                            contentItem: RowLayout {
                                objectName: "ux3RecordCells"
                                spacing: tokens.spaceS
                                readonly property bool structured: alertList.structuredRows
                                Controls.Label {
                                    objectName: "ux3RecordCell"
                                    visible: !alertList.structuredRows
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    color: alertRow.recordForeground
                                    text: alertRow.alertLabel
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WrapAnywhere
                                }
                                Controls.Label {
                                    objectName: "ux3RecordCell"
                                    visible: alertList.structuredRows
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 85
                                    color: alertRow.recordForeground
                                    text: alertRow.alertIdText
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WrapAnywhere
                                    font.weight: Font.Normal
                                }
                                Controls.Label {
                                    objectName: "ux3RecordCell"
                                    visible: alertList.structuredRows
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 125
                                    color: alertRow.recordForeground
                                    text: alertRow.alertSeverityText
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WrapAnywhere
                                    font.weight: Font.DemiBold
                                }
                                Controls.Label {
                                    objectName: "ux3RecordCell"
                                    visible: alertList.structuredRows
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 145
                                    color: alertRow.recordForeground
                                    text: alertRow.alertLifecycleText
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WrapAnywhere
                                    font.weight: Font.Normal
                                }
                                Controls.Label {
                                    objectName: "ux3RecordCell"
                                    visible: alertList.structuredRows
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 225
                                    color: alertRow.recordForeground
                                    text: alertRow.alertSourceText
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WrapAnywhere
                                    font.weight: Font.Normal
                                }
                            }
                            onClicked: {
                                alertList.currentIndex = alertRow.index
                                alertList.forceActiveFocus(Qt.MouseFocusReason)
                                alertList.inspectCurrent()
                            }
                        }
                    }
                    Controls.Frame {
                        objectName: "alertInspectorFrame"
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        Layout.preferredWidth: 480
                        Layout.alignment: Qt.AlignTop
                        padding: tokens.spaceM
                        contentItem: ColumnLayout {
                            spacing: tokens.spaceS
                            Controls.Label {
                                text: qsTr("Record inspector")
                                font.pixelSize: tokens.sectionSize
                                font.weight: Font.DemiBold
                                Accessible.role: Accessible.Heading
                                Layout.fillWidth: true
                                wrapMode: Text.WordWrap
                            }
                            Controls.Label {
                                Layout.fillWidth: true
                                id: alertDetailLabel
                                text: page.alertModel.detail.length > 0 ? page.alertModel.detail : qsTr("Select an alert to inspect its metadata and evidence links.")
                                textFormat: Text.PlainText
                                wrapMode: Text.WrapAnywhere
                            }
                            Controls.Button {
                                id: ackAlertButton
                                text: qsTr("Acknowledge selected alert")
                                enabled: page.alertModel.canAcknowledge
                                onClicked: page.alertModel.acknowledge()
                            }
                            GridLayout {
                                columns: page.width >= 1500 * Math.max(1, page.textScalePercent / 100.0) ? 2 : 1
                                Layout.fillWidth: true
                                Controls.ComboBox {
                                    id: linkedEvidence
                                    Layout.fillWidth: true
                                    model: page.alertModel.evidence
                                    Accessible.name: qsTr("Linked evidence identifier")
                                    enabled: !page.alertModel.busy && count > 0
                                }
                                Controls.Button {
                                    text: qsTr("Inspect linked evidence")
                                    enabled: !page.alertModel.busy && linkedEvidence.currentIndex >= 0
                                    onClicked: page.alertModel.inspectEvidence(linkedEvidence.currentIndex)
                                }
                            }
                            Controls.Label {
                                Layout.fillWidth: true
                                id: alertEvidenceLabel
                                text: page.alertModel.evidenceDetail
                                textFormat: Text.PlainText
                                wrapMode: Text.WrapAnywhere
                            }
                        }
                    }
                }
                Controls.Label {
                    Layout.fillWidth: true
                    text: qsTr("Acknowledgement is analyst disposition, not remediation. Refresh after each update. Eight alerts per page; snapshots expire after 30 seconds.")
                    wrapMode: Text.WordWrap
                }
            }

            ColumnLayout {
                visible: page.sectionId === "events"
                Layout.fillWidth: true
                spacing: tokens.spaceS
                Controls.Label {
                    text: qsTr("Event Explorer — read-only stored evidence")
                    font.pixelSize: tokens.sectionSize
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("Presets and saved categorical views change filters only. Select Search to query approved storage. Exact source text is never saved; applying a view clears it. Numeric addresses and network record filters are also never saved.")
                }
                GridLayout {
                    columns: page.compactLayout ? 1 : 4
                    Layout.fillWidth: true
                    Controls.ComboBox {
                        id: eventPreset
                        displayText: qsTr("Apply preset…")
                        Layout.fillWidth: true
                        model: [qsTr("All events (lowest ID first)"), qsTr("Authentication failures (highest ID first)"), qsTr("Authentication successes (highest ID first)"), qsTr("Audit (highest ID first)")]
                        Accessible.name: qsTr("Event search preset")
                        enabled: !page.eventModel.busy
                        onActivated: function(index) {
                            switch (index) {
                            case 0: page.setEventFilters(0, 0, false); break
                            case 1: page.setEventFilters(2, 3, true); break
                            case 2: page.setEventFilters(2, 2, true); break
                            case 3: page.setEventFilters(3, 0, true); break
                            }
                        }
                    }
                    Controls.Button {
                        id: saveEventsView
                        text: qsTr("Save categorical view")
                        enabled: !page.eventModel.busy && eventMode.currentIndex >= 0 && eventOutcome.currentIndex >= 0
                        onClicked: page.searchViews.saveEvents(eventMode.currentIndex, eventOutcome.currentIndex, eventOrder.currentIndex === 1)
                    }
                    Controls.Button {
                        id: restoreEventsView
                        text: qsTr("Restore view")
                        enabled: !page.eventModel.busy && page.searchViews.eventSaved
                        onClicked: page.setEventFilters(page.searchViews.eventCollector, page.searchViews.eventOutcome, page.searchViews.eventDescending)
                    }
                    Controls.Button {
                        id: forgetEventsView
                        text: qsTr("Forget view")
                        enabled: page.searchViews.eventSaved
                        onClicked: page.searchViews.forgetEvents()
                    }
                }
                Controls.Label {
                    Layout.fillWidth: true
                    text: page.searchViews.eventSaved ? qsTr("One categorical view saved for this session.") : qsTr("No saved categorical view.")
                    wrapMode: Text.WordWrap
                }
                GridLayout {
                    columns: page.compactLayout ? 1 : 3
                    Layout.fillWidth: true
                    Controls.TextField {
                        id: eventSource
                        enabled: !page.eventModel.busy && eventMode.currentIndex !== 4
                        Layout.fillWidth: true
                        maximumLength: 128
                        placeholderText: qsTr("Exact source (e.g. ssh.service), or empty for all")
                        Accessible.name: qsTr("Exact event source")
                        onTextEdited: page.eventModel.clear()
                    }
                    Controls.ComboBox {
                        id: eventMode
                        enabled: !page.eventModel.busy
                        Layout.fillWidth: true
                        model: [qsTr("All collectors"), qsTr("Journal"), qsTr("Authentication"), qsTr("Audit"), qsTr("LAN packet metadata")]
                        Accessible.name: qsTr("Collector filter")
                        onActivated: page.eventModel.clear()
                    }
                    Controls.ComboBox {
                        id: eventOutcome
                        enabled: !page.eventModel.busy
                        Layout.fillWidth: true
                        model: [qsTr("All outcomes"), qsTr("Unknown"), qsTr("Success"), qsTr("Failure")]
                        Accessible.name: qsTr("Outcome filter")
                        onActivated: page.eventModel.clear()
                    }
                }
                GridLayout {
                    visible: eventMode.currentIndex === 4
                    columns: page.compactLayout ? 1 : 2
                    Layout.fillWidth: true
                    Controls.TextField {
                        id: eventAddress
                        Layout.fillWidth: true
                        maximumLength: 45
                        enabled: !page.eventModel.busy
                        placeholderText: qsTr("Exact IPv4 or canonical IPv6 (all scopes)")
                        Accessible.name: placeholderText
                        onTextEdited: page.eventModel.clear()
                    }
                    Controls.ComboBox {
                        id: eventNetworkKind
                        Layout.fillWidth: true
                        enabled: !page.eventModel.busy
                        model: [qsTr("All network records"), qsTr("Packet traffic"), qsTr("Active discovery"), qsTr("Address resolution"), qsTr("Device inventory evidence")]
                        Accessible.name: qsTr("Network record class")
                        onActivated: page.eventModel.clear()
                    }
                }
                GridLayout {
                    columns: page.compactLayout ? 1 : 3
                    Layout.fillWidth: true
                    Controls.ComboBox {
                        id: eventOrder
                        enabled: !page.eventModel.busy
                        Layout.fillWidth: true
                        model: [qsTr("ID ascending"), qsTr("ID descending")]
                        Accessible.name: qsTr("Storage identifier sort order")
                        onActivated: page.eventModel.clear()
                    }
                    Controls.Button {
                        id: searchEventsButton
                        text: qsTr("Search / first page")
                        enabled: !page.eventModel.busy
                        onClicked: {
                            if (eventMode.currentIndex === 4)
                                page.eventModel.searchNetwork(eventAddress.text, eventNetworkKind.currentIndex, eventOutcome.currentIndex - 1, eventOrder.currentIndex === 1)
                            else
                                page.eventModel.search(eventSource.text, eventMode.currentIndex - 1, eventOutcome.currentIndex - 1, eventOrder.currentIndex === 1)
                        }
                    }
                    Controls.Button {
                        id: nextEventsButton
                        text: qsTr("Next page")
                        enabled: page.eventModel.more && !page.eventModel.busy
                        onClicked: page.eventModel.next()
                    }
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    id: eventStatusLabel
                    text: page.eventModel.status
                }
                GridLayout {
                    objectName: "eventListWorkspace"
                    columns: page.compactLayout ? 1 : 2
                    Layout.fillWidth: true
                    columnSpacing: tokens.spaceL
                    rowSpacing: tokens.spaceS
                    ListView {
                        id: eventList
                        enabled: !page.eventModel.busy && count > 0
                        activeFocusOnTab: enabled
                        keyNavigationEnabled: true
                        keyNavigationWraps: false
                        Accessible.role: Accessible.List
                        Accessible.name: qsTr("Stored event records")
                        Accessible.description: qsTr("Up and Down move the cursor. Enter or Space inspects the current record.")
                        function inspectCurrent(): void {
                            if (enabled && currentIndex >= 0 && currentIndex < count)
                                page.eventModel.select(currentIndex)
                        }
                        Keys.onReturnPressed: inspectCurrent()
                        Keys.onEnterPressed: inspectCurrent()
                        Keys.onSpacePressed: inspectCurrent()
                        Keys.onUpPressed: decrementCurrentIndex()
                        Keys.onDownPressed: incrementCurrentIndex()
                        Rectangle {
                            anchors.fill: parent
                            color: "transparent"
                            border.width: 2
                            border.color: Kirigami.Theme.textColor
                            visible: eventList.activeFocus
                            parent: eventList
                            z: 2
                            Accessible.ignored: true
                        }
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        Layout.preferredWidth: 520
                        Layout.alignment: Qt.AlignTop
                        Layout.preferredHeight: page.compactLayout ? 240 : Math.round(410 * page.textScale)
                        clip: true
                        readonly property bool structuredRows: !page.compactLayout && width >= 600 * page.textScale
                        header: Item {
                            width: eventList.width
                            visible: eventList.structuredRows
                            implicitHeight: headerEventCells.implicitHeight + tokens.spaceS * 2
                            height: visible ? implicitHeight : 0
                            RowLayout {
                                id: headerEventCells
                                anchors.fill: parent
                                anchors.leftMargin: tokens.spaceM
                                anchors.rightMargin: tokens.spaceS
                                anchors.topMargin: tokens.spaceXs
                                anchors.bottomMargin: tokens.spaceXs
                                spacing: tokens.spaceS
                                Controls.Label {
                                    text: qsTr("ID")
                                    font.weight: Font.DemiBold
                                    font.pixelSize: tokens.captionSize
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 85
                                    wrapMode: Text.WrapAnywhere
                                }
                                Controls.Label {
                                    text: qsTr("Source unit")
                                    font.weight: Font.DemiBold
                                    font.pixelSize: tokens.captionSize
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 260
                                    wrapMode: Text.WrapAnywhere
                                }
                                Controls.Label {
                                    text: qsTr("Outcome")
                                    font.weight: Font.DemiBold
                                    font.pixelSize: tokens.captionSize
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 135
                                    wrapMode: Text.WrapAnywhere
                                }
                            }
                        }
                        reuseItems: true
                        model: page.eventModel
                        Controls.ScrollBar.vertical: Controls.ScrollBar {}
                        delegate: Controls.ItemDelegate {
                            id: eventRow
                            readonly property color recordForeground: page.readableRecordText(highlighted ? palette.highlightedText : palette.windowText, recordBackground)
                            readonly property color recordBackground: page.opaqueRecordSurface(highlighted ? palette.highlight : palette.window)
                            required property int index
                            required property string eventLabel
                            required property string eventIdText
                            required property string eventSourceText
                            required property string eventOutcomeText
                            width: eventList.width
                            implicitHeight: Math.max(Math.round(42 * page.textScale), contentItem.implicitHeight + topPadding + bottomPadding)
                            leftPadding: tokens.spaceM
                            rightPadding: tokens.spaceS
                            activeFocusOnTab: false
                            Accessible.name: eventRow.eventLabel
                            highlighted: eventList.currentIndex === eventRow.index && eventList.activeFocus
                            text: eventRow.eventLabel
                            // Use a matched palette pair, independent of the style's delegate background.
                            background: Rectangle {
                                color: eventRow.recordBackground
                                border.width: eventRow.hovered ? 1 : 0
                                border.color: eventRow.palette.highlight
                                Rectangle {
                                    anchors.bottom: parent.bottom
                                    width: parent.width
                                    height: 1
                                    color: eventRow.recordForeground
                                    opacity: 0.18
                                    Accessible.ignored: true
                                }
                            }
                            contentItem: RowLayout {
                                objectName: "ux3RecordCells"
                                spacing: tokens.spaceS
                                readonly property bool structured: eventList.structuredRows
                                Controls.Label {
                                    objectName: "ux3RecordCell"
                                    visible: !eventList.structuredRows
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    color: eventRow.recordForeground
                                    text: eventRow.eventLabel
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WrapAnywhere
                                }
                                Controls.Label {
                                    objectName: "ux3RecordCell"
                                    visible: eventList.structuredRows
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 85
                                    color: eventRow.recordForeground
                                    text: eventRow.eventIdText
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WrapAnywhere
                                    font.weight: Font.Normal
                                }
                                Controls.Label {
                                    objectName: "ux3RecordCell"
                                    visible: eventList.structuredRows
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 260
                                    color: eventRow.recordForeground
                                    text: eventRow.eventSourceText
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WrapAnywhere
                                    font.weight: Font.Normal
                                }
                                Controls.Label {
                                    objectName: "ux3RecordCell"
                                    visible: eventList.structuredRows
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    Layout.preferredWidth: 135
                                    color: eventRow.recordForeground
                                    text: eventRow.eventOutcomeText
                                    textFormat: Text.PlainText
                                    wrapMode: Text.WrapAnywhere
                                    font.weight: Font.DemiBold
                                }
                            }
                            onClicked: {
                                eventList.currentIndex = eventRow.index
                                eventList.forceActiveFocus(Qt.MouseFocusReason)
                                eventList.inspectCurrent()
                            }
                        }
                    }
                    Controls.Frame {
                        objectName: "eventInspectorFrame"
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        Layout.preferredWidth: 480
                        Layout.alignment: Qt.AlignTop
                        padding: tokens.spaceM
                        contentItem: ColumnLayout {
                            spacing: tokens.spaceS
                            Controls.Label {
                                text: qsTr("Record inspector")
                                font.pixelSize: tokens.sectionSize
                                font.weight: Font.DemiBold
                                Accessible.role: Accessible.Heading
                                Layout.fillWidth: true
                                wrapMode: Text.WordWrap
                            }
                            Controls.Label {
                                Layout.fillWidth: true
                                id: eventDetailLabel
                                text: page.eventModel.detail.length > 0 ? page.eventModel.detail : qsTr("Select a record to inspect its normalized metadata. No raw messages are exposed.")
                                textFormat: Text.PlainText
                                wrapMode: Text.WrapAnywhere
                            }
                        }
                    }
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("Pages hold at most eight summaries and expire after 30 seconds. IDs are admission order, not chronological order.")
                }
            }

            GridLayout {
                visible: page.sectionId === "dashboard" && page.dashboardTabIndex === 0
                Layout.fillWidth: true
                columns: page.compactLayout ? 1 : 3
                columnSpacing: tokens.spaceM
                Controls.Button {
                    id: dashboardRefresh
                    text: qsTr("Refresh stored summaries")
                    enabled: page.sectionId === "dashboard" && page.dashboardModel.configured && !page.dashboardModel.busy
                    onClicked: page.dashboardModel.refresh()
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("Authorized stored pages · 30-second expiry · not live")
                    color: Kirigami.Theme.textColor
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    text: qsTr("Manager (not coverage): %1").arg(page.healthModel.status) + (page.healthModel.operationalHealthEnabled ? "\n" + page.healthModel.operationalStatus : "")
                    color: Kirigami.Theme.textColor
                }
            }
            GridLayout {
                objectName: "dashboardKpiStrip"
                visible: page.sectionId === "dashboard" && page.dashboardTabIndex === 0
                Layout.fillWidth: true
                columns: page.compactLayout ? 1 : content.width >= 1400 * page.textScale ? 4 : 2
                columnSpacing: tokens.spaceS
                rowSpacing: tokens.spaceS
                SurfaceCard {
                    textScale: page.textScale
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.fillHeight: true
                    id: storedEventMetricCard
                    heading: qsTr("Stored events")
                    metric: page.storedPageEventCount < 0 ? "—" : String(page.storedPageEventCount)
                    metricCaption: qsTr("Stored events on returned page")
                    description: qsTr("Latest returned page · max 8")
                    iconName: "view-list-details"
                }
                SurfaceCard {
                    textScale: page.textScale
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.fillHeight: true
                    heading: qsTr("Failed outcomes")
                    metric: page.storedPageEventCount < 0 ? "—" : String(page.eventSnapshotCounts[2])
                    metricCaption: qsTr("Failed outcomes on returned page")
                    description: qsTr("Same event page · not incidents")
                    iconName: "dialog-warning"
                }
                SurfaceCard {
                    textScale: page.textScale
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.fillHeight: true
                    heading: qsTr("Stored alerts")
                    metric: page.dashboardSeverityTotal < 0 || page.dashboardModel.busy ? "—" : String(page.dashboardSeverityTotal)
                    metricCaption: qsTr("Stored alerts in selected lifecycle distribution")
                    description: page.dashboardModel.severityFilter === 1 ? qsTr("Returned page · active only") : qsTr("Returned page · all lifecycle states")
                    iconName: "notifications"
                }
                SurfaceCard {
                    textScale: page.textScale
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.fillHeight: true
                    heading: qsTr("Monitoring coverage")
                    metric: qsTr("Unknown")
                    metricCaption: qsTr("Monitoring coverage")
                    description: qsTr("Live coverage unavailable")
                    iconName: "network-disconnect"
                }
            }

            GridLayout {
                id: workspaceGrid
                visible: page.sectionId === "dashboard" && page.dashboardTabIndex === 0
                Layout.fillWidth: true
                columns: content.width >= 1000 * Math.max(1, page.textScalePercent / 100.0) && page.workspaceModel.charts ? 2 : 1
                columnSpacing: tokens.spaceM
                rowSpacing: tokens.spaceM
                ColumnLayout {
                    id: overviewPanel
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.alignment: Qt.AlignTop
                    Layout.preferredWidth: workspaceGrid.columns === 2 ? (content.width - tokens.spaceM) * page.workspaceModel.ratio / 100 : content.width
                    spacing: tokens.panelGap
                    Controls.Label {
                        text: qsTr("SOC overview")
                        font.pixelSize: tokens.sectionSize
                        font.weight: Font.DemiBold
                        Layout.fillWidth: true
                        Accessible.role: Accessible.Heading
                    }
                    Loader {
                        objectName: "live5DashboardLoader"
                        active: page.sectionId === "dashboard" && page.dashboardTabIndex === 0 && page.liveLanModel.sessionEnabled
                        visible: active
                        asynchronous: false
                        Layout.fillWidth: true
                        sourceComponent: SurfaceCard {
                            objectName: "live5DashboardLocal"
                            textScale: page.textScale
                            heading: page.liveLanModel.detectionAttention ? qsTr("REVIEW — partial local observations") : qsTr("Live local observations")
                            description: page.liveLanModel.summary + "\n" + page.liveLanModel.passiveSummary + "\n" +
                                page.liveLanModel.evidenceSummary + "\n" + page.liveLanModel.detectionSummary
                        }
                    }
                    GridLayout {
                        Layout.fillWidth: true
                        columns: page.compactLayout || workspaceGrid.columns === 2 ? 1 : 2
                        columnSpacing: tokens.spaceM
                        rowSpacing: tokens.spaceM
                        SurfaceCard {
                            textScale: page.textScale
                            Layout.fillWidth: true
                            heading: qsTr("Security status")
                            description: page.liveLanModel.relationshipsAvailable
                                ? qsTr("Partial local observations active — security posture unknown. No safety verdict.")
                                : qsTr("Monitoring unavailable — security posture unknown. No safety verdict.")
                        }
                        SurfaceCard {
                            textScale: page.textScale
                            Layout.fillWidth: true
                            heading: qsTr("Asset coverage and registry")
                            description: page.healthModel.dashboardRegistry + "\n" + (page.liveLanModel.relationshipsAvailable
                                ? qsTr("%1 cached IPv4 addresses — not verified devices").arg(page.liveLanModel.cachedNeighborCount)
                                : qsTr("Local address observations unavailable"))
                        }
                        SurfaceCard {
                            textScale: page.textScale
                            id: dashboardEventCard
                            Layout.fillWidth: true
                            heading: qsTr("Stored event activity — latest admission page")
                            description: page.dashboardModel.eventSummary
                        }
                        SurfaceCard {
                            textScale: page.textScale
                            id: dashboardAlertCard
                            Layout.fillWidth: true
                            heading: qsTr("Active stored alerts — first page")
                            description: page.dashboardModel.alertSummary
                        }
                        SurfaceCard {
                            textScale: page.textScale
                            id: dashboardDetectionCard
                            Layout.fillWidth: true
                            Layout.columnSpan: page.compactLayout || workspaceGrid.columns === 2 ? 1 : 2
                            heading: qsTr("Stored detection summary — first alert page")
                            description: page.dashboardModel.detectionSummary
                        }
                    }
                    Controls.Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: qsTr("Stored summaries require explicit manager authorization and a manual refresh. Each page holds at most eight records; counts are not global totals, incident counts or live rates. Snapshots expire within 30 seconds and are cleared when leaving Dashboard.")
                    }
                }
                ColumnLayout {
                    id: chartPanel
                    visible: page.workspaceModel.charts
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.alignment: Qt.AlignTop
                    Layout.preferredWidth: workspaceGrid.columns === 2 ? (content.width - tokens.spaceM) * (100 - page.workspaceModel.ratio) / 100 : content.width
                    spacing: tokens.panelGap
                    Controls.Label {
                        Layout.fillWidth: true
                        text: qsTr("Stored security visualizations")
                        font.pixelSize: tokens.sectionSize
                        font.weight: Font.DemiBold
                        Accessible.role: Accessible.Heading
                    }
                    Controls.Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: qsTr("Counts from the same returned pages only. Rings show composition; bars retain a fixed 0–8 record scale. Filters affect only local charts and their derived indicators, not the stores or other views.")
                    }
                    SnapshotBars {
                        id: eventHistogram
                        outcomePalette: true
                        distributionRing: true
                        Layout.fillWidth: true
                        heading: qsTr("Event histogram — outcome")
                        labels: [qsTr("Unknown"), qsTr("Success"), qsTr("Failure")]
                        values: page.dashboardModel.eventHistogram
                    }
                    Controls.Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        text: qsTr("Activity by receiver age relative to the newest receiver timestamp on this page. Oldest bin is open-ended; these are counts, not rates or a continuous timeline.")
                    }
                    Controls.ComboBox {
                        id: activityFilterControl
                        Layout.fillWidth: true
                        Accessible.name: qsTr("Activity outcome filter")
                        enabled: activityChart.available
                        model: [qsTr("All outcomes"), qsTr("Unknown"), qsTr("Success"), qsTr("Failure")]
                        currentIndex: page.dashboardModel.activityFilter
                        onActivated: function(index) { page.dashboardModel.activityFilter = index }
                    }
                    SnapshotBars {
                        id: activityChart
                        verticalBars: !page.compactLayout
                        Layout.fillWidth: true
                        heading: qsTr("Receiver activity trend — older to newer")
                        labels: [qsTr("3 s or more earlier"), qsTr("2 to <3 s earlier"), qsTr("1 to <2 s earlier"), qsTr("Less than 1 s earlier")]
                        values: page.dashboardModel.activityCounts
                    }
                    Controls.ComboBox {
                        id: severityFilterControl
                        Layout.fillWidth: true
                        Accessible.name: qsTr("Alert lifecycle filter")
                        enabled: severityChart.available
                        model: [qsTr("All stored alerts"), qsTr("Active only (open and acknowledged)")]
                        currentIndex: page.dashboardModel.severityFilter
                        onActivated: function(index) { page.dashboardModel.severityFilter = index }
                    }
                    SnapshotBars {
                        id: severityChart
                        severityPalette: true
                        distributionRing: true
                        Layout.fillWidth: true
                        heading: qsTr("Stored alert severity distribution")
                        labels: [qsTr("Unspecified"), qsTr("Informational"), qsTr("Low"), qsTr("Medium"), qsTr("High"), qsTr("Critical")]
                        values: page.dashboardModel.severityCounts
                    }
                }
            }

            ColumnLayout {
                id: healthPanel
                visible: page.sectionId === "dashboard" && page.dashboardTabIndex === 1 && page.workspaceModel.health
                Layout.fillWidth: true
                spacing: tokens.panelGap
                Controls.Label {
                    text: qsTr("Management daemon health")
                    font.pixelSize: tokens.sectionSize
                    font.weight: Font.DemiBold
                    Layout.fillWidth: true
                    Accessible.role: Accessible.Heading
                }
                GridLayout {
                    Layout.fillWidth: true
                    columns: page.compactLayout ? 1 : 2
                    columnSpacing: tokens.spaceM
                    rowSpacing: tokens.spaceS
                    SurfaceCard {
                        textScale: page.textScale
                        id: managerCard
                        objectName: "managerHealthCard"
                        Layout.fillWidth: true
                        Layout.preferredHeight: implicitHeight
                        heading: qsTr("Daemon status")
                        description: page.healthModel.status
                    }
                    Controls.Label {
                        Layout.columnSpan: page.compactLayout ? 1 : 2
                        text: qsTr("Read-only snapshot; refreshed every 30 seconds when configured. A disconnected service has no current health values.")
                        wrapMode: Text.WordWrap
                        Layout.fillWidth: true
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        Layout.fillWidth: true
                        Layout.preferredHeight: implicitHeight
                        id: componentCard
                        heading: qsTr("Component health")
                        description: page.healthModel.components
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        Layout.fillWidth: true
                        Layout.preferredHeight: implicitHeight
                        id: resourceCard
                        heading: qsTr("Process resources")
                        description: page.healthModel.resources
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        Layout.fillWidth: true
                        Layout.preferredHeight: implicitHeight
                        id: errorCard
                        heading: qsTr("Operational counters — not incidents")
                        description: page.healthModel.errors
                    }
                }
            }

            Loader {
                active: page.sectionId === "assets" || (page.sectionId === "dashboard" && page.dashboardTabIndex === 0)
                visible: active
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                sourceComponent: NetworkIntelligence {
                    intelligence: page.networkIntelligenceModel
                    textScale: page.textScale
                    compact: page.sectionId === "dashboard"
                }
            }

            Loader {
                id: relationshipLoader
                active: page.sectionId === "assets"
                visible: active
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                sourceComponent: NetworkRelationships {
                    liveLanModel: page.liveLanModel
                    healthModel: page.healthModel
                    textScale: page.textScale
                }
            }

            ColumnLayout {
                id: agentPanel
                visible: page.sectionId === "assets"
                Layout.fillWidth: true
                spacing: tokens.panelGap
                Controls.Label {
                    text: qsTr("Enrollment & Agent Management")
                    font.pixelSize: tokens.sectionSize
                    font.weight: Font.DemiBold
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    Accessible.role: Accessible.Heading
                }
                Kirigami.InlineMessage {
                    visible: true
                    type: Kirigami.MessageType.Information
                    text: qsTr("Read-only inspection of the explicitly selected manager registry. Approval is not certificate validity, connection health or monitoring authorization.")
                    Layout.fillWidth: true
                }
                GridLayout {
                    Layout.fillWidth: true
                    columns: page.compactLayout ? 1 : page.width >= 1200 * page.textScale ? 3 : 2
                    columnSpacing: tokens.spaceM
                    rowSpacing: tokens.spaceS
                    SurfaceCard {
                        textScale: page.textScale
                        id: agentRegistryCard
                        Layout.fillWidth: true
                        heading: qsTr("Enrollment registry")
                        description: page.healthModel.agentRegistryStatus
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        id: approvedAgentsCard
                        Layout.fillWidth: true
                        heading: qsTr("Approved endpoint identities")
                        description: page.healthModel.approvedAgents
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        id: revokedAgentsCard
                        Layout.fillWidth: true
                        heading: qsTr("Revoked endpoint identities")
                        description: page.healthModel.revokedAgents
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        Layout.fillWidth: true
                        heading: qsTr("Pending enrollments")
                        description: qsTr("Unavailable — no enrollment request collection is active. Unknown agents are not automatically enrolled.")
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        Layout.fillWidth: true
                        heading: qsTr("Certificate status")
                        description: qsTr("Unavailable — registry approval does not establish current certificate validity. No live certificate observations are published.")
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        Layout.fillWidth: true
                        heading: qsTr("Agent connection health")
                        description: qsTr("Unavailable — the manager does not host operational agent sessions. The global daemon heartbeat is local service health only.")
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        Layout.fillWidth: true
                        heading: qsTr("Administrative actions")
                        description: qsTr("Approval, rotation and revocation require the authorized offline enrollment tool. This desktop connection has read-only authority; no administrative actions are available here.")
                    }
                }
            }

            ColumnLayout {
                id: telemetryPanel
                visible: page.sectionId === "assets" || (page.sectionId === "dashboard" && page.dashboardTabIndex === 2 && page.workspaceModel.telemetry)
                Layout.fillWidth: true
                spacing: tokens.panelGap
                Controls.Label {
                    text: qsTr("Local Endpoint Telemetry Status")
                    font.pixelSize: tokens.sectionSize
                    font.weight: Font.DemiBold
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    Accessible.role: Accessible.Heading
                }
                Kirigami.InlineMessage {
                    visible: true
                    type: Kirigami.MessageType.Information
                    text: qsTr("One explicitly attached local agent report stream. Not tied to enrolled identities; no operational delivery or network coverage is established.")
                    Layout.fillWidth: true
                }
                GridLayout {
                    Layout.fillWidth: true
                    columns: page.compactLayout ? 1 : 2
                    columnSpacing: tokens.spaceM
                    rowSpacing: tokens.spaceS
                    SurfaceCard {
                        textScale: page.textScale
                        id: telemetryStatusCard
                        Layout.fillWidth: true
                        heading: qsTr("Local report stream")
                        description: page.healthModel.telemetryStatus
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        id: telemetryCollectorCard
                        Layout.fillWidth: true
                        heading: qsTr("Selected collector")
                        description: page.healthModel.telemetryCollector
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        id: telemetryHealthCard
                        Layout.fillWidth: true
                        heading: qsTr("Collection health")
                        description: page.healthModel.telemetryHealth
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        id: telemetryRateCard
                        Layout.fillWidth: true
                        heading: qsTr("Local observation rate — not incidents")
                        description: page.healthModel.telemetryRate
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        id: telemetryQueueCard
                        Layout.fillWidth: true
                        heading: qsTr("Offline telemetry buffer")
                        description: page.healthModel.telemetryQueue
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        id: telemetryFailureCard
                        Layout.fillWidth: true
                        heading: qsTr("Collection failure status")
                        description: page.healthModel.telemetryFailure
                    }
                }
            }

            Loader {
                id: storagePanelLoader
                active: page.sectionId === "settings"
                visible: active
                Layout.fillWidth: true
                sourceComponent: Component {
                    StoragePanel { storageModel: page.storageModel; textScale: page.textScale }
                }
            }

            Item {
                objectName: "settingsNetworkSeparator"
                visible: page.sectionId === "settings"
                Layout.fillWidth: true
                Layout.preferredHeight: 2 * tokens.spaceL + 1
                Accessible.ignored: true
                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    height: 1
                    color: Qt.rgba(Kirigami.Theme.textColor.r, Kirigami.Theme.textColor.g,
                                   Kirigami.Theme.textColor.b, 0.28)
                }
            }

            ColumnLayout {
                id: scopePanel
                visible: page.sectionId === "settings"
                Layout.fillWidth: true
                spacing: tokens.panelGap
                Controls.Label {
                    text: qsTr("LAN Scope & Network Authorization")
                    font.pixelSize: tokens.sectionSize
                    font.weight: Font.DemiBold
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    Accessible.role: Accessible.Heading
                }
                Kirigami.InlineMessage {
                    visible: true
                    type: Kirigami.MessageType.Information
                    text: qsTr("Read-only manager policy inspection. Local LAN session observation uses its separate explicit authorization dialog.")
                    Layout.fillWidth: true
                }
                Controls.Button {
                    id: localLanButton
                    objectName: "settingsLocalLanButton"
                    visible: page.sectionId === "settings" && page.liveLanModel.sessionEnabled
                    enabled: visible
                    Layout.alignment: Qt.AlignLeft
                    Layout.minimumHeight: tokens.touchTarget
                    text: qsTr("Local LAN")
                    Accessible.name: qsTr("Local LAN observation controls and details")
                    onClicked: page.localLanRequested()
                }
                GridLayout {
                    Layout.fillWidth: true
                    columns: page.compactLayout ? 1 : 2
                    columnSpacing: tokens.spaceM
                    rowSpacing: tokens.spaceS
                    SurfaceCard {
                        textScale: page.textScale
                        id: scopeStateCard
                        Layout.fillWidth: true
                        Layout.preferredHeight: implicitHeight
                        heading: qsTr("Policy state")
                        description: page.healthModel.scopeState
                        iconName: "security-high"
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        id: scopeNetworksCard
                        Layout.fillWidth: true
                        Layout.preferredHeight: implicitHeight
                        heading: qsTr("Approved networks and endpoints")
                        description: page.healthModel.scopeNetworks
                        iconName: "network-wired"
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        id: scopeInterfacesCard
                        Layout.fillWidth: true
                        Layout.preferredHeight: implicitHeight
                        heading: qsTr("Approved interfaces")
                        description: page.healthModel.scopeInterfaces
                        iconName: "network-wired"
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        id: scopeDenialsCard
                        Layout.fillWidth: true
                        Layout.preferredHeight: implicitHeight
                        heading: qsTr("Denied-connection diagnostics")
                        description: page.healthModel.scopeDenials
                        iconName: "dialog-information"
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        Layout.fillWidth: true
                        Layout.preferredHeight: implicitHeight
                        heading: qsTr("Policy requirements — not active approvals")
                        description: qsTr("Agent transport requires explicit numeric IPv4/IPv6 scope, identity, TCP port, approved interface and current verified direct-route evidence. Passive monitoring and public intelligence have separate authorization requirements. A healthy daemon is not proof of firewall enforcement or monitoring coverage.")
                        iconName: "dialog-information"
                    }
                    Controls.Label {
                        Layout.columnSpan: page.compactLayout ? 1 : 2
                        text: qsTr("Runtime information uses the existing verified health snapshot (refreshed every 30 seconds). No manager configuration writes, active network scans or firewall changes are available from this page.")
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                    }
                }
            }

            ColumnLayout {
                id: workspaceControls
                visible: page.sectionId === "dashboard" && page.dashboardTabIndex === 3
                Layout.fillWidth: true
                spacing: tokens.spaceS
                Controls.Label {
                    text: qsTr("Analyst workspace")
                    font.pixelSize: tokens.sectionSize
                    Layout.fillWidth: true
                    Accessible.role: Accessible.Heading
                }
                GridLayout {
                    Layout.fillWidth: true
                    columns: page.compactLayout ? 1 : 3
                    Controls.Button {
                        text: qsTr("Balanced / reset")
                        onClicked: page.workspaceModel.configure(50, true, true, true)
                    }
                    Controls.Button {
                        id: evidencePreset
                        text: qsTr("Evidence focus")
                        onClicked: page.workspaceModel.configure(40, true, false, false)
                    }
                    Controls.Button {
                        text: qsTr("Operations focus")
                        onClicked: page.workspaceModel.configure(60, false, true, true)
                    }
                }
                Controls.Label {
                    text: qsTr("Overview panel width (%) — applies in wide two-panel mode")
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                }
                Controls.SpinBox {
                    id: workspaceRatio
                    from: 30
                    to: 70
                    stepSize: 5
                    value: page.workspaceModel.ratio
                    Accessible.name: qsTr("Overview panel width percent")
                    onValueModified: page.workspaceModel.configure(workspaceRatio.value, page.workspaceModel.charts, page.workspaceModel.health, page.workspaceModel.telemetry)
                }
                Controls.CheckBox {
                    id: showCharts
                    text: qsTr("Show stored visualizations")
                    checked: page.workspaceModel.charts
                    onToggled: page.workspaceModel.configure(page.workspaceModel.ratio, showCharts.checked, page.workspaceModel.health, page.workspaceModel.telemetry)
                }
                Controls.CheckBox {
                    id: showHealth
                    text: qsTr("Show detailed daemon health")
                    checked: page.workspaceModel.health
                    onToggled: page.workspaceModel.configure(page.workspaceModel.ratio, page.workspaceModel.charts, showHealth.checked, page.workspaceModel.telemetry)
                }
                Controls.CheckBox {
                    id: showTelemetry
                    text: qsTr("Show local endpoint telemetry")
                    checked: page.workspaceModel.telemetry
                    onToggled: page.workspaceModel.configure(page.workspaceModel.ratio, page.workspaceModel.charts, page.workspaceModel.health, showTelemetry.checked)
                }
                Controls.Button {
                    id: saveWorkspace
                    text: qsTr("Save workspace layout")
                    onClicked: page.workspaceModel.save()
                }
                Controls.Label {
                    text: page.workspaceModel.status
                    font.weight: Font.DemiBold
                    textFormat: Text.PlainText
                    Accessible.name: text
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                }
            }

            Loader {
                objectName: "detectionCapabilityLoader"
                active: page.sectionId === "detections"
                visible: active
                asynchronous: false
                Layout.fillWidth: true
                sourceComponent: GridLayout {
                    objectName: "detectionCapabilityGrid"
                    columns: page.compactLayout ? 1 : 3
                    SurfaceCard {
                        textScale: page.textScale
                        Layout.fillWidth: true
                        heading: qsTr("Rule evaluation")
                        description: qsTr("Offline deterministic detection is implemented. Live rule execution and activity metrics are unavailable.")
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        Layout.fillWidth: true
                        heading: qsTr("Technique context")
                        description: qsTr("Versioned technique mappings are context only. No operational coverage or verified ATT&CK activity is established.")
                    }
                    SurfaceCard {
                        textScale: page.textScale
                        Layout.fillWidth: true
                        heading: qsTr("Evidence review")
                        description: qsTr("Open Alerts or Investigations and explicitly request authorized stored records. No new evidence is fetched here.")
                    }
                }
            }

            ColumnLayout {
                visible: (page.sectionId === "dashboard" && page.dashboardTabIndex === 0) || page.sectionId === "events"
                         || page.sectionId === "alerts" || page.sectionId === "investigations" || page.sectionId === "detections"
                Layout.fillWidth: true
                spacing: tokens.spaceS
                Controls.Label {
                    text: qsTr("Evidence views — open a destination, then explicitly request its data. No record or authority is transferred.")
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                }
                GridLayout {
                    columns: page.compactLayout ? 1 : 3
                    Layout.fillWidth: true
                    Controls.Button {
                        id: openEventsView
                        text: qsTr("Open Events")
                        enabled: page.sectionId !== "events"
                        onClicked: page.searchDestinationRequested("events")
                    }
                    Controls.Button {
                        id: openAlertsView
                        text: qsTr("Open Alerts")
                        enabled: page.sectionId !== "alerts"
                        onClicked: page.searchDestinationRequested("alerts")
                    }
                    Controls.Button {
                        id: openTimelineView
                        text: qsTr("Open Investigations")
                        enabled: page.sectionId !== "investigations"
                        onClicked: page.searchDestinationRequested("investigations")
                    }
                }
            }

            Kirigami.InlineMessage {
                type: Kirigami.MessageType.Information
                visible: page.sectionId !== "dashboard" || page.dashboardTabIndex === 0
                text: qsTr("Not operational — local aggregate status and approved stored events and alerts may be shown; live remote telemetry is unavailable.")
                Layout.fillWidth: true
            }
            Controls.Label {
                visible: page.sectionId !== "dashboard" || page.dashboardTabIndex === 0
                text: page.relationshipPanel && page.relationshipPanel.demoActive
                    ? qsTr("The labeled relationship demonstration is fictional. Service health is not evidence of network protection.")
                    : qsTr("No devices, alerts, detections, or incidents are simulated. Service health is not evidence of network protection.")
                font.pixelSize: tokens.captionSize
                color: Kirigami.Theme.textColor
                wrapMode: Text.WordWrap
                Layout.fillWidth: true
            }

            Flow {
                id: cards
                visible: page.sectionId !== "dashboard" || page.dashboardTabIndex === 0
                spacing: tokens.spaceM
                Layout.fillWidth: true
                Layout.preferredHeight: childrenRect.height
                SurfaceCard {
                    textScale: page.textScale
                    width: cards.width > tokens.compactBreakpoint
                           ? (cards.width - cards.spacing) / 2 : cards.width
                    heading: qsTr("Implementation status")
                    description: qsTr("Development collectors and storage are implemented. Live ingestion and detection remain unavailable. Manager health is available through local IPC.")
                    iconName: "dialog-information"
                }
                SurfaceCard {
                    textScale: page.textScale
                    width: cards.width > tokens.compactBreakpoint
                           ? (cards.width - cards.spacing) / 2 : cards.width
                    heading: qsTr("Monitoring coverage")
                    description: qsTr("Unavailable. Missing telemetry is not evidence of a safe network or an absence of threats.")
                    iconName: "network-disconnect"
                }
            }

            Item {
                objectName: "settingsPreferencesSeparator"
                visible: page.sectionId === "settings"
                Layout.fillWidth: true
                Layout.preferredHeight: 2 * tokens.spaceL + 1
                Accessible.ignored: true
                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    height: 1
                    color: Qt.rgba(Kirigami.Theme.textColor.r, Kirigami.Theme.textColor.g,
                                   Kirigami.Theme.textColor.b, 0.28)
                }
            }

            ColumnLayout {
                id: preferencesPanel
                visible: page.sectionId === "settings"
                Layout.fillWidth: true
                spacing: tokens.spaceS
                Controls.Label {
                    text: qsTr("Notifications — current session")
                    font.pixelSize: tokens.sectionSize
                    font.weight: Font.DemiBold
                    Accessible.role: Accessible.Heading
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                }
                Controls.CheckBox {
                    id: notificationToggle
                    text: qsTr("Keep session notification history")
                    Accessible.name: text
                    checked: page.alertModel.notificationsEnabled
                    onToggled: page.alertModel.notificationsEnabled = checked
                    Layout.fillWidth: true
                }
                Controls.CheckBox {
                    id: attentionToggle
                    text: qsTr("Allow desktop window attention")
                    Accessible.name: text
                    checked: page.alertModel.attentionEnabled
                    onToggled: page.alertModel.attentionEnabled = checked
                    Layout.fillWidth: true
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("Both are off by default and reset at restart. Window attention is optional and platform-dependent; no desktop notification content is sent. History holds at most eight generic notices, including storage capacity changes, not alert results or evidence. Disabling history clears it.")
                }
                Controls.Label {
                    id: historyLabel
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    text: page.alertModel.notificationCount > 0 ? page.alertModel.notificationHistoryText : qsTr("No retained notices.")
                    Accessible.name: text
                }
                Controls.Button {
                    id: clearHistoryButton
                    text: qsTr("Clear notification history")
                    enabled: page.alertModel.notificationCount > 0
                    onClicked: page.alertModel.clearNotificationHistory()
                }
                Controls.Label {
                    text: qsTr("Accessibility — current session")
                    font.pixelSize: tokens.sectionSize
                    font.weight: Font.DemiBold
                    Accessible.role: Accessible.Heading
                    Layout.fillWidth: true
                }
                Controls.Label {
                    text: qsTr("Magnify the startup platform font for this session.")
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                }
                Controls.ComboBox {
                    id: scaleControl
                    Accessible.name: qsTr("Application text size")
                    Layout.fillWidth: true
                    model: [qsTr("100% — platform default"), qsTr("125%"), qsTr("150%")]
                    currentIndex: page.textScalePercent === 150 ? 2 : page.textScalePercent === 125 ? 1 : 0
                    onActivated: function(index) { page.textScaleRequested(index === 2 ? 150 : index === 1 ? 125 : 100) }
                }
                Controls.CheckBox {
                    id: motionToggle
                    objectName: "settingsReduceMotion"
                    Layout.fillWidth: true
                    text: qsTr("Reduce motion")
                    Accessible.name: text
                    checked: page.reduceMotion
                    onToggled: page.reduceMotionRequested(checked)
                    Controls.ToolTip.visible: hovered
                    Controls.ToolTip.text: qsTr("Session only. Platform-disabled motion stays disabled.")
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("Reduced motion is enabled by default and resets at restart. Platform-disabled motion stays disabled.")
                }
                Controls.Label {
                    text: qsTr("Keyboard: Tab / Shift+Tab moves focus; F6 moves to page content; Shift+F6 moves to navigation. Ctrl+1–7 opens sections. On record lists, Up / Down moves the cursor; Enter inspects the highlighted row. Page Up / Page Down scrolls page content.")
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                }

                Controls.Label {
                    text: qsTr("Visual system reference — examples only")
                    font.pixelSize: tokens.sectionSize
                    font.weight: Font.DemiBold
                    Layout.fillWidth: true
                }
                Controls.Label {
                    text: qsTr("The application follows the active Qt/KDE system palette, including light and dark appearance. These are severity color samples, not real alerts.")
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
                Flow {
                    id: paletteSamples
                    spacing: tokens.spaceS
                    Layout.fillWidth: true
                    Layout.preferredHeight: childrenRect.height
                    SeverityBadge { textScale: page.textScale; level: "critical" }
                    SeverityBadge { textScale: page.textScale; level: "high" }
                    SeverityBadge { textScale: page.textScale; level: "medium" }
                    SeverityBadge { textScale: page.textScale; level: "low" }
                    SeverityBadge { textScale: page.textScale; level: "unknown" }
                }
                Controls.Label {
                    text: qsTr("Severity is distinct from monitoring availability and source confidence. No alerts are loaded.")
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                }
            }

            Controls.Label {
                text: qsTr("KnetSentry · Analyst workspace")
                font.pixelSize: tokens.captionSize
                color: Kirigami.Theme.textColor
                Layout.fillWidth: true
                topPadding: tokens.spaceL
            }
        }
    }
}
