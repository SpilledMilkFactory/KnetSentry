// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.spilledmilkfactory.KnetSentry

// M2.6: read-only daemon health; no live SIEM telemetry sources.
Kirigami.ApplicationWindow {
    id: window
    // Session-only magnification of the platform font, not a security setting.
    required property int platformFontPixels
    property int textScalePercent: 100
    readonly property real effectiveTextScale: font.pixelSize / 14.0
    function applyTextScale(percent: int): void {
        if (percent === 100 || percent === 125 || percent === 150)
            textScalePercent = percent
    }
    font.pixelSize: Math.round(platformFontPixels * textScalePercent / 100.0)
    readonly property Controls.Button navigationFocusControl: {
        switch (activeSection) {
        case "assets": return assetsNavigationButton
        case "events": return eventsNavigationButton
        case "detections": return detectionsNavigationButton
        case "alerts": return alertsNavigationButton
        case "investigations": return investigationsNavigationButton
        case "settings": return wideSettingsButton
        default: return wideDashboardButton
        }
    }
    readonly property int scaledBodySize: designTokens.bodySize
    onActiveFocusItemChanged: {
        if (currentSectionPage && activeFocusItem)
            currentSectionPage.revealKeyboardFocus(activeFocusItem)
    }
    Shortcut {
        sequence: "F6"
        onActivated: {
            if (window.currentSectionPage)
                window.currentSectionPage.focusPrimary()
        }
    }
    Shortcut {
        sequence: "Shift+F6"
        onActivated: {
            if (window.wallboardFullscreen)
                fullscreenButton.forceActiveFocus(Qt.BacktabFocusReason)
            else
                window.navigationFocusControl.forceActiveFocus(Qt.BacktabFocusReason)
        }
    }
    required property StoragePreviewModel storageModel
    required property TimelineModel timelineModel
    SearchViews { id: savedSearchViews }
    readonly property Controls.Button timelineRefreshButton: currentSectionPage ? currentSectionPage.timelineRefreshButton : null
    readonly property int currentTimelineCount: currentSectionPage ? currentSectionPage.timelineCount : 0
    readonly property string currentTimelineDetail: currentSectionPage ? currentSectionPage.timelineDetail : ""
    readonly property string currentTimelineEvidence: currentSectionPage ? currentSectionPage.timelineEvidence : ""
    required property WorkspaceModel workspaceModel
    required property DashboardModel dashboardModel
    readonly property Controls.Button workspaceEvidenceButton: currentSectionPage ? currentSectionPage.workspaceEvidenceButton : null
    readonly property Controls.Button workspaceSaveButton: currentSectionPage ? currentSectionPage.workspaceSaveButton : null
    readonly property Controls.SpinBox workspaceResizeControl: currentSectionPage ? currentSectionPage.workspaceResizeControl : null
    readonly property bool workspaceHealthVisible: currentSectionPage ? currentSectionPage.workspaceHealthVisible : false
    readonly property bool workspaceTelemetryVisible: currentSectionPage ? currentSectionPage.telemetryVisible : false
    readonly property int workspaceColumns: currentSectionPage ? currentSectionPage.workspaceColumns : 0
    readonly property real workspaceOverviewWidth: currentSectionPage ? currentSectionPage.workspaceOverviewWidth : 0
    readonly property real workspaceChartWidth: currentSectionPage ? currentSectionPage.workspaceChartWidth : 0
    readonly property bool workspaceChartsVisible: currentSectionPage ? currentSectionPage.workspaceChartsVisible : false
    required property ServiceHealthModel healthModel
    required property AlertModel alertModel
    required property EventExplorerModel eventModel
    required property NetworkIntelligenceModel networkIntelligenceModel
    required property DaemonControl daemonControl
    required property LiveLanModel liveLanModel
    function openLocalLan(): void {
        if (window.liveLanModel.sessionEnabled)
            liveLanDialog.open()
    }
    Component.onCompleted: window.openLocalLan()
    Controls.Dialog {
        id: liveLanDialog
        title: qsTr("Local LAN observation — session authorization")
        modal: true
        width: Math.min(740, window.width - 40)
        height: Math.min(620, window.height - 40)
        anchors.centerIn: parent
        standardButtons: Controls.Dialog.Close
        onOpened: {
            if (!window.liveLanModel.active)
                window.liveLanModel.refreshChoices()
        }
        contentItem: Controls.ScrollView {
            id: liveScroll
            clip: true
            contentWidth: liveScroll.availableWidth
            ColumnLayout {
                width: liveScroll.availableWidth
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("Select only an interface and private IPv4 subnet you are authorized to monitor. Read-only kernel metadata by default; no active scans, payload collection or remote agents. Optional passive header sampling requires a separately provisioned helper. The interface byte counters cover all traffic on that interface. Approval lasts until Stop, close, or topology change.")
                }
                Controls.ComboBox {
                    id: liveScope
                    Layout.fillWidth: true
                    visible: !window.liveLanModel.active
                    model: window.liveLanModel.choices
                    Accessible.name: qsTr("Authorized interface and subnet")
                }
                Controls.Label {
                    Layout.fillWidth: true
                    visible: !window.liveLanModel.active && window.liveLanModel.choices.length === 0
                    wrapMode: Text.WordWrap
                    text: qsTr("No eligible interface found. Refresh after connecting to your authorized LAN.")
                }
                Controls.CheckBox {
                    id: passiveConsent
                    Layout.fillWidth: true
                    visible: !window.liveLanModel.active
                    checked: false
                    onVisibleChanged: { if (visible) checked = false }
                    text: qsTr("Also approve passive IPv4 header sampling for this host, including outside-prefix peers")
                    Accessible.name: text
                }
                Controls.CheckBox {
                    id: evidenceConsent
                    Layout.fillWidth: true
                    visible: !window.liveLanModel.active
                    checked: false
                    onVisibleChanged: { if (visible) checked = false }
                    text: qsTr("Also retain aggregate evidence in ~/.knetsentry-live-evidence")
                    Accessible.name: text
                }
                Controls.Label {
                    Layout.fillWidth: true
                    visible: !window.liveLanModel.active && evidenceConsent.checked
                    wrapMode: Text.WordWrap
                    text: qsTr("Requires an existing private local directory (0700). Retains selected local IPv4 scope, timestamps and aggregate counts after Stop; enables limited local review rules and a private journal of transitions (stops on quota refusal at 512). No peer addresses or payloads. Rotates after 8192 records per segment; stops at 131072 total records. No automatic deletion.")
                }
                RowLayout {
                    Layout.fillWidth: true
                    Controls.Button {
                        text: qsTr("Refresh interfaces")
                        visible: !window.liveLanModel.active
                        onClicked: window.liveLanModel.refreshChoices()
                    }
                    Controls.Button {
                        text: qsTr("Approve & start observations")
                        visible: !window.liveLanModel.active
                        enabled: window.liveLanModel.ready && liveScope.currentIndex >= 0
                        onClicked: window.liveLanModel.approve(liveScope.currentIndex, passiveConsent.checked, evidenceConsent.checked)
                    }
                    Controls.Button {
                        text: qsTr("Stop observations")
                        visible: window.liveLanModel.active
                        onClicked: window.liveLanModel.stop()
                    }
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    text: window.liveLanModel.summary
                }
                Controls.Label {
                    Layout.fillWidth: true
                    visible: window.liveLanModel.active
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    text: window.liveLanModel.details
                }
                Controls.Label {
                    Layout.fillWidth: true
                    visible: window.liveLanModel.active
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    text: window.liveLanModel.passiveSummary
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    text: window.liveLanModel.evidenceSummary
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    font.bold: window.liveLanModel.detectionAttention
                    text: window.liveLanModel.detectionSummary
                    Accessible.name: text
                }
                Controls.Button {
                    visible: window.liveLanModel.canAcknowledgeKernel
                    text: qsTr("Acknowledge current TCP review")
                    onClicked: window.liveLanModel.acknowledgeReview(false)
                }
                Controls.Button {
                    visible: window.liveLanModel.canAcknowledgePassive
                    text: qsTr("Acknowledge current passive review")
                    onClicked: window.liveLanModel.acknowledgeReview(true)
                }
                Controls.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.WordWrap
                    text: qsTr("Partial local visibility only. Local review findings are not verified incidents. No security posture verdict, verified asset identity or complete LAN coverage.")
                }
            }
        }
    }
    readonly property alias toolbarStartButton: startButton
    readonly property alias toolbarStopButton: stopButton
    readonly property int toolbarTone: window.daemonControl.tone
    readonly property bool toolbarPulse: window.daemonControl.pulse
    // Session-only, fail-safe opt-in. Respect the platform's duration hint as
    // well as the operator's choice; never animate security-relevant data.
    property bool reduceMotion: true
    readonly property int platformMotionDuration: Kirigami.Units.shortDuration
    readonly property int motionDuration: reduceMotion || platformMotionDuration <= 1
        ? 0 : (platformMotionDuration < designTokens.durationFast ? platformMotionDuration : designTokens.durationFast)
    readonly property bool motionAllowed: motionDuration > 0 && visible && visibility !== Window.Minimized
    readonly property bool navigationAnimationRunning: navigationMotion.running
    readonly property bool loadingAnimationRunning: loadingMotion.running
    readonly property bool displayedHealthPulse: heartbeat.activePulse
    readonly property bool coverageBandVisible: coverageBand.visible
    readonly property bool wallboardActive: activeSection === "dashboard" && currentSectionPage !== null && currentSectionPage.wallboardActive
    property bool wallboardFullscreen: false
    property bool wallboardWasMaximized: false
    function leaveWallboardFullscreen(): void {
        if (!wallboardFullscreen)
            return
        wallboardFullscreen = false
        if (wallboardWasMaximized)
            window.showMaximized()
        else
            window.showNormal()
    }
    function toggleWallboardFullscreen(): void {
        if (wallboardFullscreen) {
            leaveWallboardFullscreen()
        } else if (wallboardActive && (visibility === Window.Windowed || visibility === Window.Maximized)) {
            wallboardWasMaximized = visibility === Window.Maximized
            wallboardFullscreen = true
            window.showFullScreen()
        }
    }
    onWallboardActiveChanged: {
        if (!wallboardActive)
            leaveWallboardFullscreen()
    }
    onVisibilityChanged: {
        // A window-manager exit must also reset the session flag.
        if (wallboardFullscreen && visibility !== Window.FullScreen)
            wallboardFullscreen = false
    }
    Shortcut {
        sequence: "Escape"
        enabled: window.wallboardFullscreen
        onActivated: window.leaveWallboardFullscreen()
    }
    readonly property alias primaryHeaderControl: primaryHeader
    readonly property alias globalStatusBarControl: globalStatusBar
    readonly property alias managerStatusGroup: managerStatusControls
    readonly property alias managerIndicatorControl: indicator
    readonly property alias localObservationControl: localObservation
    readonly property bool localLanDialogVisible: liveLanDialog.visible
    readonly property Controls.Button localLanControl: activeSection === "settings" && currentSectionPage
        ? currentSectionPage.localLanControl : null
    readonly property string monitoringStatusText: liveLanModel.active
        ? qsTr("Local observations active — complete detection and full LAN coverage unavailable")
        : qsTr("Monitoring is not active — daemon health is not security coverage")
    readonly property alias fullscreenControl: fullscreenButton
    readonly property alias primaryNavigationControl: wideNavigation
    readonly property bool primaryNavigationVisible: wideNavigation.visible
    readonly property bool wideNavigationVisible: wideNavigation.visible && wideNavigation.columns === 7
    readonly property int primaryNavigationColumns: wideNavigation.columns
    readonly property alias wideSettingsNavigationControl: wideSettingsButton
    readonly property alias wideDashboardNavigationControl: wideDashboardButton
    readonly property alias assetsNavigationControl: assetsNavigationButton
    readonly property alias eventsNavigationControl: eventsNavigationButton
    readonly property alias detectionsNavigationControl: detectionsNavigationButton
    readonly property alias alertsNavigationControl: alertsNavigationButton
    readonly property alias investigationsNavigationControl: investigationsNavigationButton
    readonly property list<int> dashboardSeveritySnapshot: dashboardModel.severityCounts
    readonly property int dashboardPageHighCritical: activeSection === "dashboard"
        && !dashboardModel.busy && dashboardSeveritySnapshot.length === 6
        ? dashboardSeveritySnapshot[4] + dashboardSeveritySnapshot[5] : -1
    readonly property list<int> wallboardSeveritySnapshot: dashboardModel.wallboardActiveSeverities
    readonly property int displayedHighCritical: wallboardActive
        ? (wallboardSeveritySnapshot.length === 6 ? wallboardSeveritySnapshot[4] + wallboardSeveritySnapshot[5] : -1)
        : dashboardPageHighCritical
    readonly property bool operationFeedbackVisible: requestFeedback.visible
    readonly property string operationFeedbackText: requestLabel.text
    readonly property Controls.CheckBox reduceMotionControl: currentSectionPage && activeSection === "settings"
        ? currentSectionPage.reduceMotionControl : null
    readonly property bool operationPending: (activeSection === "dashboard" && dashboardModel.busy)
        || (activeSection === "events" && eventModel.busy)
        || (activeSection === "alerts" && alertModel.busy)
        || (activeSection === "investigations" && timelineModel.busy)
    onMotionAllowedChanged: {
        if (!motionAllowed && navigationMotion)
            navigationMotion.stop()
    }
    objectName: "knetSentryMainWindow"
    title: qsTr("KnetSentry — %1").arg(activeSectionTitle)
    // Default client size in logical pixels; do not maximize or enter fullscreen.
    width: 1920
    height: 1080
    minimumWidth: 700
    minimumHeight: 480
    visible: true

    DesignTokens { id: designTokens; textScale: window.effectiveTextScale }
    readonly property string visualSystemVersion: designTokens.version
    readonly property bool visualTokensValid: designTokens.spaceXs < designTokens.spaceS
                                              && designTokens.spaceS < designTokens.spaceL
                                              && designTokens.touchTarget >= 40
                                              && !designTokens.animateStatusChanges
    readonly property SectionPage currentSectionPage: pageStack.currentItem as SectionPage
    readonly property string currentPageVisualSystem: currentSectionPage
                                                       ? currentSectionPage.visualSystemVersion : ""
    readonly property bool currentPageCompact: currentSectionPage
                                               ? currentSectionPage.compactLayout : false

    // Public, non-privileged navigation state. Used by the headless C++
    // integration test to exercise exactly the same routing as primary navigation buttons.
    property string activeSection: "dashboard"
    function updateCapacityVisibility(): void {
        if (window.storageModel)
            window.storageModel.setCapacityVisible(window.visible && window.activeSection === "settings")
    }
    onVisibleChanged: {
        window.updateCapacityVisibility()
        if (!window.visible && window.networkIntelligenceModel)
            window.networkIntelligenceModel.clear()
    }
    onActiveSectionChanged: {
        window.updateCapacityVisibility()
        if (window.timelineModel && activeSection !== "investigations")
            window.timelineModel.clear()
        if (window.dashboardModel && activeSection !== "dashboard")
            window.dashboardModel.clear()
        if (window.alertModel && activeSection !== "alerts")
            window.alertModel.clear()
        if (window.networkIntelligenceModel && activeSection !== "assets" && activeSection !== "dashboard")
            window.networkIntelligenceModel.clear()
        if (window.eventModel && activeSection !== "events")
            window.eventModel.clear()
    }
    property string navigationRequest: ""
    readonly property string currentDashboardEvents: currentSectionPage ? currentSectionPage.dashboardEvents : ""
    readonly property string currentDashboardAlerts: currentSectionPage ? currentSectionPage.dashboardAlerts : ""
    readonly property string currentDashboardDetections: currentSectionPage ? currentSectionPage.dashboardDetections : ""
    readonly property string currentDashboardHistogramCounts: currentSectionPage ? currentSectionPage.dashboardHistogramCounts : ""
    readonly property string currentDashboardActivityCounts: currentSectionPage ? currentSectionPage.dashboardActivityCounts : ""
    readonly property string currentDashboardSeverityCounts: currentSectionPage ? currentSectionPage.dashboardSeverityCounts : ""
    readonly property Controls.ComboBox dashboardActivityFilter: currentSectionPage ? currentSectionPage.dashboardActivityFilter : null
    readonly property Controls.ComboBox dashboardSeverityFilter: currentSectionPage ? currentSectionPage.dashboardSeverityFilter : null
    readonly property Controls.Button dashboardRefreshButton: currentSectionPage ? currentSectionPage.dashboardRefreshButton : null
    readonly property string currentPageHealthStatus: currentSectionPage
        ? currentSectionPage.displayedHealthStatus : ""
    readonly property string currentPageHealthResources: currentSectionPage
        ? currentSectionPage.displayedHealthResources : ""
    readonly property string currentPageHealthErrors: currentSectionPage
        ? currentSectionPage.displayedHealthErrors : ""
    readonly property string currentPageHealthComponents: currentSectionPage
        ? currentSectionPage.displayedHealthComponents : ""
    readonly property bool currentPageAgentRosterVisible: currentSectionPage ? currentSectionPage.agentRosterVisible : false
    readonly property string currentPageAgentRegistry: currentSectionPage ? currentSectionPage.displayedAgentRegistry : ""
    readonly property string currentPageApprovedAgents: currentSectionPage ? currentSectionPage.displayedApprovedAgents : ""
    readonly property string currentPageRevokedAgents: currentSectionPage ? currentSectionPage.displayedRevokedAgents : ""
    readonly property bool currentPageTelemetryVisible: currentSectionPage ? currentSectionPage.telemetryVisible : false
    readonly property string currentPageTelemetryStatus: currentSectionPage ? currentSectionPage.displayedTelemetryStatus : ""
    readonly property string currentPageTelemetryCollector: currentSectionPage ? currentSectionPage.displayedTelemetryCollector : ""
    readonly property string currentPageTelemetryHealth: currentSectionPage ? currentSectionPage.displayedTelemetryHealth : ""
    readonly property string currentPageTelemetryRate: currentSectionPage ? currentSectionPage.displayedTelemetryRate : ""
    readonly property string currentPageTelemetryQueue: currentSectionPage ? currentSectionPage.displayedTelemetryQueue : ""
    readonly property string currentPageTelemetryFailure: currentSectionPage ? currentSectionPage.displayedTelemetryFailure : ""
    readonly property bool currentPageScopeVisible: currentSectionPage ? currentSectionPage.scopeVisible : false
    readonly property string currentPageScopeState: currentSectionPage ? currentSectionPage.displayedScopeState : ""
    readonly property string currentPageScopeNetworks: currentSectionPage ? currentSectionPage.displayedScopeNetworks : ""
    readonly property string currentPageScopeInterfaces: currentSectionPage ? currentSectionPage.displayedScopeInterfaces : ""
    readonly property string currentPageScopeDenials: currentSectionPage ? currentSectionPage.displayedScopeDenials : ""
    readonly property int currentAlertCount: currentSectionPage ? currentSectionPage.alertCount : 0
    readonly property string currentAlertDetail: currentSectionPage ? currentSectionPage.alertDetail : ""
    readonly property string currentAlertEvidence: currentSectionPage ? currentSectionPage.alertEvidence : ""
    readonly property Controls.Button currentAlertRefreshButton: currentSectionPage ? currentSectionPage.alertRefreshButton : null
    readonly property Controls.Button currentAlertAckButton: currentSectionPage ? currentSectionPage.alertAckButton : null
    readonly property int currentEventCount: currentSectionPage ? currentSectionPage.eventCount : 0
    readonly property string currentEventStatus: currentSectionPage ? currentSectionPage.eventStatus : ""
    readonly property string currentEventDetail: currentSectionPage ? currentSectionPage.eventDetail : ""
    readonly property Controls.Button currentEventSearchButton: currentSectionPage ? currentSectionPage.eventSearchButton : null
    readonly property Controls.Button currentEventNextButton: currentSectionPage ? currentSectionPage.eventNextButton : null
    readonly property string currentPageSection: currentSectionPage
                                                 ? currentSectionPage.sectionId : ""
    readonly property int navigationDepth: pageStack.depth
    readonly property string activeSectionTitle: {
        switch (activeSection) {
        case "dashboard": return qsTr("Dashboard")
        case "assets": return qsTr("Assets")
        case "events": return qsTr("Events")
        case "detections": return qsTr("Detections")
        case "alerts": return qsTr("Alerts")
        case "investigations": return qsTr("Investigations")
        case "settings": return qsTr("Settings")
        default: return qsTr("Unknown")
        }
    }

    function isValidSection(sectionId) {
        return ["dashboard", "assets", "events", "detections", "alerts",
                "investigations", "settings"].indexOf(sectionId) !== -1
    }

    function navigateTo(sectionId) {
        if (!isValidSection(sectionId)) {
            return false
        }
        if (activeSection === sectionId) {
            return true
        }
        // These are TOP-LEVEL destinations, not drill-down history. Replacing
        // the current page keeps the navigation stack bounded at depth one.
        // Kirigami 6.24 can warn about temporarily unparented graphics items
        // when PageRow itself instantiates a Component. Construct the Page
        // explicitly and let PageRow adopt the actual object. No warning
        // filters or global QML logging overrides are necessary.
        // Component.createObject returns QObject to QML static analysis.
        const nextPage = sectionPageComponent.createObject(null, { "sectionId": sectionId }) as SectionPage
        if (!nextPage) {
            return false
        }
        const insertedPage = pageStack.replace(nextPage)
        if (insertedPage !== nextPage) {
            nextPage.destroy()
            return false
        }
        activeSection = sectionId
        nextPage.focusPrimary()
        // Only the decorative navigation accent moves. Page replacement and
        // snapshot clearing above are synchronous and never animated here.
        if (window.motionAllowed)
            navigationMotion.restart()
        return true
    }

    onNavigationRequestChanged: {
        if (navigationRequest.length > 0) {
            navigateTo(navigationRequest)
        }
    }

    pageStack.globalToolBar.style: Kirigami.ApplicationHeaderStyle.None

    Shortcut {
        sequence: "Ctrl+1"
        onActivated: window.navigateTo("dashboard")
    }
    Shortcut {
        sequence: "Ctrl+2"
        onActivated: window.navigateTo("assets")
    }
    Shortcut {
        sequence: "Ctrl+3"
        onActivated: window.navigateTo("events")
    }
    Shortcut {
        sequence: "Ctrl+4"
        onActivated: window.navigateTo("detections")
    }
    Shortcut {
        sequence: "Ctrl+5"
        onActivated: window.navigateTo("alerts")
    }
    Shortcut {
        sequence: "Ctrl+6"
        onActivated: window.navigateTo("investigations")
    }
    Shortcut {
        sequence: "Ctrl+7"
        onActivated: window.navigateTo("settings")
    }

    Component {
        id: sectionPageComponent
        SectionPage {
            storageModel: window.storageModel
            timelineModel: window.timelineModel
            workspaceModel: window.workspaceModel
            liveLanModel: window.liveLanModel
            dashboardModel: window.dashboardModel
            healthModel: window.healthModel
            eventModel: window.eventModel
        networkIntelligenceModel: window.networkIntelligenceModel
            alertModel: window.alertModel
            searchViews: savedSearchViews
            textScale: window.effectiveTextScale
            textScalePercent: window.textScalePercent
            reduceMotion: window.reduceMotion
            onReduceMotionRequested: function(reduced) { window.reduceMotion = reduced }
            onLocalLanRequested: window.openLocalLan()
            onTextScaleRequested: function(percent) { window.applyTextScale(percent) }
            onSearchDestinationRequested: function(destination) { window.navigateTo(destination) }
        }
    }

    pageStack.initialPage: SectionPage {
        sectionId: "dashboard"
        searchViews: savedSearchViews
        textScale: window.effectiveTextScale
        textScalePercent: window.textScalePercent
        reduceMotion: window.reduceMotion
        onReduceMotionRequested: function(reduced) { window.reduceMotion = reduced }
        onLocalLanRequested: window.openLocalLan()
        onTextScaleRequested: function(percent) { window.applyTextScale(percent) }
        onSearchDestinationRequested: function(destination) { window.navigateTo(destination) }
        storageModel: window.storageModel
        timelineModel: window.timelineModel
        workspaceModel: window.workspaceModel
        liveLanModel: window.liveLanModel
        dashboardModel: window.dashboardModel
        healthModel: window.healthModel
        eventModel: window.eventModel
        networkIntelligenceModel: window.networkIntelligenceModel
        alertModel: window.alertModel
    }

    property real navigationAccentOpacity: 0
    NumberAnimation {
        id: navigationMotion
        target: window
        property: "navigationAccentOpacity"
        from: 1
        to: 0
        duration: window.motionDuration
    }
    NumberAnimation {
        id: loadingMotion
        target: loadingMarker
        property: "rotation"
        from: 0
        to: 360
        duration: 900
        loops: Animation.Infinite
        running: window.motionAllowed && window.operationPending
    }

    header: Controls.ToolBar {
        id: primaryHeader
        objectName: "primaryHeader"
        implicitHeight: Math.max(44, headerContent.implicitHeight + 8)
        ColumnLayout {
            id: headerContent
            anchors.fill: parent
            anchors.leftMargin: Kirigami.Units.smallSpacing
            anchors.rightMargin: Kirigami.Units.smallSpacing
            spacing: Kirigami.Units.smallSpacing
            GridLayout {
                id: wideNavigation
                objectName: "widePrimaryNavigation"
                visible: !window.wallboardFullscreen
                columns: window.width >= 1280 * Math.max(1, window.textScalePercent / 100.0) ? 7
                    : window.width >= 1000 * Math.max(1, window.textScalePercent / 100.0) ? 4 : 3
                rowSpacing: designTokens.spaceXs
                Layout.fillWidth: true
                columnSpacing: designTokens.spaceXs
                Controls.Button {
                    id: wideDashboardButton
                    objectName: "primaryNavigationDashboard"
                    text: qsTr("Dashboard")
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.preferredWidth: 1
                    highlighted: window.activeSection === "dashboard"
                    flat: !highlighted
                    icon.name: "view-dashboard"
                    font.weight: highlighted ? Font.DemiBold : Font.Normal
                    Layout.minimumHeight: designTokens.touchTarget
                    Accessible.description: highlighted ? qsTr("Current destination") : ""
                    Rectangle {
                        anchors.bottom: parent.bottom
                        anchors.horizontalCenter: parent.horizontalCenter
                        width: parent.width / 2
                        height: 3
                        radius: 1
                        color: Kirigami.Theme.textColor
                        visible: parent.visible && window.activeSection === "dashboard"
                        Accessible.ignored: true
                        Rectangle {
                            anchors.fill: parent
                            color: Kirigami.Theme.highlightColor
                            opacity: window.navigationAccentOpacity
                            visible: window.motionAllowed && navigationMotion.running
                            Accessible.ignored: true
                        }
                    }
                    onClicked: window.navigateTo("dashboard")
                }
                Controls.Button {
                    id: assetsNavigationButton
                    objectName: "primaryNavigationAssets"
                    text: qsTr("Assets")
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.preferredWidth: 1
                    highlighted: window.activeSection === "assets"
                    flat: !highlighted
                    icon.name: "computer"
                    font.weight: highlighted ? Font.DemiBold : Font.Normal
                    Layout.minimumHeight: designTokens.touchTarget
                    Accessible.description: highlighted ? qsTr("Current destination") : ""
                    Rectangle {
                        anchors.bottom: parent.bottom
                        anchors.horizontalCenter: parent.horizontalCenter
                        width: parent.width / 2
                        height: 3
                        radius: 1
                        color: Kirigami.Theme.textColor
                        visible: parent.visible && window.activeSection === "assets"
                        Accessible.ignored: true
                        Rectangle {
                            anchors.fill: parent
                            color: Kirigami.Theme.highlightColor
                            opacity: window.navigationAccentOpacity
                            visible: window.motionAllowed && navigationMotion.running
                            Accessible.ignored: true
                        }
                    }
                    onClicked: window.navigateTo("assets")
                }
                Controls.Button {
                    id: eventsNavigationButton
                    objectName: "primaryNavigationEvents"
                    text: qsTr("Events")
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.preferredWidth: 1
                    highlighted: window.activeSection === "events"
                    flat: !highlighted
                    icon.name: "view-list-details"
                    font.weight: highlighted ? Font.DemiBold : Font.Normal
                    Layout.minimumHeight: designTokens.touchTarget
                    Accessible.description: highlighted ? qsTr("Current destination") : ""
                    Rectangle {
                        anchors.bottom: parent.bottom
                        anchors.horizontalCenter: parent.horizontalCenter
                        width: parent.width / 2
                        height: 3
                        radius: 1
                        color: Kirigami.Theme.textColor
                        visible: parent.visible && window.activeSection === "events"
                        Accessible.ignored: true
                        Rectangle {
                            anchors.fill: parent
                            color: Kirigami.Theme.highlightColor
                            opacity: window.navigationAccentOpacity
                            visible: window.motionAllowed && navigationMotion.running
                            Accessible.ignored: true
                        }
                    }
                    onClicked: window.navigateTo("events")
                }
                Controls.Button {
                    id: detectionsNavigationButton
                    objectName: "primaryNavigationDetections"
                    text: qsTr("Detections")
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.preferredWidth: 1
                    highlighted: window.activeSection === "detections"
                    flat: !highlighted
                    icon.name: "security-high"
                    font.weight: highlighted ? Font.DemiBold : Font.Normal
                    Layout.minimumHeight: designTokens.touchTarget
                    Accessible.description: highlighted ? qsTr("Current destination") : ""
                    Rectangle {
                        anchors.bottom: parent.bottom
                        anchors.horizontalCenter: parent.horizontalCenter
                        width: parent.width / 2
                        height: 3
                        radius: 1
                        color: Kirigami.Theme.textColor
                        visible: parent.visible && window.activeSection === "detections"
                        Accessible.ignored: true
                        Rectangle {
                            anchors.fill: parent
                            color: Kirigami.Theme.highlightColor
                            opacity: window.navigationAccentOpacity
                            visible: window.motionAllowed && navigationMotion.running
                            Accessible.ignored: true
                        }
                    }
                    onClicked: window.navigateTo("detections")
                }
                Controls.Button {
                    id: alertsNavigationButton
                    objectName: "primaryNavigationAlerts"
                    text: qsTr("Alerts")
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.preferredWidth: 1
                    highlighted: window.activeSection === "alerts"
                    flat: !highlighted
                    icon.name: "notifications"
                    font.weight: highlighted ? Font.DemiBold : Font.Normal
                    Layout.minimumHeight: designTokens.touchTarget
                    Accessible.description: highlighted ? qsTr("Current destination") : ""
                    Rectangle {
                        anchors.bottom: parent.bottom
                        anchors.horizontalCenter: parent.horizontalCenter
                        width: parent.width / 2
                        height: 3
                        radius: 1
                        color: Kirigami.Theme.textColor
                        visible: parent.visible && window.activeSection === "alerts"
                        Accessible.ignored: true
                        Rectangle {
                            anchors.fill: parent
                            color: Kirigami.Theme.highlightColor
                            opacity: window.navigationAccentOpacity
                            visible: window.motionAllowed && navigationMotion.running
                            Accessible.ignored: true
                        }
                    }
                    onClicked: window.navigateTo("alerts")
                }
                Controls.Button {
                    id: investigationsNavigationButton
                    objectName: "primaryNavigationInvestigations"
                    text: qsTr("Investigations")
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.preferredWidth: 1
                    highlighted: window.activeSection === "investigations"
                    flat: !highlighted
                    icon.name: "edit-find"
                    font.weight: highlighted ? Font.DemiBold : Font.Normal
                    Layout.minimumHeight: designTokens.touchTarget
                    Accessible.description: highlighted ? qsTr("Current destination") : ""
                    Rectangle {
                        anchors.bottom: parent.bottom
                        anchors.horizontalCenter: parent.horizontalCenter
                        width: parent.width / 2
                        height: 3
                        radius: 1
                        color: Kirigami.Theme.textColor
                        visible: parent.visible && window.activeSection === "investigations"
                        Accessible.ignored: true
                        Rectangle {
                            anchors.fill: parent
                            color: Kirigami.Theme.highlightColor
                            opacity: window.navigationAccentOpacity
                            visible: window.motionAllowed && navigationMotion.running
                            Accessible.ignored: true
                        }
                    }
                    onClicked: window.navigateTo("investigations")
                }
                Controls.Button {
                    id: wideSettingsButton
                    objectName: "wideSettingsNavigation"
                    text: qsTr("Settings")
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    Layout.preferredWidth: 1
                    highlighted: window.activeSection === "settings"
                    flat: !highlighted
                    icon.name: "configure"
                    font.weight: highlighted ? Font.DemiBold : Font.Normal
                    Layout.minimumHeight: designTokens.touchTarget
                    Accessible.description: highlighted ? qsTr("Current destination") : ""
                    Rectangle {
                        anchors.bottom: parent.bottom
                        anchors.horizontalCenter: parent.horizontalCenter
                        width: parent.width / 2
                        height: 3
                        radius: 1
                        color: Kirigami.Theme.textColor
                        visible: parent.visible && window.activeSection === "settings"
                        Accessible.ignored: true
                        Rectangle {
                            anchors.fill: parent
                            color: Kirigami.Theme.highlightColor
                            opacity: window.navigationAccentOpacity
                            visible: window.motionAllowed && navigationMotion.running
                            Accessible.ignored: true
                        }
                    }
                    onClicked: window.navigateTo("settings")
                }
            }
            Controls.Label {
                visible: window.liveLanModel.sessionEnabled && window.liveLanModel.active && !window.wallboardActive
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                textFormat: Text.PlainText
                font.bold: window.liveLanModel.detectionAttention
                text: window.liveLanModel.detectionSummary
                Accessible.name: text
            }
            GridLayout {
                Layout.fillWidth: true
                columns: window.width >= 1250 * Math.max(1, window.textScalePercent / 100.0) ? 2 : 1
                columnSpacing: designTokens.spaceS
                rowSpacing: designTokens.spaceXs
                Rectangle {
                    id: coverageBand
                    objectName: "persistentCoverageBand"
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    implicitHeight: coverageText.implicitHeight + 16
                    radius: designTokens.radiusS
                    color: "#65400c"
                    Controls.Label {
                        id: coverageText
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.margins: designTokens.spaceS
                        color: "#ffffff"
                        font.weight: Font.DemiBold
                        text: window.liveLanModel.active ? qsTr("FULL LIVE SIEM UNAVAILABLE  ·  Partial local observations active  ·  Security posture unknown")
                            : qsTr("MONITORING UNAVAILABLE  ·  Security posture unknown  ·  Stored evidence is not live coverage")
                        wrapMode: Text.WordWrap
                        Accessible.name: text
                    }
                }
                Rectangle {
                    id: storedAttentionBand
                    objectName: "storedAttentionBand"
                    visible: window.activeSection === "dashboard"
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    implicitHeight: storedAttentionText.implicitHeight + 16
                    radius: designTokens.radiusS
                    color: window.displayedHighCritical > 0 ? "#991b2b" : Kirigami.Theme.backgroundColor
                    border.color: window.displayedHighCritical > 0 ? "#991b2b" : Kirigami.Theme.textColor
                    Controls.Label {
                        id: storedAttentionText
                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.verticalCenter: parent.verticalCenter
                        anchors.margins: designTokens.spaceS
                        color: window.displayedHighCritical > 0 ? "#ffffff" : Kirigami.Theme.textColor
                        font.weight: Font.DemiBold
                        text: (window.wallboardActive ? window.displayedHighCritical < 0 : window.dashboardPageHighCritical < 0)
                            ? qsTr("High / critical stored alerts: unavailable — refresh Dashboard")
                            : qsTr("High / critical on returned alert page: %1 (%2; not live)").arg(window.displayedHighCritical).arg(window.wallboardActive || window.dashboardModel.severityFilter === 1 ? qsTr("active only") : qsTr("all lifecycles"))
                        wrapMode: Text.WordWrap
                        textFormat: Text.PlainText
                        Accessible.name: text
                    }
                }
            }
        }
    }

    footer: Controls.ToolBar {
        id: globalStatusBar
        objectName: "globalStatusBar"
        leftPadding: Kirigami.Units.largeSpacing
        rightPadding: Kirigami.Units.largeSpacing
        topPadding: 4
        bottomPadding: 4
        implicitHeight: feedbackColumn.implicitHeight + topPadding + bottomPadding
        contentItem: RowLayout {
            id: feedbackColumn
            spacing: designTokens.spaceS
            ColumnLayout {
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                Layout.alignment: Qt.AlignVCenter
                spacing: 2
                Controls.Button {
                    id: fullscreenButton
                    objectName: "wallboardFullscreenControl"
                    visible: window.wallboardActive
                    text: window.wallboardFullscreen ? qsTr("Exit fullscreen") : qsTr("Fullscreen")
                    Accessible.name: text
                    onClicked: window.toggleWallboardFullscreen()
                }
                Controls.Label {
                    id: localObservation
                    objectName: "footerLocalObservation"
                    text: !window.liveLanModel.sessionEnabled ? qsTr("Local observations unavailable in this session")
                        : window.wallboardActive && window.liveLanModel.active ? qsTr("Local observations active — see Wallboard") : window.liveLanModel.summary
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    Accessible.name: text
                }
                Controls.Label {
                    objectName: "footerStorageCapacityWarning"
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    visible: window.storageModel.capacityWarning.length > 0 || window.storageModel.volumeNotice.length > 0
                    text: window.storageModel.capacityWarning + (window.storageModel.capacityWarning.length > 0 && window.storageModel.volumeNotice.length > 0 ? " • " : "") + window.storageModel.volumeNotice
                    color: window.storageModel.capacityCritical ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.neutralTextColor
                    wrapMode: Text.WordWrap
                    textFormat: Text.PlainText
                    Accessible.name: text
                }
                Controls.Label {
                    Layout.fillWidth: true
                    visible: window.alertModel.notificationsEnabled && window.alertModel.notificationCount > 0
                    text: qsTr("Session notice available — Settings contains session history.")
                    wrapMode: Text.WordWrap
                    Accessible.name: text
                }
                RowLayout {
                    id: requestFeedback
                    Layout.fillWidth: true
                    visible: window.operationPending
                    spacing: designTokens.spaceS
                    Rectangle {
                        id: loadingMarker
                        Layout.preferredWidth: 12
                        Layout.preferredHeight: 12
                        color: "transparent"
                        border.width: 1
                        border.color: Kirigami.Theme.textColor
                        radius: 6
                        Accessible.ignored: true
                        Rectangle {
                            width: 4
                            height: 4
                            anchors.top: parent.top
                            anchors.horizontalCenter: parent.horizontalCenter
                            color: Kirigami.Theme.textColor
                        }
                    }
                    Controls.Label {
                        id: requestLabel
                        Layout.maximumWidth: Math.max(120, window.width / 3)
                        wrapMode: Text.WordWrap
                        text: qsTr("Stored request in progress…")
                        textFormat: Text.PlainText
                        Accessible.name: text
                    }
                }
            }
            RowLayout {
                id: managerStatusControls
                objectName: "managerStatusControls"
                Layout.alignment: Qt.AlignRight | Qt.AlignVCenter
                spacing: designTokens.spaceXs
                Item {
                    id: indicator
                    objectName: "managerHealthIndicator"
                    Layout.minimumWidth: 120
                    Layout.preferredWidth: 120
                    Layout.preferredHeight: 32
                    Layout.alignment: Qt.AlignVCenter
                    readonly property color stateColor: window.toolbarTone === 2 ? Kirigami.Theme.positiveTextColor
                        : window.toolbarTone === 1 ? Kirigami.Theme.neutralTextColor : Kirigami.Theme.negativeTextColor
                    Accessible.role: Accessible.StaticText
                    readonly property string statusDetails: window.monitoringStatusText + "\n" + window.daemonControl.status
                    activeFocusOnTab: true
                    Accessible.name: statusDetails
                    HoverHandler { id: indicatorHover }
                    Controls.ToolTip.visible: indicatorHover.hovered || indicator.activeFocus
                    Controls.ToolTip.text: indicator.statusDetails + qsTr("\nOptional pulse: successful health exchange, not monitoring activity")
                    Rectangle {
                        anchors.fill: parent
                        color: "transparent"
                        border.color: Kirigami.Theme.highlightColor
                        border.width: 1
                        radius: designTokens.radiusS
                        visible: indicator.activeFocus
                        Accessible.ignored: true
                    }
                    Rectangle {
                        anchors.left: parent.left
                        anchors.verticalCenter: parent.verticalCenter
                        width: 10; height: 10; radius: width / 2
                        color: indicator.stateColor
                    }
                    Item {
                        id: heartbeat
                        x: 18
                        width: 98
                        height: 24
                        anchors.verticalCenter: parent.verticalCenter
                        readonly property color lineColor: indicator.stateColor
                        readonly property bool activePulse: window.toolbarPulse && window.motionAllowed
                        // Fixed scene geometry: no raster-backed Canvas or paint context.
                        Rectangle {
                            x: 1; y: 11; width: 96; height: 2
                            color: heartbeat.lineColor
                            visible: !heartbeat.activePulse
                        }
                        Item {
                            anchors.fill: parent
                            visible: heartbeat.activePulse
                            Rectangle {
                                x: 0.60; y: 11.00
                                width: 31.80; height: 2; rotation: 0.00
                                color: heartbeat.lineColor
                                antialiasing: true
                            }
                            Rectangle {
                                x: 30.28; y: 7.50
                                width: 11.43; height: 2; rotation: -41.19
                                color: heartbeat.lineColor
                                antialiasing: true
                            }
                            Rectangle {
                                x: 35.35; y: 11.50
                                width: 18.29; height: 2; rotation: 59.04
                                color: heartbeat.lineColor
                                antialiasing: true
                            }
                            Rectangle {
                                x: 42.75; y: 10.00
                                width: 20.50; height: 2; rotation: -66.04
                                color: heartbeat.lineColor
                                antialiasing: true
                            }
                            Rectangle {
                                x: 54.20; y: 6.00
                                width: 13.61; height: 2; rotation: 51.34
                                color: heartbeat.lineColor
                                antialiasing: true
                            }
                            Rectangle {
                                x: 64.60; y: 11.00
                                width: 32.80; height: 2; rotation: 0.00
                                color: heartbeat.lineColor
                                antialiasing: true
                            }
                        }
                    }
                }
                Controls.ToolButton {
                    id: startButton
                    objectName: "managerStartButton"
                    text: qsTr("Start desktop-owned daemon")
                    Layout.minimumWidth: designTokens.touchTarget
                    Layout.minimumHeight: designTokens.touchTarget
                    Layout.preferredWidth: designTokens.touchTarget
                    Layout.preferredHeight: designTokens.touchTarget
                    Layout.alignment: Qt.AlignVCenter
                    display: Controls.AbstractButton.IconOnly
                    icon.name: "media-playback-start"
                    icon.source: "icons/play.svg"
                    enabled: window.daemonControl.canStart
                    Accessible.name: text
                    onClicked: window.daemonControl.startManager()
                    Controls.ToolTip.visible: hovered
                    Controls.ToolTip.text: enabled ? text : window.daemonControl.status
                }
                Controls.ToolButton {
                    id: stopButton
                    objectName: "managerStopButton"
                    text: qsTr("Stop desktop-owned daemon")
                    Layout.minimumWidth: designTokens.touchTarget
                    Layout.minimumHeight: designTokens.touchTarget
                    Layout.preferredWidth: designTokens.touchTarget
                    Layout.preferredHeight: designTokens.touchTarget
                    Layout.alignment: Qt.AlignVCenter
                    display: Controls.AbstractButton.IconOnly
                    icon.name: "media-playback-stop"
                    icon.source: "icons/stop.svg"
                    enabled: window.daemonControl.canStop
                    Accessible.name: text
                    onClicked: window.daemonControl.stopManager()
                    Controls.ToolTip.visible: hovered
                    Controls.ToolTip.text: enabled ? text : window.daemonControl.status
                }
            }
        }
    }
}
