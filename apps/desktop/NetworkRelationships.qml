// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import io.github.spilledmilkfactory.KnetSentry

// Current numeric cache projection, separate registry and isolated demonstration.
// No verified device topology or per-peer connection feed.
ColumnLayout {
    id: panel
    required property LiveLanModel liveLanModel
    required property ServiceHealthModel healthModel
    required property real textScale
    readonly property bool demoActive: demoToggle.checked
    readonly property bool wide: width >= 820 * textScale
    readonly property bool registryReady: healthModel.relationshipRegistryReady
    readonly property int identityCount: !demoActive && registryReady ? identityPicker.count : -1
    readonly property string selectedIdentity: !demoActive && registryReady && identityPicker.currentIndex >= 0
        ? identityPicker.currentText : ""
    readonly property int exampleKind: examplePicker.currentIndex
    readonly property int exampleSelection: selectedPart
    readonly property int displayedEdgeCount: !demoActive ? -1 : exampleKind === 2 ? 0 : 1
    readonly property string detailText: inspector.description
    readonly property alias demoControl: demoToggle
    readonly property alias identityControl: identityPicker
    readonly property alias identityFilter: identityFilterControl
    readonly property alias exampleControl: examplePicker
    readonly property alias sourceControl: sourceNode
    readonly property alias edgeControl: edgeNode
    readonly property alias destinationControl: destinationNode
    property int selectedPart: 0
    spacing: tokens.spaceS
    DesignTokens { id: tokens; textScale: panel.textScale }

    Controls.Label {
        text: qsTr("Asset relationships & network observations")
        font.pixelSize: tokens.sectionSize
        font.weight: Font.DemiBold
        Layout.fillWidth: true
        wrapMode: Text.WordWrap
        Accessible.role: Accessible.Heading
    }
    Controls.CheckBox {
        id: demoToggle
        text: qsTr("Show isolated demonstration graph")
        Accessible.name: text
        font.pixelSize: tokens.bodySize
        checked: false
        onToggled: {
            panel.selectedPart = 0
            examplePicker.currentIndex = 0
        }
    }
    ColumnLayout {
        visible: !panel.demoActive
        Layout.fillWidth: true
        spacing: tokens.spaceS
        Controls.Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: qsTr("Verified monitored assets, per-peer connections and operational network topology are unavailable — not zero. Registry identities and local cached addresses are separate sources.")
            font.pixelSize: tokens.bodySize
        }
        SurfaceCard {
            objectName: "live5RelationshipScope"
            Layout.fillWidth: true
            textScale: panel.textScale
            heading: qsTr("Live local numeric relationships")
            description: panel.liveLanModel.relationshipsAvailable
                ? qsTr("Approved scope: %1\n%2 cached IPv4 addresses · %3 scoped established local TCP sockets. Numeric prefix membership only; not physical attachment or per-peer connections.")
                    .arg(panel.liveLanModel.relationshipScope).arg(panel.liveLanModel.cachedNeighborCount).arg(panel.liveLanModel.scopedTcpCount)
                : qsTr("Unavailable — approve a local observation session. No relationship is asserted.")
        }
        Loader {
            objectName: "live5CachedAddressLoader"
            active: !panel.demoActive && panel.liveLanModel.relationshipsAvailable
            visible: active
            asynchronous: false
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            sourceComponent: ColumnLayout {
                spacing: tokens.spaceS
                Controls.ComboBox {
                    id: cachedAddressPicker
                    objectName: "live5CachedAddressPicker"
                    Layout.fillWidth: true
                    Layout.minimumWidth: 0
                    enabled: count > 0
                    Accessible.name: qsTr("Select a cached IPv4 address")
                    model: panel.demoActive ? [] : panel.liveLanModel.cachedAddresses
                }
                SurfaceCard {
                    Layout.fillWidth: true
                    textScale: panel.textScale
                    heading: qsTr("Cached address → approved numeric prefix")
                    description: cachedAddressPicker.currentIndex < 0 || cachedAddressPicker.count === 0
                        ? qsTr("No qualifying cached entries in the latest sample.")
                        : qsTr("%1 belongs numerically to the approved prefix. Kernel cache evidence only; no verified device identity, reachability or connection asserted.")
                            .arg(cachedAddressPicker.currentText)
                }
            }
        }
        GridLayout {
            Layout.fillWidth: true
            columns: panel.wide ? 2 : 1
            columnSpacing: tokens.spaceM
            SurfaceCard {
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                textScale: panel.textScale
                heading: qsTr("Enrollment evidence")
                description: panel.healthModel.dashboardRegistry
            }
            SurfaceCard {
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                textScale: panel.textScale
                heading: qsTr("Approved network segments")
                description: panel.healthModel.scopeNetworks
            }
        }
        Controls.ComboBox {
            id: identityFilterControl
            Layout.fillWidth: true
            Accessible.name: qsTr("Registry identity status filter")
            model: [qsTr("Approved identities"), qsTr("Revoked identities")]
        }
        Controls.ComboBox {
            id: identityPicker
            Layout.fillWidth: true
            Layout.minimumWidth: 0
            Accessible.name: qsTr("Select a registry identity")
            enabled: !panel.demoActive && panel.registryReady && count > 0
            model: identityFilterControl.currentIndex === 0 ? panel.healthModel.approvedIdentityIds
                : panel.healthModel.revokedIdentityIds
        }
        SurfaceCard {
            Layout.fillWidth: true
            textScale: panel.textScale
            heading: qsTr("Registry identity inspector — no network attribution")
            description: !panel.registryReady ? qsTr("Unavailable — no verified registry snapshot.")
                : panel.identityCount === 0 ? qsTr("No identities in the selected registry category.")
                : panel.selectedIdentity.length === 0 ? qsTr("Select a registry identity to inspect.")
                : qsTr("Identity: %1\nRegistry state: %2\nNo verified address, monitored session, segment membership or relationship.")
                    .arg(panel.selectedIdentity).arg(identityFilterControl.currentIndex === 0 ? qsTr("Approved") : qsTr("Revoked"))
        }
    }
    ColumnLayout {
        visible: panel.demoActive
        Layout.fillWidth: true
        spacing: tokens.spaceS
        Kirigami.InlineMessage {
            visible: true
            Layout.fillWidth: true
            type: Kirigami.MessageType.Warning
            text: qsTr("DEMONSTRATION ONLY — fictional records; not collected, not connected to your LAN, not monitoring evidence.")
        }
        Controls.ComboBox {
            id: examplePicker
            Layout.fillWidth: true
            Accessible.name: qsTr("Demonstration relationship type")
            model: [qsTr("Direct observation example"), qsTr("Inferred relationship example"), qsTr("Unavailable relationship example")]
            onCurrentIndexChanged: panel.selectedPart = 0
        }
        Controls.Label {
            Layout.fillWidth: true
            text: qsTr("Legend: solid arrow = observed metadata; dotted link = inference; no link = unavailable. All examples are fictional.")
            font.pixelSize: tokens.bodySize
            wrapMode: Text.WordWrap
        }
        GridLayout {
            Layout.fillWidth: true
            columns: panel.wide ? 3 : 1
            columnSpacing: tokens.spaceM
            rowSpacing: tokens.spaceXs
            Controls.Button {
                id: sourceNode
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                Layout.minimumHeight: Math.round(72 * panel.textScale)
                font.pixelSize: tokens.bodySize
                text: panel.exampleKind === 2 ? qsTr("Demo registry identity A") : qsTr("Demo address\n192.0.2.10")
                Accessible.name: text
                highlighted: panel.selectedPart === 0
                onClicked: panel.selectedPart = 0
            }
            Item {
                id: connector
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                Layout.preferredWidth: edgeNode.implicitWidth + tokens.spaceL
                Layout.minimumHeight: Math.round(72 * panel.textScale)
                // A solid connector appears only for the fictional observed edge.
                Rectangle {
                    anchors.centerIn: parent
                    visible: panel.exampleKind === 0
                    width: panel.wide ? connector.width : 2
                    height: panel.wide ? 2 : connector.height
                    color: Kirigami.Theme.textColor
                    Accessible.ignored: true
                }
                Controls.Button {
                    id: edgeNode
                    anchors.centerIn: parent
                    width: Math.min(connector.width, implicitWidth)
                    font.pixelSize: tokens.bodySize
                    text: panel.exampleKind === 0 ? (panel.wide ? qsTr("Observed →") : qsTr("Observed ↓"))
                        : panel.exampleKind === 1 ? qsTr("··· Inferred ···") : qsTr("No link — unavailable")
                    Accessible.name: text
                    highlighted: panel.selectedPart === 1
                    onClicked: panel.selectedPart = 1
                }
            }
            Controls.Button {
                id: destinationNode
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                Layout.minimumHeight: Math.round(72 * panel.textScale)
                font.pixelSize: tokens.bodySize
                text: panel.exampleKind === 0 ? qsTr("Demo address\n192.0.2.20")
                    : panel.exampleKind === 1 ? qsTr("Demo segment\n192.0.2.0/24") : qsTr("Demo address\n192.0.2.10")
                Accessible.name: text
                highlighted: panel.selectedPart === 2
                onClicked: panel.selectedPart = 2
            }
        }
        SurfaceCard {
            id: inspector
            Layout.fillWidth: true
            textScale: panel.textScale
            heading: qsTr("Demonstration inspector")
            description: !panel.demoActive ? ""
                : panel.selectedPart === 1
                    ? (panel.exampleKind === 0 ? qsTr("Fictional direct observation: source and destination IP metadata, TCP. Source trust: unauthenticated observation. Not an asset identity or session history.")
                        : panel.exampleKind === 1 ? qsTr("Fictional inference: numeric prefix membership only. Not proof of physical attachment, route, identity or authorization.")
                        : qsTr("Unavailable: no evidence links the fictional registry identity to the address. No relationship is asserted."))
                    : panel.selectedPart === 0
                        ? (panel.exampleKind === 2 ? qsTr("Fictional enrolled identity; no address attribution or session evidence.")
                            : qsTr("Fictional numeric address; no authenticated identity or device ownership inferred."))
                        : (panel.exampleKind === 1 ? qsTr("Fictional CIDR segment; not an approved monitoring policy.")
                            : qsTr("Fictional numeric address; no authenticated identity or device ownership inferred."))
        }
    }
}
