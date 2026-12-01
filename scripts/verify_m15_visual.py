#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
"""M1.5 visual design contract: structural, WCAG contrast, optional Qt runtime.

Without --build-dir, this performs policy/source checks only, NOT GUI tests.
Full Ubuntu Qt/Kirigami Release/Debug/Clazy/ASan acceptance remains separate.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ISSUES: list[str] = []


def need(test: bool, reason: str) -> None:
    if not test:
        ISSUES.append(reason)


def read(rel: str) -> str:
    path = ROOT / rel
    if not path.is_file():
        ISSUES.append(f"missing {rel}")
        return ""
    return path.read_text(encoding="utf-8")


def luminance(hex_color: str) -> float:
    match = re.fullmatch(r"#[0-9a-fA-F]{6}", hex_color)
    if not match:
        raise ValueError(f"invalid color: {hex_color}")
    rgb = [int(hex_color[i:i+2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
              for c in rgb]
    return sum(x * y for x, y in zip(linear, (0.2126, 0.7152, 0.0722)))


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--build-dir", type=Path,
                    help="Also execute the actual Qt/Kirigami visual startup test")
args = parser.parse_args()

names = ("Main.qml", "SectionPage.qml", "DesignTokens.qml", "SurfaceCard.qml",
         "StatusBadge.qml", "SeverityBadge.qml")
qml = {name: read("apps/desktop/" + name) for name in names}
for name, content in qml.items():
    need(content.startswith("// SPDX-FileCopyrightText: 2026 Chris Sutton\n"
                            "// SPDX\x2dLicense-Identifier: MIT\n"),
         f"{name}: missing first-party MIT SPDX")
cmake = read("apps/desktop/CMakeLists.txt")
for name in names:
    need(name in cmake, f"Qt module doesn't embed {name}")
need("QML_FILES Main.qml SectionPage.qml" in cmake,
     "M1.4 Qt QML module registration changed")
need("Kirigami.ApplicationWindow" in qml["Main.qml"] and
     "Kirigami.GlobalDrawer" not in qml["Main.qml"],
     "Kirigami shell missing or redundant drawer restored")
need("sectionPageComponent.createObject(null" in qml["Main.qml"] and
     "pageStack.replace(nextPage)" in qml["Main.qml"],
     "reintroduced faulty pre-M1.4 page creation")
need("readonly property bool compactLayout" in qml["SectionPage.qml"] and
     "Flow {" in qml["SectionPage.qml"] and
     "Flickable {" in qml["SectionPage.qml"],
     "responsive flow and scrolling foundation missing")
need("Kirigami.Theme.backgroundColor" in qml["SurfaceCard.qml"] and
     "Kirigami.Theme.textColor" in qml["SurfaceCard.qml"],
     "reusable cards must follow the active platform palette")
need("Kirigami.Theme.textColor" in qml["SectionPage.qml"],
     "page text must follow the active platform palette")
need("Accessible.name" in qml["StatusBadge.qml"] and
     "Accessible.name" in qml["SeverityBadge.qml"],
     "badges must have a textual accessibility name")
need("Severity is distinct from monitoring availability" in qml["SectionPage.qml"],
     "severity examples must be distinguished from monitoring health")
need("No devices, alerts, detections, or incidents are simulated." in qml["SectionPage.qml"] and
     "Not operational" in qml["SectionPage.qml"],
     "non-operational information must remain explicit")
need("readonly property bool animateStatusChanges: false" in qml["DesignTokens.qml"],
     "animated severity/status changes must remain disabled")

# Qt QML value types are module-scoped: `color` comes from QtQuick, not
# QtQml. The original M1.5 source passed the static contrast checks but
# failed to instantiate DesignTokens.qml in *every* desktop configuration.
# Catch that exact regression even when this verifier runs without Qt.
need(bool(re.search(r"^import[ \t]+QtQuick(?:[ \t]|$)",
                    qml["DesignTokens.qml"], re.MULTILINE)),
     "DesignTokens.qml: typed 'color' properties require an import QtQuick")
need(len(re.findall(r"^\s*readonly property color\s+\w+\s*:",
                    qml["DesignTokens.qml"], re.MULTILINE)) == 6,
     "DesignTokens.qml: six semantic color properties must stay strongly typed")

tokens = qml["DesignTokens.qml"]
hexes = dict(re.findall(r'readonly property color\s+(\w+):\s*"(#[0-9A-Fa-f]{6})"', tokens))
expected = ("criticalBackground", "highBackground", "mediumBackground",
            "lowBackground", "unknownBackground", "severityForeground")
need(set(expected) <= set(hexes), "missing semantic severity colors")
need(len({hexes.get(x) for x in expected[:-1]}) == 5,
     "severity categories must have distinct samples")
if set(expected) <= set(hexes):
    for key in expected[:-1]:
        score = contrast(hexes[key], hexes["severityForeground"])
        need(score >= 4.5, f"{key} contrast {score:.2f}:1 is under WCAG 4.5:1")
need('switch (level)' in qml["SeverityBadge.qml"] and
     'case "critical"' in qml["SeverityBadge.qml"] and
     'case "unknown"' in qml["SeverityBadge.qml"],
     "severity badge must show textual category, including unknown")
need('property string label: qsTr("Not operational")' in qml["StatusBadge.qml"],
     "monitoring-availability badge default must be non-operational")

cpp = read("apps/desktop/main.cpp")
tests = read("tests/CMakeLists.txt")
need("self-test-visual" in cpp and
     "M1.5 visual system: PASS (platform palette; no telemetry)" in cpp and
     "visualTokensValid" in cpp and "currentPageVisualSystem" in cpp,
     "missing real QML design system integration test")
need("knetsentry_visual_system" in tests and "--self-test-visual" in tests and
     "if(NOT KNETSENTRY_ENABLE_SANITIZERS)" in tests,
     "visual system runtime test must be desktop/non-sanitized only")
need('QT_QPA_PLATFORM=offscreen' in tests and 'QT_QUICK_BACKEND=software' in tests,
     "Qt runtime must support displayless test execution")
need("tests.count(\"LSAN_OPTIONS=suppressions=\") == 3" in
     read("scripts/verify_m13_lsan.py"),
     "M1.3 scoped sanitizer negative-control contract changed")

guide = read("docs/development/VISUAL_DESIGN_SYSTEM.md")
need("SPDX\x2dLicense-Identifier: CC-BY-SA-4.0" in guide[:180],
     "visual guide must use approved documentation license")
for phrase in ("light", "dark", "spacing", "accessibility", "contrast",
               "reduced motion", "severity", "monitoring availability", "GNOME", "Plasma"):
    need(phrase.lower() in guide.lower(), f"missing visual design policy: {phrase}")
need("VISUAL_DESIGN_SYSTEM.md" in read("docs/README.md"),
     "README must link to visual design system guidance")

# UX1 preserves the same visual-system runtime registration and all authority.
for marker in ('persistentCoverageBand', 'widePrimaryNavigation', 'storedAttentionBand',
               'dashboardSeveritySnapshot.length === 6', 'dashboardPageHighCritical < 0',
               'dashboardSeveritySnapshot[4] + dashboardSeveritySnapshot[5]',
               'window.dashboardModel.severityFilter === 1'):
    need(marker in qml["Main.qml"], 'UX1 missing header contract: ' + marker)
need(contrast('#65400c', '#ffffff') >= 4.5 and contrast('#991b2b', '#ffffff') >= 4.5,
     'UX1 attention banner contrast')
for marker in ('workspaceSectionLinks', 'jumpToSection(target: Item)', 'timelineListWorkspace',
               'alertListWorkspace', 'eventListWorkspace', 'verticalBars: !page.compactLayout',
               'outcomePalette: true', 'severityPalette: true'):
    need(marker in qml["SectionPage.qml"], 'UX1 missing workspace contract: ' + marker)
need(qml["SectionPage.qml"].index('id: workspaceGrid') < qml["SectionPage.qml"].index('id: workspaceControls'),
     'UX1 dashboard evidence must precede customization')
need('UX1 persistent coverage and responsive navigation: PASS' in cpp,
     'UX1 runtime assertion missing')
need('UI_REFINEMENT_UX1.md' in read('docs/README.md'), 'UX1 documentation missing')

# UX2 preserves local-only tab navigation and bounded chart counts.
section = qml["SectionPage.qml"]
chart = read("apps/desktop/SnapshotBars.qml")
for marker in ('Controls.TabBar {', 'dashboardTabIndex === 0', 'dashboardTabIndex === 1',
               'dashboardTabIndex === 2', 'dashboardTabIndex === 3', 'dashboardKpiStrip',
               'distributionRing: true', 'dashboardSeverityTotal < 0', 'enabled: page.workspaceModel.health',
               'enabled: page.workspaceModel.telemetry'):
    need(marker in section, 'UX2 missing Dashboard contract: ' + marker)
need(section.count('distributionRing: true') == 2, 'UX2 expected two proportional distributions')
need(section.count('page.dashboardModel.refresh()') == 1, 'UX2 only explicit refresh may request summaries')
for marker in ('sourceComponent: DistributionRing {', 'active: chart.distributionRing && chart.available && chart.visible',
               'counts: chart.values', 'chart.available ? chart.values.join(",") : ""',
               'total: available ? first + second + third + fourth + fifth + sixth : -1',
               'Math.min(8, Math.max(0, barRow.count)) / 8'):
    need(marker in chart, 'UX2 missing distribution contract: ' + marker)
need(all(marker not in chart for marker in ('Canvas {', 'getContext(', 'requestPaint()')),
     'UX2 must not restore the leaking JavaScript Canvas rendering path')
ring_header = read('apps/desktop/distribution_ring.hpp')
ring_source = read('apps/desktop/distribution_ring.cpp')
need('QQuickPaintedItem' in ring_header and 'QML_ELEMENT' in ring_header and
     'distribution_ring.cpp distribution_ring.hpp' in cmake,
     'UX2 native ring must be registered in the embedded QML module')
for marker in ('counts_.size() != 3 && counts_.size() != 6', 'count < 0 || count > 8',
               'total > 8', 'painter->drawEllipse(bounds)', 'painter->drawArc(bounds, top - start, start - finish)'):
    need(marker in ring_source, 'UX2 missing bounded native ring contract: ' + marker)
need('distribution_ring_matches(*window)' in cpp and 'ring.grabToImage(QSize(124, 124))' in cpp and
     'UX2 native distribution ring raster and scene lifecycle: PASS' in cpp,
     'UX2 sanitizer-covered native raster and scene qualification missing')
need('UX2 exclusive Dashboard tabs and local navigation: PASS' in cpp and
     'UX2 distribution totals and tab snapshot preservation: PASS' in cpp,
     'UX2 rendered assertions missing')
need('UI_REFINEMENT_UX2.md' in read('docs/README.md'), 'UX2 documentation missing')
# Startup visibility must be qualified inside a running event loop, including
# the actual Health and Telemetry integrations and the return to Dashboard.
for marker in ('bool select_initial_dashboard_tab(', 'check.start(20);', 'deadline.start(1500);',
               'select_initial_dashboard_tab(*root, "dashboardHealthTab", 1)',
               'select_initial_dashboard_tab(*root, "dashboardTelemetryTab", 2)',
               'UX2 rendered Health tab startup and return: PASS',
               'UX2 rendered Telemetry tab startup: PASS'):
    need(marker in cpp, 'UX2 startup integration missing: ' + marker)
need('UX2 rendered Health tab startup and return: PASS' in read('scripts/check_m26_gui_runtime.py') and
     'UX2 rendered Telemetry tab startup: PASS' in read('tests/telemetry_gui_m59.py'),
     'UX2 startup runtime evidence must be required by fixture harnesses')


# UX3: display-only typed fields and actual visible cell contrast.
for marker in ('eventIdText', 'eventSourceText', 'eventOutcomeText', 'alertIdText',
               'alertSeverityText', 'alertLifecycleText', 'alertSourceText',
               'eventInspectorFrame', 'alertInspectorFrame', 'timelineInspectorFrame',
               'detectionCapabilityGrid', 'ux3RecordCells', 'ux3RecordCell'):
    need(marker in section, 'UX3 missing analyst presentation: ' + marker)
need(section.count('structuredRows: !page.compactLayout && width >= 600 * page.textScale') == 2,
     'UX3 compact fallback missing')
need('values.join(QStringLiteral(" · ")) == original' in cpp and
     'const auto cells = layout->childItems();' in cpp and
     'for (const auto* cell : cells)' in cpp and 'cell->isVisible()' in cpp and
     'structured_record_layouts(*window, *root, "eventKeyboardList")' in cpp and
     'structured_record_layouts(*window, *root, "alertKeyboardList")' in cpp,
     'UX3 actual visible cell reconstruction/contrast test missing')
need('for (const auto* cell : layout->childItems())' not in cpp,
     'UX3 Qt child list must be iterated through a const container')
for kind, harness in (('event', 'event_explorer_runtime_m68.py'),
                      ('alert', 'alert_interface_runtime_m77.py'),
                      ('timeline', 'investigation_runtime_m84.py')):
    marker = f'UX3 {kind} visible record cells and palette: PASS'
    need(marker in cpp and marker in read('tests/' + harness), 'UX3 missing runtime marker: ' + kind)
need('UI_REFINEMENT_UX3.md' in read('docs/README.md'), 'UX3 documentation missing')

# UX4: dedicated lazy-loaded aggregate presentation, explicit requests only.
board = read("apps/desktop/Wallboard.qml")
need("Wallboard.qml" in cmake and "sourceComponent: Wallboard {" in section and
     "active: page.wallboardActive" in section and "dashboardTabIndex === 4" in section,
     "UX4 dedicated embedded Wallboard lifecycle missing")
for marker in ("board.dashboardModel.wallboardActivityCounts", "dashboardModel.wallboardActiveSeverities",
               "WallboardAttention {",
               "No automatic evidence refresh", "Snapshots expire within 30 seconds", "distributionRing: true"):
    need(marker in board, "UX4 missing aggregate contract: " + marker)
attention = read("apps/desktop/WallboardAttention.qml")
need("WallboardAttention.qml" in cmake and "attention.highCritical > 0" in attention and
     "ALERT ATTENTION UNKNOWN" in attention and "MONITORING UNAVAILABLE" in attention and
     "UX4 attention component unknown, zero and positive semantics: PASS" in cpp and
     "UX4 wallboard lazy-load and unload lifecycle: PASS" in cpp and
     "UX4 wallboard responsive layout selection: PASS" in cpp,
     "UX4 semantic attention and scene lifecycle qualification missing")
need("property int ringDiameter: 124" in chart and "property int columnTrackHeight: 68" in chart and
     "ringDiameter: board.wide ? 176 : 124" in board and "columnTrackHeight: 128" in board,
     "UX4 wallboard chart sizing must preserve ordinary Dashboard defaults")
need(board.count("board.dashboardModel.refresh()") == 1 and
     "onClicked: board.dashboardModel.refresh()" in board and
     "onClicked: board.dashboardModel.clear()" in board and
     all(marker not in board for marker in ("Timer {", "Canvas {", "XMLHttpRequest", "eventSummary", "alertSummary")),
     "UX4 explicit request and aggregate-only contract")
need("window.showFullScreen()" in qml["Main.qml"] and
     "window.showNormal()" in qml["Main.qml"] and "onWallboardActiveChanged" in qml["Main.qml"],
     "UX4 optional fullscreen and exit lifecycle missing")
need("UX4 wallboard aggregates, filter independence and navigation clearing: PASS" in cpp and
     "UX4 wallboard pending and denied presentation: PASS" in cpp and
     "UX4 wallboard aggregates, denial, clearing and unchanged query authority: PASS" in read("tests/dashboard_runtime_m81.py"),
     "UX4 runtime qualification missing")
dashboard_test = cpp.split("if (parser.isSet(dashboard_smoke_test) || parser.isSet(dashboard_denied_test)) {", 1)[-1].split("if (parser.isSet(storage_preview_test)) {", 1)[0]
dashboard_harness = read("tests/dashboard_runtime_m81.py")
need('select_initial_dashboard_tab(*root, "dashboardOverviewTab", 0)' in dashboard_test and
     dashboard_test.count('select_initial_dashboard_tab(*root, "dashboardWallboardTab", 4)') == 2 and
     dashboard_test.index('select_initial_dashboard_tab(*root, "dashboardOverviewTab", 0)') < dashboard_test.index('QMetaObject::invokeMethod(refresh, "clicked")') and
     'check.stop();' in dashboard_test and 'deadline.stop();' in dashboard_test and
     'UX4 Dashboard qualification failed:' in dashboard_test,
     "UX4 Dashboard startup/re-entry readiness and failure-stage diagnostics missing")
need('def require_rendered(result, marker, description):' in dashboard_harness and
     'result.stdout[-4096:]!r' in dashboard_harness and 'result.stderr[-4096:]!r' in dashboard_harness and
     dashboard_harness.count('UX4 Dashboard request started with pending presentation: PASS') == 2,
     "UX4 bounded synthetic subprocess diagnostics or pending markers missing")
need("UI_REFINEMENT_UX4.md" in read("docs/README.md"), "UX4 documentation missing")


# UX5: shared density and hierarchy must not replace the existing semantic palette.
need('readonly property int panelInset: 10' in tokens and
     'readonly property int pageInset: 16' in tokens and
     'readonly property int metricSize: Math.round(34 * textScale)' in tokens,
     'UX5 shared density and scalable numerical typography missing')
need('metricPixelSize: metricLabel.font.pixelSize' in qml['SurfaceCard.qml'] and
     'wrapMode: Text.WrapAnywhere' in qml['SurfaceCard.qml'] and
     'radius: tokens.radiusM' in qml['SurfaceCard.qml'],
     'UX5 metric card hierarchy and responsive wrapping missing')
need('padding: tokens.panelInset' in chart and 'radius: chart.panelRadius' in chart and
     'chart.ringDiameter + 300 * tokens.textScale' in chart,
     'UX5 shared chart surfaces and responsive legend missing')
need(qml['Main.qml'].count('Accessible.description: highlighted ? qsTr("Current destination") : ""') == 7 and
     qml['Main.qml'].count('font.weight: highlighted ? Font.DemiBold : Font.Normal') == 7,
     'UX5 selected navigation must be identifiable without color alone')
need('content.width >= 1400 * page.textScale ? 4 : 2' in section and
     'contentHeight: content.implicitHeight + tokens.pageInset * 2' in section and
     'UX5 shared panel hierarchy and selected navigation: PASS' in cpp,
     'UX5 responsive density and actual presentation qualification missing')
need('UI_REFINEMENT_UX5.md' in read('docs/README.md'), 'UX5 documentation missing')


if args.build_dir:
    binary = (ROOT / args.build_dir / "apps/desktop/knetsentry").resolve()
    need(binary.is_file(), f"missing real Qt/Kirigami executable: {binary}")
    if binary.is_file():
        env = os.environ.copy()
        env.update(QT_QPA_PLATFORM="offscreen", QT_QUICK_BACKEND="software",
                   QT_QUICK_CONTROLS_STYLE="Basic")
        try:
            result = subprocess.run([str(binary), "--self-test-visual"],
                                    cwd=ROOT, env=env, capture_output=True, text=True,
                                    timeout=30, check=False)
            need(result.returncode == 0 and
                 "M1.5 visual system: PASS (platform palette; no telemetry)" in result.stdout and
                 "UX5 shared panel hierarchy and selected navigation: PASS" in result.stdout and
                 "UX6 compact navigation, Settings motion and global footer controls: PASS" in result.stdout and
                 "UX7 footer observations, combined status and denied-session LAN control: PASS" in result.stdout and
                 "UX8 vertically centered global footer: PASS" in result.stdout,
                 f"Qt/Kirigami visual test failed: exit={result.returncode}\n"
                 f"stdout={result.stdout}\nstderr={result.stderr}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            ISSUES.append(f"unable to execute visual QML test: {exc}")

if ISSUES:
    print("M1.5 visual design verification: FAIL", file=sys.stderr)
    for issue in ISSUES:
        print(f"  - {issue}", file=sys.stderr)
    sys.exit(1)
print("M1.5 visual design verification: PASS")
print("  6 QML components, platform-driven light/dark palette, semantic status/severity")
print("  5 severity pairs checked at >=4.5:1; responsive flow and accessibility labels")
if args.build_dir:
    print(f"  Verified actual Qt/Kirigami design-system runtime: {args.build_dir}")
else:
    print("  Source-only checks: real Ubuntu 26.04 QML runtime NOT verified")
