// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/core/build_info.hpp"
#include "service_health_model.hpp"
#include "event_explorer_model.hpp"
#include "network_intelligence_model.hpp"
#include "alert_model.hpp"
#include "dashboard_model.hpp"
#include "distribution_ring.hpp"
#include "workspace_model.hpp"
#include "timeline_model.hpp"
#include "daemon_control.hpp"
#include "live_lan_model.hpp"
#include "storage_preview.hpp"
#include "storage_preview_model.hpp"
#include "knetsentry/core/diagnostics.hpp"

#include <QColor>
#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QStandardPaths>
#include <QMetaObject>
#include <unistd.h>
#include <QGuiApplication>
#include <QFontInfo>
#include <QKeyEvent>
#include <QQuickItem>
#include <QQuickItemGrabResult>
#include <QImage>
#include <QPainter>
#include <QEventLoop>
#include <QElapsedTimer>
#include <QQmlEngine>
#include <QQmlComponent>
#include <QTimer>
#include <QQmlApplicationEngine>
#include <QQuickWindow>
#include <QString>
#include <QStringList>
#include <QVariant>
#include <QUrl>

#include <algorithm>
#include <array>
#include <cmath>
#include <chrono>
#include <memory>
#include <mutex>
#include <vector>
#include <sys/resource.h>
#include <iostream>
#include <string_view>

namespace {
void set_application_metadata() {
    QCoreApplication::setApplicationName(QStringLiteral("KnetSentry"));
    QCoreApplication::setApplicationVersion(
        QString::fromUtf8(knetsentry::core::project_version().data(),
                          static_cast<qsizetype>(knetsentry::core::project_version().size())));
    QCoreApplication::setOrganizationName(QStringLiteral("SpilledMilkFactory"));
    QCoreApplication::setOrganizationDomain(QStringLiteral("github.com/SpilledMilkFactory"));
}

void configure_parser(QCommandLineParser &parser) {
    parser.setApplicationDescription(QStringLiteral(
        "KnetSentry network scope, enrollment, stored event and alert inspection, and local manager health; authorized local observations are separate from SIEM detection."));
    parser.addHelpOption();
    parser.addOption(QCommandLineOption(QStringLiteral("agent-status-stdin"),
        QStringLiteral("Read aggregate local agent status from an explicitly inherited pipe on stdin.")));
    parser.addOption(QCommandLineOption(QStringLiteral("operational-health"),
        QStringLiteral("Query explicitly configured operational manager health; requires --ipc-dir.")));
    parser.addOption(QCommandLineOption(QStringLiteral("lan-sensor"), QStringLiteral("Explicit reviewed installed LAN sensor for this graphical session only."), QStringLiteral("absolute-file")));
    parser.addOption(QCommandLineOption(QStringLiteral("lan-scope"), QStringLiteral("Explicit [mirror:]interface:index:IPv4-numeric:mask-numeric authority, up to four comma-separated interfaces."), QStringLiteral("scope")));
    parser.addOption(QCommandLineOption(QStringLiteral("lan-discovery"), QStringLiteral("Explicit one-session local TCP discovery; IPv4 sweep or IPv6 candidate plan."), QStringLiteral("scope")));
    parser.addVersionOption();
    parser.addOption(QCommandLineOption(QStringLiteral("ipc-dir"),
        QStringLiteral("Explicit private manager IPC directory for health, enrollment, opted-in event and alert inspection and acknowledgement."),
        QStringLiteral("absolute-directory")));
}

// Exercise the actual rendered Settings cards, not a detached model alone.
// Expected values are independent of the model getters to detect misleading
// zero counts or stale connected state after a failed health exchange.
bool scope_page_matches(const QObject& root, bool connected, bool rejected = false,
                        bool validated = false) {
    if (root.property("activeSection").toString() != QStringLiteral("settings") ||
        !root.property("currentPageScopeVisible").toBool()) { return false; }
    const auto state = root.property("currentPageScopeState").toString();
    const auto networks = root.property("currentPageScopeNetworks").toString();
    const auto interfaces = root.property("currentPageScopeInterfaces").toString();
    const auto denials = root.property("currentPageScopeDenials").toString();
    if (!connected) {
        return state == QStringLiteral("Unavailable — no current verified daemon health") &&
            networks == QStringLiteral("Unavailable — approved network inventory not reported.") &&
            interfaces == QStringLiteral("Unavailable — approved interface inventory not reported.") &&
            denials == QStringLiteral("Network connection denials: unavailable (not collected).\n"
                                      "Local IPC rejected requests: unavailable.");
    }
    return state == (validated
        ? QStringLiteral("Lifecycle only — network authorization not activated.\n"
                         "Configuration: Validated v1 file. Policy revision and firewall state are not reported.")
        : QStringLiteral("Lifecycle only — network authorization not activated.\n"
                         "Configuration: Safe defaults. Policy revision and firewall state are not reported.")) &&
        networks == QStringLiteral("No operational approvals loaded by the lifecycle-only manager. No network inventory is published.") &&
        interfaces == QStringLiteral("No operational interface bindings loaded. Local adapters are not automatically approved.") &&
        denials == (rejected
            ? QStringLiteral("Network connection denials: unavailable (not collected).\n"
                             "Local IPC rejected requests: 1 (not network denials or incidents).")
            : QStringLiteral("Network connection denials: unavailable (not collected).\n"
                             "Local IPC rejected requests: 0 (not network denials or incidents)."));
}

// Resolve controls from the currently displayed page, never a retired page.
QObject* search_control(const QObject& root, const char* name) {
    const auto* page = root.property("currentSectionPage").value<QObject*>();
    return page ? page->property(name).value<QObject*>() : nullptr;
}
bool click_search_control(const QObject& root, const char* name) {
    auto* control = search_control(root, name);
    return control && control->property("enabled").toBool() && QMetaObject::invokeMethod(control, "clicked");
}
bool apply_search_preset(const QObject& root, const char* name, int index) {
    auto* control = search_control(root, name);
    return control && control->property("enabled").toBool() && QMetaObject::invokeMethod(control, "activated", Q_ARG(int, index));
}
bool search_index_matches(const QObject& root, const char* name, int expected) {
    const auto* control = search_control(root, name);
    return control && control->property("currentIndex").toInt() == expected;
}

// Check actual tab visibility, not just the persisted visibility preference.
bool dashboard_tab_matches(const QObject& root, int expected) {
    const auto* page = root.property("currentSectionPage").value<QObject*>();
    return page && page->property("dashboardTabIndex").toInt() == expected &&
        page->property("dashboardOverviewVisible").toBool() == (expected == 0) &&
        page->property("workspaceHealthVisible").toBool() == (expected == 1) &&
        page->property("telemetryVisible").toBool() == (expected == 2) &&
        page->property("dashboardWorkspaceVisible").toBool() == (expected == 3) &&
        page->property("wallboardVisible").toBool() == (expected == 4);
}
bool select_dashboard_tab(const QObject& root, const char* name, int expected) {
    return click_search_control(root, name) && dashboard_tab_matches(root, expected);
}

// Verify the actual rendered aggregate view, not the ordinary analyst filters.
bool wallboard_matches(const QObject& root, int events, int active, int highCritical,
                       const char* severity, const char* activity, const char* attention) {
    const auto* board = search_control(root, "wallboard");
    const bool matches = board && board->property("visible").toBool() &&
        board->property("eventCount").toInt() == events &&
        board->property("activeCount").toInt() == active &&
        board->property("highCritical").toInt() == highCritical &&
        board->property("severityCounts").toString() == QString::fromLatin1(severity) &&
        board->property("activityCounts").toString() == QString::fromLatin1(activity) &&
        board->property("attentionText").toString().startsWith(QString::fromLatin1(attention));
    if (!matches) {
        std::cerr << "UX4 Wallboard state mismatch: present=" << (board != nullptr);
        if (board) {
            std::cerr << " visible=" << board->property("visible").toBool()
                      << " events=" << board->property("eventCount").toInt() << '/' << events
                      << " active=" << board->property("activeCount").toInt() << '/' << active
                      << " highCritical=" << board->property("highCritical").toInt() << '/' << highCritical
                      << " severityMatches=" << (board->property("severityCounts").toString() == QString::fromLatin1(severity))
                      << " activityMatches=" << (board->property("activityCounts").toString() == QString::fromLatin1(activity))
                      << " attentionMatches=" << board->property("attentionText").toString().startsWith(QString::fromLatin1(attention));
        }
        std::cerr << '\n';
    }
    return matches;
}
// Exercise the same attention component with synthetic scalar inputs only.
// This is not a manager response or an injected production snapshot.
bool wallboard_attention_matches(QQmlEngine& engine) {
    QQmlComponent component(&engine);
    component.loadFromModule(QStringLiteral("io.github.spilledmilkfactory.KnetSentry"),
                             QStringLiteral("WallboardAttention"));
    const QVariantMap initial{{QStringLiteral("highCritical"), -1}, {QStringLiteral("textScale"), 1.0}};
    const std::unique_ptr<QObject> attention(component.createWithInitialProperties(initial));
    if (!attention) { return false; }
    const auto matches = [&](int count, const char* prefix, const char* background) {
        return attention->setProperty("highCritical", count) &&
            attention->property("attentionText").toString().startsWith(QString::fromUtf8(prefix)) &&
            attention->property("color").value<QColor>() == QColor(QString::fromLatin1(background));
    };
    return matches(-1, "ALERT ATTENTION UNKNOWN", "#65400c") &&
        matches(0, "NO HIGH / CRITICAL", "#65400c") &&
        matches(7, "ATTENTION — 7 HIGH / CRITICAL", "#991b2b") &&
        attention->setProperty("localReview", true) && matches(-1, "ALERT ATTENTION UNKNOWN", "#65400c") &&
        attention->setProperty("localActive", true) && matches(-1, "REVIEW REQUIRED", "#991b2b") &&
        matches(7, "ATTENTION — 7 HIGH / CRITICAL", "#991b2b") &&
        attention->setProperty("localReview", false) && matches(0, "NO HIGH / CRITICAL", "#65400c") &&
        attention->setProperty("localActive", false) && matches(-1, "ALERT ATTENTION UNKNOWN", "#65400c");
}
// Startup of the embedded page stack and effective QQuickItem visibility can
// lag engine.loadFromModule(). Drive the event loop before exercising the
// rendered tabs, rather than treating pre-show visibility as a test failure.
// This is test-only; no requests, preferences or production startup change.
bool select_initial_dashboard_tab(const QObject& root, const char* name, int expected) {
    QEventLoop loop;
    QTimer check;
    QTimer deadline;
    deadline.setSingleShot(true);
    bool selected = false;
    QObject::connect(&deadline, &QTimer::timeout, &loop, [&] {
        std::cerr << "UX2 tab startup failure: "
                  << (selected ? "selected-panel-not-visible" : "overview-not-visible") << '\n';
        loop.exit(1);
    });
    QObject::connect(&check, &QTimer::timeout, &loop, [&] {
        if (root.property("currentPageSection").toString() != QStringLiteral("dashboard")) { return; }
        if (!selected) {
            if (!dashboard_tab_matches(root, 0)) { return; }
            const auto* tab = search_control(root, name);
            if (!tab || !tab->property("visible").toBool() || !click_search_control(root, name)) {
                std::cerr << "UX2 tab startup failure: control-unavailable\n";
                loop.exit(1); return;
            }
            selected = true;
        }
        if (dashboard_tab_matches(root, expected)) { loop.exit(0); }
    });
    check.start(20);
    deadline.start(1500);
    return loop.exec() == 0;
}

// Exercise the focused Qt Quick item's real key path. No model mutation here.
void send_key(QQuickWindow& window, int key) {
    QKeyEvent press(QEvent::KeyPress, key, Qt::NoModifier);
    QKeyEvent release(QEvent::KeyRelease, key, Qt::NoModifier);
    QCoreApplication::sendEvent(&window, &press);
    QCoreApplication::sendEvent(&window, &release);
}

bool focus_control(QObject* control) {
    auto* item = qobject_cast<QQuickItem*>(control);
    if (!item || !item->isEnabled() || !item->isVisible()) { return false; }
    item->forceActiveFocus(Qt::TabFocusReason);
    return item->hasActiveFocus();
}

// Verify the actual visible delegate, including its explicit background, in
// both cursor states. Platform theme sampling is also required on the host.
double relative_luminance(const QColor& color) {
    const auto linear = [](double channel) {
        return channel <= 0.04045 ? channel / 12.92 : std::pow((channel + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * linear(color.redF()) + 0.7152 * linear(color.greenF()) + 0.0722 * linear(color.blueF());
}
bool record_palette_matches(QObject* list, bool highlighted) {
    auto* row = list->property("currentItem").value<QObject*>();
    if (!row || row->property("highlighted").toBool() != highlighted) { return false; }
    const auto* label = row->property("contentItem").value<QObject*>();
    const auto* surface = row->property("background").value<QObject*>();
    if (!label || !surface) { return false; }
    const auto background = surface->property("color").value<QColor>();
    const auto expected = row->property("recordForeground").value<QColor>();
    if (!background.isValid() || background.alpha() != 255 ||
        background != row->property("recordBackground").value<QColor>()) { return false; }
    const auto matches = [&](const QObject& cell) {
        const auto foreground = cell.property("color").value<QColor>();
        const double foregroundLight = relative_luminance(foreground);
        const double backgroundLight = relative_luminance(background);
        const double contrast = (std::max(foregroundLight, backgroundLight) + 0.05) /
                                (std::min(foregroundLight, backgroundLight) + 0.05);
        return foreground.isValid() && foreground.alpha() == 255 && contrast >= 4.5 && foreground == expected;
    };
    if (label->objectName() != QStringLiteral("ux3RecordCells")) { return matches(*label); }
    const auto* layout = qobject_cast<const QQuickItem*>(label);
    if (!layout) { return false; }
    QStringList values;
    // Iterate the implicitly shared Qt list through const iterators.
    const auto cells = layout->childItems();
    for (const auto* cell : cells) {
        if (cell->objectName() != QStringLiteral("ux3RecordCell") || !cell->isVisible()) { continue; }
        if (!matches(*cell)) { return false; }
        values.append(cell->property("text").toString());
    }
    const auto eventLabel = row->property("eventLabel");
    const auto original = eventLabel.isValid() ? eventLabel.toString() : row->property("alertLabel").toString();
    const bool structured = label->property("structured").toBool();
    const qsizetype expectedCells = structured ? (eventLabel.isValid() ? 3 : 4) : 1;
    return values.size() == expectedCells && values.join(QStringLiteral(" · ")) == original;
}
bool keyboard_inspect(QQuickWindow& window, const QObject& root, const char* name, int index) {
    auto* list = search_control(root, name);
    if (!list || index < 0 || index >= list->property("count").toInt() ||
        !focus_control(list) || !list->setProperty("currentIndex", 0)) { return false; }
    QCoreApplication::processEvents();
    if (!record_palette_matches(list, true) ||
        !focus_control(root.property("navigationFocusControl").value<QObject*>()) ||
        !record_palette_matches(list, false) || !focus_control(list)) { return false; }
    send_key(window, Qt::Key_Up);
    if (list->property("currentIndex").toInt() != 0) { return false; }
    if (list->property("count").toInt() > 1) {
        send_key(window, Qt::Key_Down);
        if (list->property("currentIndex").toInt() != 1) { return false; }
        send_key(window, Qt::Key_Up);
        if (list->property("currentIndex").toInt() != 0) { return false; }
    }
    for (int step = 0; step < index; ++step) { send_key(window, Qt::Key_Down); }
    if (list->property("currentIndex").toInt() != index) { return false; }
    send_key(window, Qt::Key_Return);
    return true;
}

// Standalone event/alert integrations exercise both responsive modes using
// the same authorized page. Their polling timer is paused by the caller.
bool structured_record_layouts(QQuickWindow& window, const QObject& root, const char* name) {
    auto* list = search_control(root, name);
    if (!list || list->property("count").toInt() <= 0) { return false; }
    const auto originalSize = window.size();
    const auto settle = [] {
        QEventLoop layout;
        QTimer::singleShot(150, &layout, &QEventLoop::quit);
        layout.exec();
    };
    const auto checkMode = [&](const QSize& size, bool structured) {
        window.resize(size);
        settle();
        if (!focus_control(list) || !list->setProperty("currentIndex", 0)) { return false; }
        QCoreApplication::processEvents();
        const auto* row = list->property("currentItem").value<QObject*>();
        const auto* cells = row ? row->property("contentItem").value<QObject*>() : nullptr;
        return cells && cells->objectName() == QStringLiteral("ux3RecordCells") &&
            cells->property("structured").toBool() == structured && record_palette_matches(list, true);
    };
    const bool wide = checkMode(QSize(1920, 1080), true);
    const bool compact = checkMode(QSize(700, 600), false);
    window.resize(originalSize);
    settle();
    return wide && compact;
}

// Exercise the real native renderer in the sanitizer-covered navigation
// process. The synthetic values never enter the Dashboard or its models.
bool distribution_ring_matches(QQuickWindow& window) {
    knetsentry::desktop::DistributionRing ring(window.contentItem());
    ring.setWidth(124);
    ring.setHeight(124);
    ring.setZ(1000);
    const QColor track(QStringLiteral("#808080"));
    const QColor first(QStringLiteral("#e04040"));
    const QColor second(QStringLiteral("#4080e0"));
    const QColor third(QStringLiteral("#40b060"));
    if (!ring.setProperty("trackColor", track) || !ring.setProperty("color0", first) ||
        !ring.setProperty("color1", second) || !ring.setProperty("color2", third) ||
        !ring.setProperty("color3", first) || !ring.setProperty("color4", second) ||
        !ring.setProperty("color5", third)) { return false; }
    const auto render = [&ring](const QList<int>& counts) {
        if (!ring.setProperty("counts", QVariant::fromValue(counts))) { return QImage{}; }
        QImage image(124, 124, QImage::Format_ARGB32_Premultiplied);
        image.fill(Qt::transparent);
        {
            QPainter painter(&image);
            ring.paint(&painter);
        }
        return image;
    };
    const auto mixed_matches = [&first, &second, &third](const QImage& image) {
        if (image.isNull() || image.width() < 124 || image.height() < 124) { return false; }
        const auto sample = [&image](int x, int y) {
            return image.pixelColor(x * image.width() / 124, y * image.height() / 124).rgba();
        };
        return sample(98, 26) == first.rgba() && sample(98, 98) == second.rgba() &&
            sample(11, 62) == third.rgba();
    };
    const auto mixed = render({2, 2, 4});
    if (!mixed_matches(mixed) || mixed.pixelColor(62, 62).alpha() != 0) { return false; }
    const auto empty = render({0, 0, 0});
    if (empty.isNull() || empty.pixelColor(62, 11).rgba() != track.rgba() ||
        empty.pixelColor(62, 62).alpha() != 0) { return false; }
    const auto full = render({0, 0, 0, 0, 0, 8});
    if (full.isNull() || full.pixelColor(62, 11).rgba() != third.rgba() ||
        full.pixelColor(11, 62).rgba() != third.rgba()) { return false; }
    const auto invalid = render({8, 8, 0});
    if (invalid.isNull() || invalid.pixelColor(62, 11).alpha() != 0) { return false; }
    if (!ring.setProperty("counts", QVariant::fromValue(QList<int>{2, 2, 4}))) { return false; }
    // Exercise the actual scene-graph item and texture lifecycle as well as
    // the direct raster assertions. No screenshots or private data are saved.
    QCoreApplication::processEvents();
    const auto grab = ring.grabToImage(QSize(124, 124));
    if (!grab) { return false; }
    QEventLoop loop;
    QObject::connect(grab.data(), &QQuickItemGrabResult::ready, &loop, &QEventLoop::quit);
    QTimer::singleShot(1500, &loop, &QEventLoop::quit);
    if (grab->image().isNull()) { loop.exec(); }
    return mixed_matches(grab->image());
}

bool requests_text_only(int argc, char *argv[]) {
    for (int i = 1; i < argc; ++i) {
        const std::string_view argument(argv[i]);
        if (argument == "--help" || argument == "-h" || argument == "--version" ||
            argument == "-v") {
            return true;
        }
    }
    return false;
}
} // namespace

int main(int argc, char *argv[]) {
    if (argc >= 2 && std::string_view(argv[1]) == "--storage-preview-worker") {
        return knetsentry::desktop::storage_preview::worker(argc, argv);
    }
    // Informational commands must work in headless consoles and on hosts
    // without a working Wayland/X11 display. Do not construct QGuiApplication.
    if (requests_text_only(argc, argv)) {
        QCoreApplication app(argc, argv);
        set_application_metadata();
        QCommandLineParser parser;
        configure_parser(parser);
        parser.process(app);
        return 0;
    }

    const bool plain_launch = argc == 1;
    QGuiApplication app(argc, argv);
    set_application_metadata();
    QGuiApplication::setDesktopFileName(
        QStringLiteral("io.github.spilledmilkfactory.KnetSentry"));

    // Fixed-code structured diagnostics. Never pass QML errors, CLI strings,
    // credentials or framework messages to this privacy-safe publisher.
    knetsentry::core::DiagnosticLogger diagnostics(std::clog);
    auto publish = [&diagnostics](knetsentry::core::DiagnosticLevel level,
                                  knetsentry::core::DiagnosticEvent event,
                                  knetsentry::core::DiagnosticOutcome outcome) {
        if (!diagnostics.write({level, knetsentry::core::DiagnosticComponent::Desktop,
                                event, outcome})) {
            std::cerr << "KnetSentry: diagnostic sink unavailable.\n";
        }
    };
    publish(knetsentry::core::DiagnosticLevel::Info,
            knetsentry::core::DiagnosticEvent::GuiStarting,
            knetsentry::core::DiagnosticOutcome::Started);

    QCommandLineParser parser;
    configure_parser(parser);
    const QCommandLineOption qml_smoke_test(
        QStringLiteral("self-test-qml"),
        QStringLiteral("Load the embedded Kirigami window and exit; intended for tests."));
    const QCommandLineOption navigation_smoke_test(
        QStringLiteral("self-test-navigation"),
        QStringLiteral("Exercise all seven non-operational navigation pages and exit."));
    parser.addOption(qml_smoke_test);
    parser.addOption(navigation_smoke_test);
    const QCommandLineOption visual_smoke_test(
        QStringLiteral("self-test-visual"),
        QStringLiteral("Verify the embedded visual design tokens and QML pages."));
    parser.addOption(visual_smoke_test);
    const QCommandLineOption health_smoke_test(
        QStringLiteral("self-test-health"),
        QStringLiteral("Bounded live health/disconnect/reconnect integration test."));
    parser.addOption(health_smoke_test);
    const QCommandLineOption control_smoke_test(QStringLiteral("self-test-daemon-controls"),
        QStringLiteral("Exercise toolbar controls against a private foreground manager."));
    parser.addOption(control_smoke_test);
    const QCommandLineOption telemetry_smoke_test(QStringLiteral("self-test-telemetry"),
        QStringLiteral("Verify rendered local status and disconnect using a synthetic test pipe."));
    parser.addOption(telemetry_smoke_test);
    const QCommandLineOption events_smoke_test(QStringLiteral("self-test-events"),
        QStringLiteral("Verify rendered event explorer against the private M6.8 synthetic store."));
    parser.addOption(events_smoke_test);
    const QCommandLineOption storage_preview_test(QStringLiteral("self-test-storage-preview"),
        QStringLiteral("Verify storage preview against a disposable local directory."), QStringLiteral("mode"));
    parser.addOption(storage_preview_test);
    const QCommandLineOption performance_test(QStringLiteral("self-test-performance"),
        QStringLiteral("Measure bounded GUI interactions against the disposable M8.9 fixture."));
    parser.addOption(performance_test);
    const QCommandLineOption alerts_smoke_test(QStringLiteral("self-test-alerts"),
        QStringLiteral("Verify rendered alert interface against a disposable M7.7 synthetic ledger."));
    parser.addOption(alerts_smoke_test);
    const QCommandLineOption notifications_test(QStringLiteral("self-test-notifications"),
        QStringLiteral("Verify privacy-minimized notices against a disposable fixture."), QStringLiteral("mode"));
    parser.addOption(notifications_test);
    const QCommandLineOption dashboard_smoke_test(QStringLiteral("self-test-dashboard"),
        QStringLiteral("Verify rendered read-only dashboard against a disposable synthetic store."));
    parser.addOption(dashboard_smoke_test);
    const QCommandLineOption dashboard_denied_test(QStringLiteral("self-test-dashboard-denied"),
        QStringLiteral("Verify dashboard refusal against a default-deny manager."));
    parser.addOption(dashboard_denied_test);
    const QCommandLineOption workspace_test(QStringLiteral("self-test-workspace"),
        QStringLiteral("Exercise workspace persistence against an isolated configuration root."), QStringLiteral("mode"));
    parser.addOption(workspace_test);
    const QCommandLineOption timeline_test(QStringLiteral("self-test-timeline"),
        QStringLiteral("Verify rendered timeline against an isolated fixture."), QStringLiteral("mode"));
    parser.addOption(timeline_test);
    const QCommandLineOption relationship_test(QStringLiteral("self-test-relationships"),
        QStringLiteral("Verify rendered registry and isolated demonstration relationships."), QStringLiteral("mode"));
    parser.addOption(relationship_test);
    const QCommandLineOption live_lifecycle_test(QStringLiteral("self-test-live-lifecycle"),
        QStringLiteral("Test automatic owned-manager startup and close without LAN acquisition."));
    parser.addOption(live_lifecycle_test);
    const QCommandLineOption owned_storage_test(QStringLiteral("self-test-owned-storage"),
        QStringLiteral("Exercise approved desktop-owned storage using a disposable isolated fixture."), QStringLiteral("fixture"));
    parser.addOption(owned_storage_test);
    const QCommandLineOption owned_volume_test(QStringLiteral("self-test-owned-volumes"),
        QStringLiteral("Exercise desktop-owned volume storage using a disposable fixture."), QStringLiteral("fixture"));
    parser.addOption(owned_volume_test);
    parser.process(app);
    bool persistent = true;
    const auto options = parser.optionNames();
    for (const auto& option : options) {
        if (option.startsWith(QStringLiteral("self-test-"))) { persistent = false; }
    }
    // Other integration tests never read or write operator preferences.
    if (parser.isSet(workspace_test)) {
        const auto testRoot = qEnvironmentVariable("XDG_CONFIG_HOME");
        if (!testRoot.startsWith(QStringLiteral("/var/tmp/ks83-")) ||
            QDir::cleanPath(testRoot) != testRoot || testRoot.mid(9).contains(QLatin1Char('/'))) { return 2; }
        persistent = true;
    }
    knetsentry::desktop::WorkspaceModel workspace(persistent);
    // Storage tests may write only to their disposable configuration root.
    bool storagePersistent = persistent && !parser.isSet(workspace_test);
    if (parser.isSet(storage_preview_test)) {
        const auto ipc = parser.value(QStringLiteral("ipc-dir"));
        const auto config = qEnvironmentVariable("XDG_CONFIG_HOME");
        if (!ipc.startsWith(QStringLiteral("/var/tmp/ks810-")) || !ipc.endsWith(QStringLiteral("/ipc")) ||
            QDir::cleanPath(ipc) != ipc || ipc.count(QLatin1Char('/')) != 4 ||
            config != ipc.chopped(4) + QStringLiteral("/config")) { return 2; }
        storagePersistent = true;
    }
    const bool testVolumes = parser.isSet(owned_volume_test);
    const auto ownedFixture = testVolumes ? parser.value(owned_volume_test) : parser.value(owned_storage_test);
    if (testVolumes) {
        if (::geteuid() == 0 || options.size() != 1 || QGuiApplication::platformName() != QStringLiteral("offscreen") ||
            !ownedFixture.startsWith(QStringLiteral("/var/tmp/ks-ux18b-")) || QDir::cleanPath(ownedFixture) != ownedFixture ||
            ownedFixture.count(QLatin1Char('/')) != 3 ||
            qEnvironmentVariable("XDG_CONFIG_HOME") != ownedFixture + QStringLiteral("/gui-private")) return 2;
        storagePersistent = true;
    }
    if (parser.isSet(owned_storage_test)) {
        if (::geteuid() == 0 || options.size() != 1 || QGuiApplication::platformName() != QStringLiteral("offscreen") ||
            !ownedFixture.startsWith(QStringLiteral("/var/tmp/ks42-")) || QDir::cleanPath(ownedFixture) != ownedFixture ||
            ownedFixture.count(QLatin1Char('/')) != 3 ||
            qEnvironmentVariable("XDG_CONFIG_HOME") != ownedFixture + QStringLiteral("/gui-private")) return 2;
        storagePersistent = true;
    }
    knetsentry::desktop::StoragePreviewModel storagePreview(storagePersistent, persistent && !parser.isSet(workspace_test));

    // The model outlives QML and is not a management authority.
    knetsentry::desktop::ServiceHealthModel health(parser.value(QStringLiteral("ipc-dir")));
    if (parser.isSet(QStringLiteral("operational-health"))) {
        if (!parser.isSet(QStringLiteral("ipc-dir"))) return 2;
        health.enableOperationalHealth();
    }
    if (parser.isSet(QStringLiteral("agent-status-stdin")) && !health.attachTelemetry(STDIN_FILENO)) {
        std::cerr << "KnetSentry: local status pipe rejected.\n";
        return 2;
    }
    knetsentry::desktop::DaemonControl control(health, parser.isSet(QStringLiteral("ipc-dir")),
        QDir::cleanPath(QCoreApplication::applicationDirPath() + QStringLiteral("/../manager/knetsentryd")));
    const auto graphical_platform = QGuiApplication::platformName();
    const bool lan_requested = parser.isSet(QStringLiteral("lan-sensor")) || parser.isSet(QStringLiteral("lan-scope"));
    const bool discovery_requested = parser.isSet(QStringLiteral("lan-discovery"));
    if ((lan_requested || discovery_requested) &&
        (options.size() != (lan_requested ? 2 : 0) + (discovery_requested ? 1 : 0) ||
         ::geteuid() == 0 || (graphical_platform != QStringLiteral("xcb") && !graphical_platform.startsWith(QStringLiteral("wayland"))))) return 2;
    if (lan_requested && (!parser.isSet(QStringLiteral("lan-sensor")) || !parser.isSet(QStringLiteral("lan-scope")) ||
        parser.value(QStringLiteral("lan-sensor")).isEmpty() || parser.value(QStringLiteral("lan-scope")).isEmpty())) return 2;
    if (discovery_requested && parser.value(QStringLiteral("lan-discovery")).isEmpty()) return 2;
    if (lan_requested) control.configureNetwork(parser.value(QStringLiteral("lan-sensor")), parser.value(QStringLiteral("lan-scope")));
    if (discovery_requested) control.configureDiscovery(parser.value(QStringLiteral("lan-discovery")));
    const bool live_session = (plain_launch || lan_requested || discovery_requested) && ::geteuid() != 0 &&
        (graphical_platform == QStringLiteral("xcb") ||
         graphical_platform.startsWith(QStringLiteral("wayland")));
    const bool ownedStorageSession = live_session || parser.isSet(owned_storage_test) || testVolumes;
    if (ownedStorageSession && !parser.isSet(QStringLiteral("ipc-dir"))) {
        if (parser.isSet(owned_storage_test) || testVolumes) {
            control.configureStorage(ownedFixture + QStringLiteral("/desktop-audit"));
        } else {
            const auto dataRoot = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
            if (QDir::isAbsolutePath(dataRoot)) {
                control.configureStorage(dataRoot + QStringLiteral("/knetsentry-audit"));
                // Explicit provisioning of a private ingress profile and registry
                // in these dedicated paths is the opt-in; never infer LAN authority.
                const auto profile = dataRoot + QStringLiteral("/knetsentry-ingress");
                const auto registry = dataRoot + QStringLiteral("/knetsentry-enrollment");
                const QFileInfo profileInfo(profile);
                if (profileInfo.exists() || profileInfo.isSymLink()) control.configureIngress(profile, registry);
            }
        }
        if (live_session || testVolumes) {
            control.configureVolumeStorage();
            QObject::connect(&control, &knetsentry::desktop::DaemonControl::volumeChanged, &storagePreview, [&] {
                storagePreview.setVolumeState(true, control.volumeReady(), control.activeRawSlot(), control.activeIndexSlot(), control.volumeStatus());
            });
            QObject::connect(&storagePreview, &knetsentry::desktop::StoragePreviewModel::primaryRequested,
                &control, &knetsentry::desktop::DaemonControl::requestPrimary);
            storagePreview.setVolumeState(true, false, -1, -1, {});
            control.setStoragePools(storagePreview.savedPool(true), storagePreview.savedPool(false));
            control.configureRetention(storagePreview.retentionPolicyArgument());
            storagePreview.setRetentionEditable(control.canStart());
            QObject::connect(&control, &knetsentry::desktop::DaemonControl::changed, &storagePreview, [&] {
                storagePreview.setRetentionEditable(control.canStart());
            });
            QObject::connect(&storagePreview, &knetsentry::desktop::StoragePreviewModel::retentionChanged, &control, [&] {
                control.configureRetention(storagePreview.retentionPolicyArgument());
            });
        } else control.setStorageSelection(storagePreview.savedRaw(), storagePreview.savedIndex());
        const auto updateSelection = [&control, &storagePreview] {
            if (!storagePreview.busy()) {
                if (control.volumeMode()) control.setStoragePools(storagePreview.savedPool(true), storagePreview.savedPool(false));
                else control.applyStorageSelection(storagePreview.savedRaw(), storagePreview.savedIndex());
            }
        };
        QObject::connect(&storagePreview, &knetsentry::desktop::StoragePreviewModel::changed, &control, updateSelection);
    }
    knetsentry::desktop::LiveLanModel liveLan(live_session);
    QObject::connect(&control, &knetsentry::desktop::DaemonControl::changed, &liveLan, [&] {
        liveLan.setManagerReady(control.canStop() && (health.available() ||
            health.queryState() == knetsentry::service::HealthQueryState::Pending));
    });
    knetsentry::desktop::EventExplorerModel events(parser.value(QStringLiteral("ipc-dir")));
    knetsentry::desktop::NetworkIntelligenceModel networkIntelligence(parser.value(QStringLiteral("ipc-dir")));
    QObject::connect(&health, &knetsentry::desktop::ServiceHealthModel::changed, &networkIntelligence, [&] {
        const auto state = health.queryState();
        if (state == knetsentry::service::HealthQueryState::Unavailable || state == knetsentry::service::HealthQueryState::Invalid) networkIntelligence.clear();
    });
    knetsentry::desktop::AlertModel alerts(parser.value(QStringLiteral("ipc-dir")));
    QObject::connect(&storagePreview, &knetsentry::desktop::StoragePreviewModel::storageNotice,
                     &alerts, &knetsentry::desktop::AlertModel::recordStorageNotice);
    QObject::connect(&control, &knetsentry::desktop::DaemonControl::primaryChanged,
        &storagePreview, &knetsentry::desktop::StoragePreviewModel::recordPrimaryNotice);
    QObject::connect(&control, &knetsentry::desktop::DaemonControl::primaryChanged, &alerts,
        [&alerts](bool raw, int slot) { alerts.recordStorageNotice(raw, slot, 5); });
    QObject::connect(&control, &knetsentry::desktop::DaemonControl::storageAvailabilityChanged,
        &alerts, &knetsentry::desktop::AlertModel::recordStorageAvailability);
    knetsentry::desktop::DashboardModel dashboard(parser.value(QStringLiteral("ipc-dir")));
    QObject::connect(&health, &knetsentry::desktop::ServiceHealthModel::changed, &dashboard, [&] {
        const auto state = health.queryState();
        if (state == knetsentry::service::HealthQueryState::Unavailable || state == knetsentry::service::HealthQueryState::Invalid) {
            dashboard.clear();
        }
    });
    knetsentry::desktop::TimelineModel timeline(parser.value(QStringLiteral("ipc-dir")));
    QObject::connect(&health, &knetsentry::desktop::ServiceHealthModel::changed, &timeline, [&] {
        const auto state = health.queryState();
        if (state == knetsentry::service::HealthQueryState::Unavailable || state == knetsentry::service::HealthQueryState::Invalid) { timeline.clear(); }
    });
    if (ownedStorageSession && !parser.isSet(QStringLiteral("ipc-dir"))) {
        QObject::connect(&control, &knetsentry::desktop::DaemonControl::changed, &events, [&] {
            const auto directory = control.approvedQueryDirectory();
            events.setDirectory(directory); dashboard.setDirectory(directory); timeline.setDirectory(directory);
            networkIntelligence.setDirectory(directory);
        });
    }
    QQmlApplicationEngine engine;
    QQmlEngine::setObjectOwnership(&liveLan, QQmlEngine::CppOwnership);
    QQmlEngine::setObjectOwnership(&storagePreview, QQmlEngine::CppOwnership);
    QQmlEngine::setObjectOwnership(&timeline, QQmlEngine::CppOwnership);
    QQmlEngine::setObjectOwnership(&workspace, QQmlEngine::CppOwnership);
    QQmlEngine::setObjectOwnership(&dashboard, QQmlEngine::CppOwnership);
    QQmlEngine::setObjectOwnership(&alerts, QQmlEngine::CppOwnership);
    QQmlEngine::setObjectOwnership(&events, QQmlEngine::CppOwnership);
    QQmlEngine::setObjectOwnership(&networkIntelligence, QQmlEngine::CppOwnership);
    QQmlEngine::setObjectOwnership(&health, QQmlEngine::CppOwnership);
    QQmlEngine::setObjectOwnership(&control, QQmlEngine::CppOwnership);
    const int platformFontPixels = QFontInfo(app.font()).pixelSize();
    engine.setInitialProperties({{QStringLiteral("platformFontPixels"), platformFontPixels > 0 ? platformFontPixels : 14},
                                 {QStringLiteral("liveLanModel"), QVariant::fromValue(&liveLan)},
                                 {QStringLiteral("storageModel"), QVariant::fromValue(&storagePreview)},
                                 {QStringLiteral("timelineModel"), QVariant::fromValue(&timeline)},
                                 {QStringLiteral("workspaceModel"), QVariant::fromValue(&workspace)},
                                 {QStringLiteral("dashboardModel"), QVariant::fromValue(&dashboard)},
                                 {QStringLiteral("alertModel"), QVariant::fromValue(&alerts)},
                                 {QStringLiteral("eventModel"), QVariant::fromValue(&events)},
                                 {QStringLiteral("networkIntelligenceModel"), QVariant::fromValue(&networkIntelligence)},
                                 {QStringLiteral("healthModel"), QVariant::fromValue(&health)},
                                 {QStringLiteral("daemonControl"), QVariant::fromValue(&control)}});
    engine.loadFromModule("io.github.spilledmilkfactory.KnetSentry", "Main");
    if (engine.rootObjects().size() != 1) {
        publish(knetsentry::core::DiagnosticLevel::Error,
                knetsentry::core::DiagnosticEvent::GuiLoadRejected,
                knetsentry::core::DiagnosticOutcome::Failure);
        std::cerr << "KnetSentry: failed to instantiate the QML root window.\n";
        return 1;
    }
    auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst());
    if (window == nullptr || window->objectName() != QStringLiteral("knetSentryMainWindow")) {
        publish(knetsentry::core::DiagnosticLevel::Error,
                knetsentry::core::DiagnosticEvent::GuiLoadRejected,
                knetsentry::core::DiagnosticOutcome::Rejected);
        std::cerr << "KnetSentry: unexpected QML root; Kirigami startup not qualified.\n";
        return 1;
    }
    // No desktop notification payload, service, or history integration. The
    // operator may opt into a bounded platform window-attention hint only.
    QObject::connect(&alerts, &knetsentry::desktop::AlertModel::pageRequestFinished, window, [&alerts, window] {
        if (alerts.attentionEnabled() && !window->isActive()) { window->alert(3000); }
    });
    publish(knetsentry::core::DiagnosticLevel::Info,
            knetsentry::core::DiagnosticEvent::GuiReady,
            knetsentry::core::DiagnosticOutcome::Success);
    if (parser.isSet(relationship_test)) {
        const auto mode = parser.value(relationship_test);
        const bool populated = mode == QStringLiteral("registry");
        const bool empty = mode == QStringLiteral("empty");
        const bool unavailable = mode == QStringLiteral("unavailable");
        if (!populated && !empty && !unavailable) { return 2; }
        const auto settle = [](int delay) {
            QEventLoop loop;
            QTimer::singleShot(delay, &loop, &QEventLoop::quit);
            loop.exec();
        };
        const auto fail = [](const char* stage) {
            std::cerr << "M9.6 rendered relationships: FAIL " << stage << '\n';
            return 1;
        };
        if (populated || empty) {
            health.refresh();
            QElapsedTimer deadline;
            deadline.start();
            while (!health.relationshipRegistryReady() && deadline.elapsed() < 4000) { settle(25); }
            if (!health.relationshipRegistryReady()) { return fail("registry readiness"); }
        }
        window->resize(1600, 900);
        if (!window->setProperty("navigationRequest", QStringLiteral("assets"))) { return fail("navigation"); }
        settle(150);
        auto* panel = search_control(*window, "relationshipPanel");
        if (!panel || !panel->property("visible").toBool() || panel->property("demoActive").toBool() ||
            panel->property("displayedEdgeCount").toInt() != -1 || !panel->property("wide").toBool() ||
            panel->property("registryReady").toBool() != !unavailable ||
            panel->property("identityCount").toInt() != (populated ? 1 : empty ? 0 : -1)) {
            return fail("default evidence-only view");
        }
        const auto relationshipControl = [panel](const char* property) { return panel->property(property).value<QObject*>(); };
        auto* identity = relationshipControl("identityControl");
        auto* filter = relationshipControl("identityFilter");
        auto* demo = relationshipControl("demoControl");
        auto* example = relationshipControl("exampleControl");
        auto* edge = relationshipControl("edgeControl");
        auto* destination = relationshipControl("destinationControl");
        if (!identity || !filter || !demo || !example || !edge || !destination) { return fail("controls"); }
        if (populated) {
            if (!identity->setProperty("currentIndex", 0) ||
                panel->property("selectedIdentity").toString() != QStringLiteral("01010101010101010101010101010101") ||
                !filter->setProperty("currentIndex", 1)) { return fail("approved identity"); }
            settle(50);
            if (panel->property("identityCount").toInt() != 1 || !identity->setProperty("currentIndex", 0) ||
                panel->property("selectedIdentity").toString() != QStringLiteral("02020202020202020202020202020202")) {
                return fail("revoked identity");
            }
        }
        if (!demo->setProperty("checked", true) || !QMetaObject::invokeMethod(demo, "toggled")) {
            return fail("demonstration opt-in");
        }
        settle(50);
        if (!panel->property("demoActive").toBool() || !panel->property("selectedIdentity").toString().isEmpty() ||
            panel->property("identityCount").toInt() != -1 || panel->property("displayedEdgeCount").toInt() != 1 ||
            !focus_control(edge)) { return fail("isolated demo and focus"); }
        send_key(*window, Qt::Key_Space);
        settle(50);
        if (panel->property("exampleSelection").toInt() != 1 ||
            !panel->property("detailText").toString().contains(QStringLiteral("unauthenticated observation"))) {
            return fail("observed selection");
        }
        if (!example->setProperty("currentIndex", 1) || !QMetaObject::invokeMethod(edge, "clicked") ||
            !panel->property("detailText").toString().contains(QStringLiteral("prefix membership only"))) {
            return fail("inferred selection");
        }
        if (!example->setProperty("currentIndex", 2) || !QMetaObject::invokeMethod(edge, "clicked") ||
            panel->property("displayedEdgeCount").toInt() != 0 ||
            !panel->property("detailText").toString().contains(QStringLiteral("No relationship is asserted"))) {
            return fail("unavailable relationship");
        }
        window->resize(700, 600);
        settle(150);
        if (panel->property("wide").toBool() || !focus_control(destination) ||
            !QMetaObject::invokeMethod(destination, "clicked") || panel->property("exampleSelection").toInt() != 2) {
            return fail("compact layout and selection");
        }
        health.setDirectory(QString{});
        if (!demo->setProperty("checked", false) || !QMetaObject::invokeMethod(demo, "toggled")) {
            return fail("demonstration exit");
        }
        settle(50);
        if (panel->property("demoActive").toBool() || panel->property("registryReady").toBool() ||
            panel->property("identityCount").toInt() != -1 || !panel->property("selectedIdentity").toString().isEmpty() ||
            !panel->property("detailText").toString().isEmpty()) { return fail("cleared evidence"); }
        if (!demo->setProperty("checked", true) || !QMetaObject::invokeMethod(demo, "toggled") ||
            !window->setProperty("navigationRequest", QStringLiteral("dashboard")) ||
            !window->setProperty("navigationRequest", QStringLiteral("assets"))) { return fail("page lifecycle"); }
        settle(100);
        const auto* reopened = search_control(*window, "relationshipPanel");
        if (!reopened || reopened->property("demoActive").toBool() ||
            reopened->property("identityCount").toInt() != -1) { return fail("page reset"); }
        std::cout << "M9.6 rendered registry, provenance, compact layout and demo lifecycle: PASS\n";
        return 0;
    }
    if (parser.isSet(workspace_test)) {
        const auto mode = parser.value(workspace_test);
        QCoreApplication::processEvents();
        if (window->width() != 1920 || window->height() != 1080 ||
            window->visibility() != QWindow::Windowed) {
            std::cerr << "M8.3 default windowed geometry: FAIL\n";
            return 1;
        }
        std::cout << "M8.3 default windowed geometry: PASS\n";
        if (mode == QStringLiteral("write")) {
            if (!select_dashboard_tab(*window, "dashboardWorkspaceTab", 3)) { return 1; }
            auto* button = window->property("workspaceEvidenceButton").value<QObject*>();
            if (!button || !QMetaObject::invokeMethod(button, "clicked")) { return 1; }
            auto* resize = window->property("workspaceResizeControl").value<QObject*>();
            if (!resize || !resize->setProperty("value", 65) ||
                !QMetaObject::invokeMethod(resize, "valueModified")) { return 1; }
            auto* save = window->property("workspaceSaveButton").value<QObject*>();
            if (!save || !QMetaObject::invokeMethod(save, "clicked")) { return 1; }
        } else if (mode != QStringLiteral("restore") && mode != QStringLiteral("default")) { return 2; }
        QCoreApplication::processEvents();
        const bool defaults = mode == QStringLiteral("default");
        if (!select_dashboard_tab(*window, "dashboardOverviewTab", 0)) { return 1; }
        const auto* healthTabControl = search_control(*window, "dashboardHealthTab");
        const auto* telemetryTabControl = search_control(*window, "dashboardTelemetryTab");
        if (!healthTabControl || !telemetryTabControl ||
            healthTabControl->property("enabled").toBool() != defaults ||
            telemetryTabControl->property("enabled").toBool() != defaults) { return 1; }
        if (defaults && (!select_dashboard_tab(*window, "dashboardHealthTab", 1) ||
                         !select_dashboard_tab(*window, "dashboardTelemetryTab", 2) ||
                         !select_dashboard_tab(*window, "dashboardOverviewTab", 0))) { return 1; }
        if (workspace.ratio() != (defaults ? 50 : 65) || !workspace.charts() ||
            workspace.health() != defaults || workspace.telemetry() != defaults ||
            window->property("workspaceHealthVisible").toBool() ||
            window->property("workspaceTelemetryVisible").toBool() ||
            !window->property("workspaceChartsVisible").toBool() ||
            !window->property("currentDashboardHistogramCounts").toString().isEmpty()) { return 1; }
        auto settle = [] {
            QEventLoop loop;
            QTimer::singleShot(200, &loop, &QEventLoop::quit);
            loop.exec();
        };
        window->resize(1600, 900);
        settle();
        if (window->property("workspaceColumns").toInt() != 2 ||
            window->property("workspaceOverviewWidth").toReal() <= 0 ||
            window->property("workspaceChartWidth").toReal() <= 0 ||
            (!defaults && window->property("workspaceOverviewWidth").toReal() <=
                          window->property("workspaceChartWidth").toReal())) { return 1; }
        window->resize(700, 600);
        settle();
        if (window->property("workspaceColumns").toInt() != 1) { return 1; }
        if (!window->setProperty("navigationRequest", QStringLiteral("assets"))) { return 1; }
        QCoreApplication::processEvents();
        if (!window->property("currentPageTelemetryVisible").toBool()) { return 1; }
        std::cout << "M8.3 workspace rendered preferences: PASS\n";
        return 0;
    }
    if (parser.isSet(qml_smoke_test)) {
        std::cout << "KnetSentry M1.3 Kirigami QML smoke: PASS (not an operational SIEM)\n";
        return 0;
    }
    if (parser.isSet(visual_smoke_test)) {
        QObject *root = engine.rootObjects().constFirst();
        if (root->property("visualSystemVersion").toString() != QStringLiteral("M1.5") ||
            !root->property("visualTokensValid").toBool() ||
            !root->property("coverageBandVisible").toBool() ||
            root->property("dashboardPageHighCritical").toInt() != -1 ||
            root->property("currentPageVisualSystem").toString() != QStringLiteral("M1.5")) {
            std::cerr << "KnetSentry: visual token contract failed.\n";
            return 1;
        }
        window->resize(1600, 900);
        QCoreApplication::processEvents();
        if (!dashboard_tab_matches(*root, 0) ||
            !select_dashboard_tab(*root, "dashboardHealthTab", 1) ||
            !select_dashboard_tab(*root, "dashboardTelemetryTab", 2) ||
            !select_dashboard_tab(*root, "dashboardWorkspaceTab", 3) ||
            !select_dashboard_tab(*root, "dashboardWallboardTab", 4) ||
            !wallboard_matches(*root, -1, -1, -1, "", "", "ALERT ATTENTION UNKNOWN") ||
            !select_dashboard_tab(*root, "dashboardOverviewTab", 0) || dashboard.busy()) { return 1; }
        if (!wallboard_attention_matches(engine) || !select_dashboard_tab(*root, "dashboardWallboardTab", 4)) { return 1; }
        const auto wallboardLayoutMatches = [&](const QSize& size, bool wide) {
            window->resize(size);
            QEventLoop layout;
            QTimer::singleShot(150, &layout, &QEventLoop::quit);
            layout.exec();
            const auto* board = search_control(*root, "wallboard");
            return board && board->property("wide").toBool() == wide &&
                wallboard_matches(*root, -1, -1, -1, "", "", "ALERT ATTENTION UNKNOWN");
        };
        if (!wallboardLayoutMatches(QSize(1920, 1080), true) ||
            !wallboardLayoutMatches(QSize(700, 600), false) ||
            !select_dashboard_tab(*root, "dashboardOverviewTab", 0)) { return 1; }
        window->resize(1600, 900);
        QCoreApplication::processEvents();
        const auto* metricCard = search_control(*root, "ux5MetricCard");
        const auto* chartPanel = search_control(*root, "ux5Chart");
        const auto* overviewNav = root->property("wideDashboardNavigationControl").value<QObject*>();
        const auto* overviewPage = root->property("currentSectionPage").value<QObject*>();
        if (!metricCard || !metricCard->property("metricCard").toBool() ||
            metricCard->property("metric").toString() != QStringLiteral("—") ||
            metricCard->property("metricPixelSize").toInt() <= root->property("scaledBodySize").toInt() ||
            metricCard->property("contentInset").toInt() != 10 ||
            !chartPanel || chartPanel->property("panelRadius").toInt() != 10 ||
            !overviewNav || !overviewNav->property("highlighted").toBool() ||
            !overviewPage || overviewPage->property("contentInset").toInt() != 16) {
            std::cerr << "UX5: shared panel and navigation presentation mismatch.\n";
            return 1;
        }
        std::cout << "UX4 wallboard responsive layout selection: PASS\n";
        std::cout << "UX4 attention component unknown, zero and positive semantics: PASS\n";
        std::cout << "LIVE5 local and stored attention separation and withdrawal: PASS\n";
        std::cout << "UX2 exclusive Dashboard tabs and local navigation: PASS\n";
        auto* wideSettings = root->property("wideSettingsNavigationControl").value<QObject*>();
        if (!root->property("wideNavigationVisible").toBool() || !wideSettings ||
            !QMetaObject::invokeMethod(wideSettings, "clicked")) {
            std::cerr << "KnetSentry: settings page could not be selected.\n";
            return 1;
        }
        QCoreApplication::processEvents();
        if (root->property("activeSection").toString() != QStringLiteral("settings") ||
            root->property("currentPageVisualSystem").toString() != QStringLiteral("M1.5")) {
            std::cerr << "KnetSentry: visual system not active on settings page.\n";
            return 1;
        }
        if (!wideSettings->property("highlighted").toBool() ||
            overviewNav->property("highlighted").toBool()) {
            std::cerr << "UX5: selected destination presentation mismatch.\n";
            return 1;
        }
        std::cout << "UX5 shared panel hierarchy and selected navigation: PASS\n";
        auto* motionToggle = root->property("reduceMotionControl").value<QObject*>();
        if (motionToggle != search_control(*root, "reduceMotionControl")) { return 1; }
        if (!motionToggle || !motionToggle->property("checked").toBool() ||
            root->property("motionDuration").toInt() != 0 ||
            root->property("navigationAnimationRunning").toBool() ||
            root->property("loadingAnimationRunning").toBool() ||
            root->property("operationFeedbackVisible").toBool() ||
            root->property("displayedHealthPulse").toBool()) { return 1; }
        if (!motionToggle->setProperty("checked", false) ||
            !QMetaObject::invokeMethod(motionToggle, "toggled") || root->property("reduceMotion").toBool()) { return 1; }
        const int platform_motion_duration = root->property("platformMotionDuration").toInt();
        const int duration = root->property("motionDuration").toInt();
        if ((platform_motion_duration <= 1 && duration != 0) ||
            (platform_motion_duration > 1 &&
             (duration <= 0 || duration > 120 || duration > platform_motion_duration))) { return 1; }
        // Rapid navigation must be immediate, bounded and independent of motion.
        for (int pass = 0; pass < 16; ++pass) {
            const auto section = pass % 2 == 0 ? QStringLiteral("dashboard") : QStringLiteral("settings");
            if (!root->setProperty("navigationRequest", section) ||
                root->property("activeSection").toString() != section ||
                root->property("navigationDepth").toInt() != 1 ||
                root->property("reduceMotion").toBool() ||
                (root->property("reduceMotionControl").value<QObject*>() != nullptr) !=
                    (section == QStringLiteral("settings"))) { return 1; }
        }
        if (root->property("motionAllowed").toBool() != root->property("navigationAnimationRunning").toBool()) { return 1; }
        // SectionPage is replaced on navigation; never dereference the retired checkbox.
        motionToggle = root->property("reduceMotionControl").value<QObject*>();
        if (!motionToggle || motionToggle->property("checked").toBool() ||
            !motionToggle->setProperty("checked", true) || !QMetaObject::invokeMethod(motionToggle, "toggled") ||
            !root->property("reduceMotion").toBool() || root->property("motionDuration").toInt() != 0 ||
            root->property("navigationAnimationRunning").toBool() || root->property("loadingAnimationRunning").toBool() ||
            root->property("displayedHealthPulse").toBool()) { return 1; }
        const int base = root->property("scaledBodySize").toInt();
        if (base < 1 || root->property("textScalePercent").toInt() != 100 || !apply_search_preset(*root, "textScaleControl", 2) ||
            root->property("textScalePercent").toInt() != 150 ||
            root->property("scaledBodySize").toInt() <= base ||
            !root->setProperty("navigationRequest", QStringLiteral("events")) ||
            root->property("textScalePercent").toInt() != 150 ||
            !focus_control(search_control(*root, "keyboardContent")) ||
            !root->setProperty("navigationRequest", QStringLiteral("settings")) ||
            !search_index_matches(*root, "textScaleControl", 2) ||
            !apply_search_preset(*root, "textScaleControl", 0) ||
            root->property("scaledBodySize").toInt() != base ||
            !focus_control(root->property("navigationFocusControl").value<QObject*>())) { return 1; }
        if (!apply_search_preset(*root, "textScaleControl", 2)) { return 1; }
        window->resize(700, 600);
        QEventLoop scaleLayout;
        QTimer::singleShot(200, &scaleLayout, &QEventLoop::quit);
        scaleLayout.exec();
        if (!root->property("currentPageCompact").toBool() ||
            root->property("wideNavigationVisible").toBool() ||
            !root->property("primaryNavigationVisible").toBool() ||
            root->property("primaryNavigationColumns").toInt() != 3 ||
            !root->property("coverageBandVisible").toBool()) { return 1; }
        const auto itemProperty = [root](const char* name) {
            return qobject_cast<QQuickItem*>(root->property(name).value<QObject*>());
        };
        const auto within = [](const QQuickItem* item, const QQuickItem* ancestor) {
            if (!ancestor) { return false; }
            for (auto* parent = item; parent; parent = parent->parentItem()) {
                if (parent == ancestor) { return true; }
            }
            return false;
        };
        const auto* header = itemProperty("primaryHeaderControl");
        const auto* footer = itemProperty("globalStatusBarControl");
        const auto* managerGroup = itemProperty("managerStatusGroup");
        const auto* primaryNav = itemProperty("primaryNavigationControl");
        if (!within(primaryNav, header) || !within(managerGroup, footer) ||
            within(managerGroup, header)) { return 1; }
        for (const auto* name : {"managerIndicatorControl", "toolbarStartButton", "toolbarStopButton"}) {
            const auto* item = itemProperty(name);
            if (!within(item, managerGroup) || !item->isVisible() || item->width() <= 0) { return 1; }
        }
        if (!footer->isVisible() || !header->isVisible() ||
            managerGroup->mapToItem(footer, QPointF(0, 0)).x() + managerGroup->width() > footer->width() + 1 ||
            primaryNav->mapToItem(header, QPointF(0, 0)).y() + primaryNav->height() > header->height() + 1) { return 1; }
        const auto* observation = itemProperty("localObservationControl");
        auto* healthIndicator = itemProperty("managerIndicatorControl");
        auto* lanButton = itemProperty("localLanControl");
        const auto expectedStatus = root->property("monitoringStatusText").toString() +
            QStringLiteral("\n") + control.status();
        // Self-tests never acquire LAN authority. Verify placement and the actual
        // denied-session behavior without enabling the model or collecting data.
        if (!within(observation, footer) || within(observation, header) ||
            !observation->isVisible() || observation->width() <= 0 ||
            observation->mapToItem(footer, QPointF(0, 0)).x() + observation->width() >
                managerGroup->mapToItem(footer, QPointF(0, 0)).x() + 1 ||
            observation->property("text").toString() != QStringLiteral("Local observations unavailable in this session") ||
            !healthIndicator || healthIndicator->property("statusDetails").toString() != expectedStatus ||
            !healthIndicator->activeFocusOnTab() || !focus_control(healthIndicator) ||
            !within(lanButton, itemProperty("currentSectionPage")) || within(lanButton, header) ||
            lanButton->isVisible() || lanButton->isEnabled() ||
            root->property("localLanDialogVisible").toBool() ||
            !QMetaObject::invokeMethod(lanButton, "clicked") ||
            root->property("localLanDialogVisible").toBool() || liveLan.active()) { return 1; }
        // All seven actual compact navigation buttons must remain usable at 150%.
        const QStringList destinations{QStringLiteral("dashboard"), QStringLiteral("assets"),
            QStringLiteral("events"), QStringLiteral("detections"), QStringLiteral("alerts"),
            QStringLiteral("investigations"), QStringLiteral("settings")};
        const std::array<const char*, 7> buttonNames{"wideDashboardNavigationControl", "assetsNavigationControl",
            "eventsNavigationControl", "detectionsNavigationControl", "alertsNavigationControl",
            "investigationsNavigationControl", "wideSettingsNavigationControl"};
        for (std::size_t index = 0; index < buttonNames.size(); ++index) {
            auto* button = itemProperty(buttonNames.at(index));
            if (!button || !within(button, primaryNav) || !button->isVisible() || !button->isEnabled() ||
                button->width() <= 0 || button->height() < 40 ||
                button->mapToItem(primaryNav, QPointF(0, 0)).x() + button->width() > primaryNav->width() + 1 ||
                !QMetaObject::invokeMethod(button, "clicked") ||
                root->property("activeSection").toString() != destinations.at(static_cast<qsizetype>(index)) ||
                root->property("navigationDepth").toInt() != 1 ||
                !button->property("highlighted").toBool() ||
                itemProperty("navigationFocusControl") != button || !focus_control(button)) { return 1; }
        }
        if (!itemProperty("reduceMotionControl") ||
            !within(itemProperty("reduceMotionControl"), itemProperty("currentSectionPage")) ||
            !root->property("reduceMotion").toBool() ||
            !apply_search_preset(*root, "textScaleControl", 0) ||
            !root->setProperty("navigationRequest", QStringLiteral("dashboard")) ||
            itemProperty("reduceMotionControl") || itemProperty("localLanControl") ||
            !select_dashboard_tab(*root, "dashboardWallboardTab", 4) ||
            !within(itemProperty("fullscreenControl"), footer) ||
            !itemProperty("fullscreenControl")->isVisible() ||
            !select_dashboard_tab(*root, "dashboardOverviewTab", 0)) { return 1; }
        QCoreApplication::processEvents();
        const auto centered = [footer](const QQuickItem* item) {
            return item && std::abs(item->mapToItem(footer, QPointF(0, item->height() / 2)).y() -
                                    footer->height() / 2) <= 2.0;
        };
        if (!centered(observation) || !centered(managerGroup) ||
            !centered(itemProperty("managerIndicatorControl")) ||
            !centered(itemProperty("toolbarStartButton")) || !centered(itemProperty("toolbarStopButton"))) { return 1; }
        std::cout << "UX8 vertically centered global footer: PASS\n";
        std::cout << "UX7 footer observations, combined status and denied-session LAN control: PASS\n";
        std::cout << "UX6 compact navigation, Settings motion and global footer controls: PASS\n";
        std::cout << "UX1 persistent coverage and responsive navigation: PASS\n";
        std::cout << "M8.7 rendered text scale and focus targets: PASS\n";
        std::cout << "M8.5 motion opt-in, bounded navigation and immediate cancellation: PASS\n";
        std::cout << "KnetSentry M1.5 visual system: PASS (platform palette; no telemetry)\n";
        return 0;
    }
    if (parser.isSet(navigation_smoke_test)) {
        const QStringList sections = {
            QStringLiteral("dashboard"), QStringLiteral("assets"),
            QStringLiteral("events"), QStringLiteral("detections"),
            QStringLiteral("alerts"), QStringLiteral("investigations"),
            QStringLiteral("settings")};
        // Exercise repeated replacement, not just one pass, to expose
        // stale-page ownership and transient scene-attachment failures.
        for (int pass = 0; pass < 4; ++pass) {
            for (const QString &section : sections) {
                if (!engine.rootObjects().constFirst()->setProperty("navigationRequest", section)) {
                    std::cerr << "KnetSentry: navigation request property is unavailable.\n";
                    return 1;
                }
                QCoreApplication::processEvents();
                const QObject *root = engine.rootObjects().constFirst();
                if (root->property("activeSection").toString() != section ||
                    root->property("currentPageSection").toString() != section ||
                    root->property("navigationDepth").toInt() != 1 ||
                    root->property("currentPageAgentRosterVisible").toBool() != (section == QStringLiteral("assets")) ||
                    (section == QStringLiteral("assets") &&
                     (!root->property("currentPageAgentRegistry").toString().startsWith(QStringLiteral("Unavailable")) ||
                      !root->property("currentPageApprovedAgents").toString().startsWith(QStringLiteral("Unavailable")) ||
                      !root->property("currentPageRevokedAgents").toString().startsWith(QStringLiteral("Unavailable")))) ||
                    root->property("currentPageTelemetryVisible").toBool() !=
                        (section == QStringLiteral("assets")) ||
                    ((section == QStringLiteral("assets") || section == QStringLiteral("dashboard")) &&
                     (!root->property("currentPageTelemetryStatus").toString().startsWith(QStringLiteral("Unavailable")) ||
                      root->property("currentPageTelemetryRate").toString() != QStringLiteral("Unavailable"))) ||
                    root->property("currentPageScopeVisible").toBool() != (section == QStringLiteral("settings")) ||
                    (section == QStringLiteral("settings") && !scope_page_matches(*root, false))) {
                    std::cerr << "KnetSentry: failed navigation or unbounded page stack.\n";
                    return 1;
                }
                if (section == QStringLiteral("dashboard") &&
                    (!dashboard_tab_matches(*root, 0) || !select_dashboard_tab(*root, "dashboardTelemetryTab", 2) ||
                     !root->property("currentPageTelemetryVisible").toBool() ||
                     !select_dashboard_tab(*root, "dashboardWallboardTab", 4) ||
                     !wallboard_matches(*root, -1, -1, -1, "", "", "ALERT ATTENTION UNKNOWN") ||
                     !select_dashboard_tab(*root, "dashboardOverviewTab", 0))) { return 1; }
                if (section == QStringLiteral("dashboard") && !distribution_ring_matches(*window)) {
                    std::cerr << "UX2 native distribution ring qualification: FAIL\n";
                    return 1;
                }
            }
        }
        std::cout << "UX4 wallboard lazy-load and unload lifecycle: PASS\n";
        std::cout << "UX2 native distribution ring raster and scene lifecycle: PASS\n";
        // Invalid destinations must never change the displayed page.
        if (!engine.rootObjects().constFirst()->setProperty(
                "navigationRequest", QStringLiteral("unapproved"))) {
            return 1;
        }
        QCoreApplication::processEvents();
        const QObject *root = engine.rootObjects().constFirst();
        if (root->property("activeSection").toString() != QStringLiteral("settings") ||
            root->property("currentPageSection").toString() != QStringLiteral("settings") ||
            root->property("navigationDepth").toInt() != 1) {
            std::cerr << "KnetSentry: invalid destination was not rejected.\n";
            return 1;
        }
        std::cout << "M3.8 Settings scope visibility and unavailable state: PASS\n";
        std::cout << "KnetSentry M1.4 primary navigation: PASS (7 sections; no telemetry)\n";
        return 0;
    }
    if (testVolumes) {
        const auto fail = [](const char* stage) {
            std::cerr << "UX18-B owned volume self-test: FAIL " << stage << '\n'; return 1;
        };
        const auto waitFor = [](const auto& predicate) {
            QElapsedTimer timer; timer.start();
            while (!predicate() && timer.elapsed() < 12000) {
                QEventLoop loop; QTimer::singleShot(25, &loop, &QEventLoop::quit); loop.exec();
            }
            return predicate();
        };
        if (!waitFor([&] { return !storagePreview.busy(); }) || storagePreview.savedPool(true).size() != 2 ||
            storagePreview.savedPool(false).size() != 2) return fail("restore-pools");
        control.startManager();
        if (!waitFor([&] { return control.volumeReady() && timeline.configured(); }) ||
            control.activeRawSlot() != 0 || control.activeIndexSlot() != 0) return fail("startup");
        alerts.setNotificationsEnabled(true);
        if (!window->setProperty("navigationRequest", QStringLiteral("settings"))) return fail("settings");
        QCoreApplication::processEvents();
        const auto clickPrimary = [&](bool raw, int slot) {
            if (!waitFor([&] { return control.volumeReady() && !storagePreview.busy(); })) return false;
            storagePreview.selectSlot(raw, slot);
            QCoreApplication::processEvents();
            auto* page = window->property("currentSectionPage").value<QObject*>();
            auto* checkbox = page ? page->findChild<QObject*>(raw ? QStringLiteral("storageRawPreferredPrimary") : QStringLiteral("storageIndexPreferredPrimary")) : nullptr;
            return checkbox && checkbox->property("enabled").toBool() && QMetaObject::invokeMethod(checkbox, "clicked");
        };
        if (!clickPrimary(true, 1) || !waitFor([&] { return control.volumeReady() && control.activeRawSlot() == 1; }) ||
            control.activeIndexSlot() != 0) return fail("raw-switch");
        if (!clickPrimary(false, 1) || !waitFor([&] { return control.volumeReady() && control.activeIndexSlot() == 1; }) ||
            control.activeRawSlot() != 1 || storagePreview.volumeNotice().isEmpty() ||
            !alerts.notificationHistoryText().contains(QStringLiteral("confirmed primary"))) return fail("index-switch-history");
        const auto before = control.approvedQueryDirectory();
        storagePreview.selectSlot(true, 0);
        if (control.approvedQueryDirectory() != before || control.activeRawSlot() != 1) return fail("inspection-isolation");
        control.stopManager();
        if (!waitFor([&] { return control.canStart(); })) return fail("stop");
        control.startManager();
        if (!waitFor([&] { return control.volumeReady() && timeline.configured(); }) ||
            control.activeRawSlot() != 1 || control.activeIndexSlot() != 1) return fail("restart");
        if (!window->setProperty("navigationRequest", QStringLiteral("investigations"))) return fail("investigations");
        QCoreApplication::processEvents();
        auto* refresh = search_control(*window, "timelineEventsOnlyButton");
        if (!refresh || !refresh->property("enabled").toBool() || !QMetaObject::invokeMethod(refresh, "clicked") ||
            !waitFor([&] { return !timeline.busy(); }) || timeline.entries().isEmpty()) return fail("historical-query");
        control.stopManager();
        if (!waitFor([&] { return control.canStart(); })) return fail("anchor-stop");
        const auto state = ownedFixture + QStringLiteral("/desktop-audit/volume-state");
        const auto displaced = state + QStringLiteral("-displaced");
        if (!QDir().rename(state, displaced)) return fail("anchor-displace");
        control.startManager();
        const bool refused = waitFor([&] { return control.canStart(); }) && control.tone() == 0 && !QFileInfo::exists(state);
        if (!QDir().rename(displaced, state) || !refused) return fail("anchor-refusal");
        control.startManager();
        if (!waitFor([&] { return control.volumeReady(); }) || control.activeRawSlot() != 1 || control.activeIndexSlot() != 1) return fail("anchor-reopen");
        if (!control.shutdown()) return fail("shutdown");
        std::cout << "UX18-B rendered manager primary switching, history and restart: PASS\n";
        return 0;
    }
    if (parser.isSet(owned_storage_test)) {
        const auto fail = [](const char* stage) {
            std::cerr << "UX14 owned storage self-test: FAIL " << stage << '\n';
            return 1;
        };
        if (storagePreview.savedRaw() != ownedFixture + QStringLiteral("/raw") ||
            storagePreview.savedIndex() != ownedFixture + QStringLiteral("/index")) return fail("restore-preferences");
        const auto waitFor = [](const auto& predicate) {
            QElapsedTimer timer; timer.start();
            while (!predicate() && timer.elapsed() < 7000) {
                QEventLoop loop; QTimer::singleShot(25, &loop, &QEventLoop::quit); loop.exec();
            }
            return predicate();
        };
        const auto navigate = [&](const QString& destination) {
            if (!window->setProperty("navigationRequest", destination)) return false;
            QCoreApplication::processEvents();
            return window->property("activeSection").toString() == destination;
        };
        // Storage fields are named children of StoragePanel, not page aliases.
        const auto storageField = [&]() -> QObject* {
            auto* page = window->property("currentSectionPage").value<QObject*>();
            return page ? page->findChild<QObject*>(QStringLiteral("storageRawPath")) : nullptr;
        };
        const auto submitRaw = [&](const QString& path) {
            if (!waitFor([&] { return !storagePreview.busy(); })) return false;
            auto* field = storageField();
            if (!field || !field->property("enabled").toBool() || !field->setProperty("text", path)) return false;
            QCoreApplication::processEvents();
            field = storageField();
            return field && field->property("text").toString() == path && QMetaObject::invokeMethod(field, "editingFinished");
        };
        control.startManager();
        if (!waitFor([&] { return timeline.configured() && dashboard.configured(); })) return fail("initial-manager-ready");
        if (!navigate(QStringLiteral("investigations"))) return fail("navigate-investigations");
        auto* refresh = search_control(*window, "timelineEventsOnlyButton");
        if (!refresh || !refresh->property("enabled").toBool() || !QMetaObject::invokeMethod(refresh, "clicked") ||
            !waitFor([&] { return !timeline.busy(); }) || timeline.entries().size() != 2) return fail("initial-query");
        if (!navigate(QStringLiteral("settings"))) return fail("navigate-settings");
        if (!submitRaw(QString{})) return fail("clear-field");
        if (!waitFor([&] { return control.canStop() && health.available() && !timeline.configured() &&
            !dashboard.configured() && storagePreview.savedRaw().isEmpty(); })) return fail("clear-restart");
        if (!submitRaw(ownedFixture + QStringLiteral("/raw"))) return fail("restore-field");
        if (!waitFor([&] { return timeline.configured() && dashboard.configured() &&
            storagePreview.savedRaw() == ownedFixture + QStringLiteral("/raw"); })) return fail("restore-restart");
        std::cout << "UX14 rendered automatic storage apply and clear: PASS\n";
        control.stopManager();
        if (!waitFor([&] { return control.canStart(); }) || timeline.configured() || dashboard.configured() ||
            !timeline.entries().isEmpty()) return fail("stop-and-clear");
        // Invalid saved paths must not start a lifecycle-only replacement.
        control.setStorageSelection(ownedFixture + QStringLiteral("/missing"), ownedFixture + QStringLiteral("/index"));
        control.startManager();
        if (!waitFor([&] { return control.canStart(); }) || control.tone() != 0 || timeline.configured()) return fail("invalid-path-refusal");
        control.setStorageSelection(storagePreview.savedRaw(), storagePreview.savedIndex());
        control.startManager();
        if (!waitFor([&] { return timeline.configured(); })) return fail("final-reopen");
        if (!control.shutdown()) return fail("final-shutdown");
        std::cout << "UX14 desktop-owned personal storage, query, stop and invalid path refusal: PASS\n";
        return 0;
    }
    if (parser.isSet(timeline_test)) {
        const auto mode = parser.value(timeline_test);
        if (!timeline.configured() || (mode != QStringLiteral("read") && mode != QStringLiteral("denied") &&
            mode != QStringLiteral("events-only"))) { return 1; }
        QObject* root = engine.rootObjects().constFirst();
        if (!root->setProperty("navigationRequest", QStringLiteral("investigations"))) { return 1; }
        auto* refresh = mode == QStringLiteral("events-only") ? search_control(*root, "timelineEventsOnlyButton") :
            root->property("timelineRefreshButton").value<QObject*>();
        if (refresh == nullptr || !refresh->property("enabled").toBool() || !QMetaObject::invokeMethod(refresh, "clicked")) { return 1; }
        QEventLoop loop;
        QTimer check, deadline;
        int stage = 0;
        deadline.setSingleShot(true);
        QObject::connect(&deadline, &QTimer::timeout, &loop, [&loop] { loop.exit(1); });
        QObject::connect(&check, &QTimer::timeout, &loop, [&] {
            if (timeline.busy()) { return; }
            if (mode == QStringLiteral("events-only")) {
                if (root->property("currentTimelineCount").toInt() != 2 || timeline.entries().size() != 2 ||
                    !timeline.entries().at(0).contains(QStringLiteral("Event #1 | ssh.service")) ||
                    !timeline.entries().at(1).contains(QStringLiteral("Event #2 | ssh.service")) ||
                    !timeline.status().contains(QStringLiteral("Alerts not requested."))) { loop.exit(1); return; }
                timeline.select(0);
                if (!timeline.detail().startsWith(QStringLiteral("Event #1\n")) || !timeline.related().isEmpty() ||
                    !timeline.evidence().isEmpty() || !root->setProperty("navigationRequest", QStringLiteral("dashboard")) ||
                    !timeline.entries().isEmpty() || !timeline.detail().isEmpty()) { loop.exit(1); return; }
                std::cout << "UX12 rendered event-only investigation and clearing: PASS\n";
                loop.exit(0); return;
            }
            if (mode == QStringLiteral("denied")) {
                loop.exit(timeline.entries().isEmpty() && timeline.status().startsWith(QStringLiteral("Unavailable")) &&
                    root->property("currentTimelineCount").toInt() == 0 ? 0 : 1); return;
            }
            if (stage == 0) {
                if (root->property("currentTimelineCount").toInt() != 16 || timeline.entries().size() != 16 ||
                    !timeline.entries().at(0).startsWith(QStringLiteral("1005 | Event #5")) ||
                    !timeline.entries().at(8).startsWith(QStringLiteral("1013 | Alert 1/2"))) { loop.exit(1); return; }
                if (!keyboard_inspect(*window, *root, "timelineKeyboardList", 0)) { loop.exit(1); return; }
                if (timeline.related().isEmpty() || !root->property("currentTimelineDetail").toString().contains(QStringLiteral("Receiver time (Unix ms): 1005"))) { loop.exit(1); return; }
                timeline.follow(0);
                if (timeline.evidence().isEmpty() || !root->property("currentTimelineDetail").toString().startsWith(QStringLiteral("Alert"))) { loop.exit(1); return; }
                if (!keyboard_inspect(*window, *root, "timelineKeyboardList", 8)) { loop.exit(1); return; } // first alert references off-page evidence
                timeline.verifyEvidence(-1);
                if (timeline.busy() || timeline.evidence().isEmpty()) { loop.exit(1); return; }
                timeline.verifyEvidence(0); stage = 1; return;
            }
            if (!root->property("currentTimelineEvidence").toString().startsWith(QStringLiteral("Verified evidence #1")) ||
                !root->setProperty("navigationRequest", QStringLiteral("dashboard")) || !timeline.entries().isEmpty() ||
                !timeline.detail().isEmpty() || !timeline.evidenceDetail().isEmpty()) { loop.exit(1); return; }
            loop.exit(0);
        });
        deadline.start(12000); check.start(25);
        const int result = loop.exec();
        if (result == 0) {
            if (mode == QStringLiteral("read")) { std::cout << "M8.7 timeline keyboard inspection: PASS\nM8.8 timeline record palette pairing: PASS\nUX3 timeline visible record cells and palette: PASS\n"; }
            std::cout << "M8.4 rendered timeline and evidence lifecycle: PASS\n";
        }
        return result;
    }
    if (parser.isSet(dashboard_smoke_test) || parser.isSet(dashboard_denied_test)) {
        // Wait before any evidence request: effective page visibility may lag
        // module creation. Do not pump events between refresh and the pending
        // assertions, since the real request could finish during that wait.
        const auto fail = [](const char* stage) {
            std::cerr << "UX4 Dashboard qualification failed: " << stage << '\n';
            return 1;
        };
        if (!dashboard.configured()) { return fail("configuration"); }
        QObject* root = engine.rootObjects().constFirst();
        if (!select_initial_dashboard_tab(*root, "dashboardOverviewTab", 0)) {
            return fail("initial Overview readiness");
        }
        const auto* dashboardPage = root->property("currentSectionPage").value<QObject*>();
        if (!dashboardPage || dashboardPage->property("dashboardOutcomeTotal").toInt() != -1 ||
            dashboardPage->property("dashboardSeverityTotal").toInt() != -1 || !dashboard_tab_matches(*root, 0)) { return fail("initial Overview state"); }
        if (!root->property("currentDashboardEvents").toString().startsWith(QStringLiteral("Unavailable"))) {
            return fail("initial event availability");
        }
        // Qualify the real lazy-loaded tab before starting the request. This
        // uses only local presentation and must leave the snapshot unavailable.
        if (!select_initial_dashboard_tab(*root, "dashboardWallboardTab", 4) ||
            !wallboard_matches(*root, -1, -1, -1, "", "", "ALERT ATTENTION UNKNOWN") || dashboard.busy()) {
            return fail("initial Wallboard readiness");
        }
        // Preserve the original Overview refresh path for authorized requests;
        // exercise the new explicit Wallboard refresh path on default denial.
        if (parser.isSet(dashboard_denied_test)) {
            const auto* deniedBoard = search_control(*root, "wallboard");
            auto* refresh = deniedBoard ? deniedBoard->property("refreshControl").value<QObject*>() : nullptr;
            if (!refresh || !refresh->property("enabled").toBool() ||
                !QMetaObject::invokeMethod(refresh, "clicked")) { return fail("denied Wallboard refresh"); }
        } else {
            if (!select_dashboard_tab(*root, "dashboardOverviewTab", 0)) {
                return fail("return to Overview before authorized refresh");
            }
            auto* refresh = root->property("dashboardRefreshButton").value<QObject*>();
            if (!refresh || !refresh->property("enabled").toBool() ||
                !QMetaObject::invokeMethod(refresh, "clicked")) { return fail("authorized Overview refresh"); }
            if (!select_dashboard_tab(*root, "dashboardWallboardTab", 4)) {
                return fail("enter Wallboard during authorized request");
            }
        }
        const auto* board = search_control(*root, "wallboard");
        if (!wallboard_matches(*root, -1, -1, -1, "", "", "ALERT ATTENTION UNKNOWN") || !board ||
            !board->property("snapshotText").toString().startsWith(QStringLiteral("Request in progress"))) {
            return fail("pending Wallboard aggregate and feedback state");
        }
        // The real pending request must remain visible even with reduced motion.
        if (!dashboard.busy() || !root->property("operationFeedbackVisible").toBool() ||
            root->property("loadingAnimationRunning").toBool() ||
            root->property("operationFeedbackText").toString() != QStringLiteral("Stored request in progress…")) { return fail("pending reduced-motion feedback"); }
        if (!root->setProperty("reduceMotion", false) ||
            root->property("loadingAnimationRunning").toBool() != root->property("motionAllowed").toBool() ||
            !root->property("operationFeedbackVisible").toBool() ||
            !root->setProperty("reduceMotion", true) || root->property("loadingAnimationRunning").toBool() ||
            !root->property("operationFeedbackVisible").toBool()) { return fail("motion toggle during request"); }
        std::cout << "UX4 Dashboard request started with pending presentation: PASS\n";
        QEventLoop loop;
        QTimer check, deadline;
        deadline.setSingleShot(true);
        const auto reject = [&](const char* stage) { loop.exit(fail(stage)); };
        QObject::connect(&deadline, &QTimer::timeout, &loop, [&] { reject("request completion deadline"); });
        QObject::connect(&check, &QTimer::timeout, &loop, [&] {
            if (dashboard.busy()) { return; }
            if (root->property("operationFeedbackVisible").toBool() ||
                root->property("loadingAnimationRunning").toBool()) { reject("completion feedback cleared"); return; }
            std::cout << "M8.5 actual request feedback and completion: PASS\n";
            const bool denied = parser.isSet(dashboard_denied_test);
            if (!(denied ? wallboard_matches(*root, -1, -1, -1, "", "", "ALERT ATTENTION UNKNOWN") :
                    wallboard_matches(*root, 8, 8, 0, "0,0,0,8,0,0", "0,0,0,8", "NO HIGH / CRITICAL")) ||
                !select_dashboard_tab(*root, "dashboardOverviewTab", 0)) { reject("completed Wallboard aggregates and Overview return"); return; }
            const auto eventsText = root->property("currentDashboardEvents").toString();
            const auto alertsText = root->property("currentDashboardAlerts").toString();
            const auto detectionText = root->property("currentDashboardDetections").toString();
            if (parser.isSet(dashboard_denied_test)) {
                if (!eventsText.startsWith(QStringLiteral("Unavailable")) ||
                    !alertsText.startsWith(QStringLiteral("Unavailable")) ||
                    !detectionText.startsWith(QStringLiteral("Unavailable")) ||
                    !root->property("currentDashboardHistogramCounts").toString().isEmpty() ||
                    !root->property("currentDashboardActivityCounts").toString().isEmpty() ||
                    !root->property("currentDashboardSeverityCounts").toString().isEmpty() ||
                    root->property("dashboardPageHighCritical").toInt() != -1 ||
                    dashboardPage->property("dashboardOutcomeTotal").toInt() != -1 ||
                    dashboardPage->property("dashboardSeverityTotal").toInt() != -1) { reject("denied Overview summary and charts"); return; }
                std::cout << "UX4 wallboard pending and denied presentation: PASS\n";
                std::cout << "M8.1 rendered denied summaries: PASS\n";
                loop.exit(0); return;
            }
            const auto chartMatches = [root](const char* property, const char* expected) {
                return root->property(property).toString() == QString::fromLatin1(expected);
            };
            QObject* outcomeFilter = root->property("dashboardActivityFilter").value<QObject*>();
            QObject* severityFilter = root->property("dashboardSeverityFilter").value<QObject*>();
            if (outcomeFilter == nullptr || severityFilter == nullptr ||
                !chartMatches("currentDashboardHistogramCounts", "0,0,8") ||
                !chartMatches("currentDashboardActivityCounts", "0,0,0,8") ||
                !chartMatches("currentDashboardSeverityCounts", "0,0,0,8,0,0") ||
                root->property("dashboardPageHighCritical").toInt() != 0 ||
                !QMetaObject::invokeMethod(outcomeFilter, "activated", Q_ARG(int, 2)) ||
                !chartMatches("currentDashboardActivityCounts", "0,0,0,0") ||
                !chartMatches("currentDashboardHistogramCounts", "0,0,8") ||
                !QMetaObject::invokeMethod(outcomeFilter, "activated", Q_ARG(int, 3)) ||
                !chartMatches("currentDashboardActivityCounts", "0,0,0,8") ||
                !QMetaObject::invokeMethod(severityFilter, "activated", Q_ARG(int, 1)) ||
                dashboard.severityFilter() != 1 || !chartMatches("currentDashboardSeverityCounts", "0,0,0,8,0,0")) {
                reject("initial authorized Overview filters"); return;
            }
            if (!QMetaObject::invokeMethod(outcomeFilter, "activated", Q_ARG(int, 2)) ||
                !select_dashboard_tab(*root, "dashboardWallboardTab", 4) ||
                !wallboard_matches(*root, 8, 8, 0, "0,0,0,8,0,0", "0,0,0,8", "NO HIGH / CRITICAL") ||
                dashboard.activityFilter() != 2 || dashboard.severityFilter() != 1 || dashboard.busy() ||
                !select_dashboard_tab(*root, "dashboardOverviewTab", 0) ||
                !chartMatches("currentDashboardActivityCounts", "0,0,0,0") ||
                !QMetaObject::invokeMethod(outcomeFilter, "activated", Q_ARG(int, 3))) { reject("Wallboard filter independence"); return; }
            if (dashboardPage->property("dashboardOutcomeTotal").toInt() != 8 ||
                dashboardPage->property("dashboardSeverityTotal").toInt() != 8 ||
                !select_dashboard_tab(*root, "dashboardHealthTab", 1) ||
                !select_dashboard_tab(*root, "dashboardTelemetryTab", 2) ||
                !select_dashboard_tab(*root, "dashboardWorkspaceTab", 3) ||
                !select_dashboard_tab(*root, "dashboardOverviewTab", 0) || dashboard.busy() ||
                !chartMatches("currentDashboardHistogramCounts", "0,0,8") ||
                !chartMatches("currentDashboardSeverityCounts", "0,0,0,8,0,0") ||
                dashboardPage->property("dashboardOutcomeTotal").toInt() != 8 ||
                dashboardPage->property("dashboardSeverityTotal").toInt() != 8) { reject("Dashboard tab snapshot preservation"); return; }
            std::cout << "UX2 distribution totals and tab snapshot preservation: PASS\n";
            // Exercise repeated local selections without refreshing or widening the evidence query.
            for (int iteration = 0; iteration < 64; ++iteration) {
                const int filter = iteration % 2 == 0 ? 2 : 3;
                if (!QMetaObject::invokeMethod(outcomeFilter, "activated", Q_ARG(int, filter)) ||
                    !chartMatches("currentDashboardActivityCounts", filter == 2 ? "0,0,0,0" : "0,0,0,8")) {
                    reject("repeated local filter selection"); return;
                }
            }
            dashboard.setActivityFilter(-1);
            dashboard.setSeverityFilter(2);
            if (dashboard.activityFilter() != 3 || dashboard.severityFilter() != 1 || dashboard.busy()) { reject("invalid filter rejection"); return; }
            if (!eventsText.startsWith(QStringLiteral("8 stored events on page; 8 failure outcomes.")) ||
                !alertsText.startsWith(QStringLiteral("8 active stored alerts on page (8 open, 0 acknowledged)")) ||
                !detectionText.startsWith(QStringLiteral("1 distinct rule identifiers in 8 stored alerts")) ||
                !eventsText.contains(QStringLiteral("More records exist.")) || !alertsText.contains(QStringLiteral("More records exist."))) {
                reject("authorized summary text"); return;
            }
            // Leave the populated Wallboard itself, not just Overview.
            if (!select_dashboard_tab(*root, "dashboardWallboardTab", 4) ||
                !wallboard_matches(*root, 8, 8, 0, "0,0,0,8,0,0", "0,0,0,8", "NO HIGH / CRITICAL") ||
                !root->setProperty("navigationRequest", QStringLiteral("assets")) ||
                !dashboard.eventSummary().startsWith(QStringLiteral("Unavailable")) ||
                !dashboard.alertSummary().startsWith(QStringLiteral("Unavailable")) ||
                !dashboard.eventHistogram().isEmpty() || !dashboard.activityCounts().isEmpty() ||
                !dashboard.severityCounts().isEmpty() || root->property("dashboardPageHighCritical").toInt() != -1 ||
                dashboard.activityFilter() != 0 || dashboard.severityFilter() != 0 ||
                !dashboard.wallboardActivityCounts().isEmpty() || !dashboard.wallboardActiveSeverities().isEmpty() ||
                root->property("activeSection").toString() != QStringLiteral("assets")) {
                reject("snapshot clearing on Wallboard departure"); return;
            }
            loop.exit(0);
        });
        check.start(25); deadline.start(10000);
        const int result = loop.exec();
        check.stop();
        deadline.stop();
        if (result != 0 || parser.isSet(dashboard_denied_test)) { return result; }
        // PageRow replacement can defer effective visibility on the new page.
        // Resolve fresh controls after the bounded readiness wait, outside the
        // request timer callback. The old page pointer is not used again.
        if (!root->setProperty("navigationRequest", QStringLiteral("dashboard")) ||
            !select_initial_dashboard_tab(*root, "dashboardWallboardTab", 4) ||
            !wallboard_matches(*root, -1, -1, -1, "", "", "ALERT ATTENTION UNKNOWN") || dashboard.busy()) {
            return fail("cleared Wallboard re-entry readiness");
        }
        std::cout << "UX4 wallboard aggregates, filter independence and navigation clearing: PASS\n";
        std::cout << "M8.1 rendered stored summaries and navigation clearing: PASS\n";
        std::cout << "M8.2 rendered chart values, local filters and clearing: PASS\n";
        return 0;
    }
    if (parser.isSet(storage_preview_test)) {
        const auto directory = parser.value(QStringLiteral("ipc-dir"));
        const auto mode = parser.value(storage_preview_test);
        if (!directory.startsWith(QStringLiteral("/var/tmp/ks810-")) ||
            !directory.endsWith(QStringLiteral("/ipc")) || QDir::cleanPath(directory) != directory ||
            directory.count(QLatin1Char('/')) != 4 ||
            (mode != QStringLiteral("available") && mode != QStringLiteral("unavailable"))) { return 2; }
        const auto fixture = directory.chopped(4);
        QObject& root = *window;
        const auto fail = [&](const char* stage) {
            std::cerr << "M8.10 storage preview self-test: FAIL " << stage << '\n'
                      << "M8.10 storage preview outcome: " << storagePreview.completionCode() << '\n';
            return 1;
        };
        const auto navigate = [&](const QString& destination) {
            const bool changed = root.setProperty("navigationRequest", destination);
            QCoreApplication::processEvents();
            return changed && root.property("activeSection").toString() == destination;
        };
        const auto item = [&](const char* name) -> QObject* {
            auto* current = root.property("currentSectionPage").value<QObject*>();
            if (!current) { return nullptr; }
            const auto wanted = QString::fromLatin1(name);
            if (auto* found = current->findChild<QObject*>(wanted)) { return found; }
            const auto findVisual = [&](auto&& self, QQuickItem* visual) -> QObject* {
                if (!visual) { return nullptr; }
                if (visual->objectName() == wanted) { return visual; }
                if (auto* found = visual->findChild<QObject*>(wanted)) { return found; }
                // Use const iteration to avoid detaching the implicitly shared Qt list.
                const auto children = visual->childItems();
                for (auto* child : children) {
                    if (auto* found = self(self, child)) { return found; }
                }
                return nullptr;
            };
            return findVisual(findVisual, qobject_cast<QQuickItem*>(current));
        };
        const auto text = [&](const char* name, const QString& value) {
            auto* field = item(name);
            if (!field || !field->setProperty("text", value)) { return false; }
            QCoreApplication::processEvents();
            field = item(name);
            return field && field->property("text").toString() == value;
        };
        const auto complete = [&] {
            QEventLoop exchange;
            QTimer deadline;
            deadline.setSingleShot(true);
            bool expired = false;
            QObject::connect(&deadline, &QTimer::timeout, &exchange, [&] { expired = true; exchange.quit(); });
            QObject::connect(&storagePreview, &knetsentry::desktop::StoragePreviewModel::changed, &exchange, [&] {
                if (!storagePreview.busy()) { exchange.quit(); }
            }, Qt::QueuedConnection);
            if (storagePreview.busy()) {
                deadline.start(5000);
                exchange.exec();
                deadline.stop();
            }
            QCoreApplication::processEvents();
            return !expired && !storagePreview.busy() && std::string_view(storagePreview.completionCode()) != "pending";
        };
        const auto state = [&](const char* name) {
            const auto* icon = item(name);
            return icon ? icon->property("previewState").toInt() : -1;
        };
        if (!navigate(QStringLiteral("settings")) || !item("storageBrowseRaw") || !item("storageBrowseIndex") ||
            !item("storageRawFolder") || !item("storageIndexFolder") || !item("storageRawHelpTip") || !item("storageIndexHelpTip") ||
            !item("settingsNetworkSeparator") || !item("settingsPreferencesSeparator") || !item("storageRoleSeparator") ||
            item("storageSaveButton") || item("storagePrepareButton") || item("storageClearButton") ||
            item("storageInspectRaw") || item("storageInspectIndex") || state("storageRawIcon") != 0 || state("storageIndexIcon") != 0) return fail("ux14-layout");
        const auto frameMatches = [&](const char* frameName, const char* artworkName) {
            const auto* frame = qobject_cast<QQuickItem*>(item(frameName));
            const auto* artwork = qobject_cast<QQuickItem*>(item(artworkName));
            if (!frame || !artwork || artwork->width() <= 0 || artwork->height() <= 0) { return false; }
            const auto offset = artwork->mapToItem(frame, QPointF(0, 0));
            return std::abs(offset.x() - 6.0) <= 0.75 && std::abs(offset.y() - 6.0) <= 0.75 &&
                std::abs(frame->width() - offset.x() - artwork->width() - 6.0) <= 0.75 &&
                std::abs(frame->height() - offset.y() - artwork->height() - 6.0) <= 0.75;
        };
        const auto framesMatch = [&] {
            return frameMatches("storageRawSelectionFrame", "storageRawArtwork") &&
                frameMatches("storageIndexSelectionFrame", "storageIndexArtwork");
        };
        QElapsedTimer frameWait; frameWait.start();
        while (!framesMatch() && frameWait.elapsed() < 1000) {
            QEventLoop loop; QTimer::singleShot(25, &loop, &QEventLoop::quit); loop.exec();
        }
        if (!framesMatch()) return fail("ux17-frame-padding");
        const auto local = QUrl::fromLocalFile(fixture + QStringLiteral("/raw"));
        if (storagePreview.localDirectory(local) != fixture + QStringLiteral("/raw") ||
            !storagePreview.localDirectory(QUrl(QStringLiteral("smb://server/share"))).isEmpty() ||
            !storagePreview.localDirectory(QUrl(QStringLiteral("file://server/share"))).isEmpty()) return fail("ux8-url");
        const auto submit = [&](const char* field, const QString& path) {
            return text(field, path) && QMetaObject::invokeMethod(item(field), "editingFinished") && complete();
        };
        const bool available = mode == QStringLiteral("available");
        if (!submit("storageRawPath", fixture + QStringLiteral("/raw")) || state("storageRawIcon") != (available ? 2 : 3) ||
            state("storageIndexIcon") != 0 || !submit("storageIndexPath", fixture + QStringLiteral("/index")) ||
            state("storageIndexIcon") != (available ? 2 : 3)) return fail("ux14-selection");
        const auto capacityText = [&](const char* name) {
            auto* label = item(name);
            return label ? label->property("text").toString() : QString{};
        };
        const auto hasCapacity = [&](const char* name) {
            const auto value = capacityText(name);
            return value.contains(QStringLiteral(" MB (")) && value.contains(QStringLiteral(" GB)"));
        };
        if (available) {
            QElapsedTimer capacityWait; capacityWait.start();
            while ((!hasCapacity("storageRawStateLabel") || !hasCapacity("storageIndexStateLabel")) && capacityWait.elapsed() < 8000) {
                QEventLoop loop; QTimer::singleShot(25, &loop, &QEventLoop::quit); loop.exec();
            }
            if (!hasCapacity("storageRawStateLabel") || !hasCapacity("storageIndexStateLabel") ||
                state("storageRawIcon") != 2 || state("storageIndexIcon") != 2) return fail("ux15-capacity");
            knetsentry::desktop::StoragePreviewModel restored(true);
            if (restored.savedRaw() != fixture + QStringLiteral("/raw") || restored.savedIndex() != fixture + QStringLiteral("/index") ||
                restored.rawState() != 2 || restored.indexState() != 2) return fail("ux14-restore");
        }
        if (!navigate(QStringLiteral("dashboard")) || !navigate(QStringLiteral("settings")) ||
            state("storageRawIcon") != (available ? 2 : 3) || state("storageIndexIcon") != (available ? 2 : 3)) return fail("ux14-navigation");
        if (!submit("storageRawPath", fixture + QStringLiteral("/link")) || state("storageRawIcon") != 3 ||
            !storagePreview.savedRaw().isEmpty() || !submit("storageRawPath", QStringLiteral("/tmp/../unsafe")) ||
            state("storageRawIcon") != 3) return fail("ux14-refusal");
        if (!submit("storageRawPath", QString{}) || state("storageRawIcon") != 0 || !storagePreview.savedRaw().isEmpty()) return fail("ux14-clear");
        if (hasCapacity("storageRawStateLabel") || !capacityText("storageRawStateLabel").contains(QStringLiteral("Free space: unavailable")) ||
            storagePreview.rawCapacity() != QStringLiteral("Free space: unavailable")) return fail("ux15-clear");
        if (!submit("storageRawPath", fixture + QStringLiteral("/raw")) || state("storageRawIcon") != (available ? 2 : 3)) return fail("ux14-clear");
        if (!available && (hasCapacity("storageRawStateLabel") || hasCapacity("storageIndexStateLabel"))) return fail("ux15-capacity");
        const auto clickSlot = [&](const char* name) {
            auto* button = item(name);
            if (!button || !QMetaObject::invokeMethod(button, "clicked")) { return false; }
            if (QString::fromLatin1(name).startsWith(QStringLiteral("storageRawIcon")) ||
                QString::fromLatin1(name).startsWith(QStringLiteral("storageIndexIcon"))) {
                const auto* clickedIcon = item(name);
                if (!clickedIcon || !clickedIcon->property("tipDismissed").toBool()) { return false; }
            }
            QCoreApplication::processEvents();
            return true;
        };
        const auto primaryRaw = storagePreview.savedRaw();
        const auto primaryIndex = storagePreview.savedIndex();
        if (!clickSlot("storageAddRaw") || storagePreview.selectedRawSlot() != 1 ||
            !item("storageRawIcon1") || state("storageRawIcon1") != 0 ||
            !submit("storageRawPath", fixture + QStringLiteral("/raw2")) ||
            state("storageRawIcon1") != (available ? 2 : 3) ||
            !clickSlot("storageAddIndex") || storagePreview.selectedIndexSlot() != 1 ||
            !submit("storageIndexPath", fixture + QStringLiteral("/index2")) ||
            state("storageIndexIcon1") != (available ? 2 : 3) ||
            storagePreview.savedRaw() != primaryRaw || storagePreview.savedIndex() != primaryIndex) return fail("ux16-add");
        if (!clickSlot("storageRawIcon") || storagePreview.selectedRawSlot() != 0 ||
            !clickSlot("storageIndexIcon") || storagePreview.selectedIndexSlot() != 0 ||
            storagePreview.savedRaw() != primaryRaw || storagePreview.savedIndex() != primaryIndex ||
            item("storageRawPath")->property("text").toString() != storagePreview.rawPath() ||
            !clickSlot("storageRawIcon1") || storagePreview.rawPath() != fixture + QStringLiteral("/raw2")) return fail("ux16-select");
        if (available) {
            if (!clickSlot("storageRawPreferredPrimary") || storagePreview.preferredRawSlot() != 1 ||
                !clickSlot("storageRawIcon") || storagePreview.preferredRawSlot() != 1 ||
                !clickSlot("storageRawPreferredPrimary") || storagePreview.preferredRawSlot() != 0 ||
                !clickSlot("storageRawIcon1") || !clickSlot("storageRawPreferredPrimary") ||
                storagePreview.preferredRawSlot() != 1 || storagePreview.preferredIndexSlot() != 0 ||
                storagePreview.savedRaw() != primaryRaw || storagePreview.savedIndex() != primaryIndex) return fail("ux16-primary");
        }
        {
            knetsentry::desktop::StoragePreviewModel restored(true);
            if (restored.preferredRawSlot() != (available ? 1 : 0) || restored.preferredIndexSlot() != 0 ||
                restored.rawSlotStates().size() != 2 || restored.indexSlotStates().size() != 2 ||
                restored.savedRaw() != primaryRaw || restored.savedIndex() != primaryIndex) return fail("ux16-restore");
        }
        alerts.recordStorageNotice(true, 1, 3);
        if (alerts.notificationCount() != 0) return fail("ux16-history");
        alerts.setNotificationsEnabled(true);
        for (int i = 0; i < 10; ++i) { alerts.recordStorageNotice(true, i, 3); }
        if (alerts.notificationCount() != 8 || !alerts.notificationHistoryText().contains(QStringLiteral("Raw evidence 9")) ||
            alerts.notificationHistoryText().contains(QStringLiteral("Raw evidence 0"))) return fail("ux16-history");
        alerts.setNotificationsEnabled(false);
        if (alerts.notificationCount() != 0) return fail("ux16-history");
        std::cout << "UX17 rendered frame padding and activation dismissal: PASS\n";
        std::cout << "UX16 rendered storage slots, primary isolation and notice history: PASS\n";
        std::cout << "UX15 rendered capacity, separator and selection isolation: PASS\n";
        std::cout << "UX14 automatic storage persistence, stable indicators and clearing: PASS\n";
        std::cout << "UX9 saved storage locations and invalid selection refusal: PASS\n";
        std::cout << "UX8 independent storage controls, URL refusal and preview states: PASS\n";
        return 0;
    }
    if (parser.isSet(performance_test)) {
        // Test-only; never target an ordinary installed manager or operator layout.
        const auto directory = parser.value(QStringLiteral("ipc-dir"));
        if (!directory.startsWith(QStringLiteral("/var/tmp/ks89-")) ||
            !directory.endsWith(QStringLiteral("/ipc")) || QDir::cleanPath(directory) != directory ||
            directory.count(QLatin1Char('/')) != 4) { return 2; }
        QObject& root = *window;
        const auto fail = [](const char* stage) {
            std::cerr << "M8.9 performance self-test: FAIL " << stage << '\n';
            return 1;
        };
        const auto p95 = [](std::vector<double> values) {
            std::sort(values.begin(), values.end());
            return values[(values.size() * 95U + 99U) / 100U - 1U];
        };
        const auto milliseconds = [](const QElapsedTimer& timer) {
            return static_cast<double>(timer.nsecsElapsed()) / 1000000.0;
        };
        std::vector<double> navigation, filters, queries;
        QStringList navigationRoutes;
        const auto navigate = [&](const QString& section) {
            QElapsedTimer elapsed;
            elapsed.start();
            const bool changed = root.setProperty("navigationRequest", section);
            QCoreApplication::processEvents();
            navigation.push_back(milliseconds(elapsed));
            navigationRoutes.append(section);
            // Check the actual Loader items outside the timed interval. This
            // fixture has no live consent; optional views must not be created.
            const auto* current = root.property("currentSectionPage").value<QObject*>();
            if (!current) { return false; }
            const auto loader_matches = [current](const QString& loaderName, bool expected) {
                const auto* loader = current->findChild<QObject*>(loaderName);
                return loader && loader->property("active").toBool() == expected &&
                    (loader->property("item").value<QObject*>() != nullptr) == expected;
            };
            if (!loader_matches(QStringLiteral("live5ReviewLoader"), false) ||
                !loader_matches(QStringLiteral("live5DashboardLoader"), false) ||
                !loader_matches(QStringLiteral("detectionCapabilityLoader"), section == QStringLiteral("detections"))) {
                return false;
            }
            if (section == QStringLiteral("assets") &&
                !loader_matches(QStringLiteral("live5CachedAddressLoader"), false)) { return false; }
            return changed && root.property("activeSection").toString() == section &&
                root.property("navigationDepth").toInt() == 1 && !events.busy() && events.rowCount() == 0 &&
                events.detail().isEmpty();
        };
        // Await real completion, not a sleep or an automatic retry. No model
        // mutation from the completion callback; next request starts outside it.
        const auto request = [&](const char* buttonProperty, int first, int stride) {
            auto* button = root.property(buttonProperty).value<QObject*>();
            if (!button || !button->property("enabled").toBool()) { return false; }
            QEventLoop exchange;
            QTimer deadline;
            deadline.setSingleShot(true);
            bool expired = false;
            QObject::connect(&deadline, &QTimer::timeout, &exchange, [&] { expired = true; exchange.quit(); });
            QObject::connect(&events, &knetsentry::desktop::EventExplorerModel::changed, &exchange, [&] {
                if (!events.busy()) { exchange.quit(); }
            });
            QElapsedTimer elapsed;
            elapsed.start();
            if (!QMetaObject::invokeMethod(button, "clicked") || !events.busy()) { return false; }
            deadline.start(3000);
            exchange.exec();
            deadline.stop();
            queries.push_back(milliseconds(elapsed));
            QCoreApplication::processEvents();
            if (expired || queries.back() > 3000.0 || events.busy() || events.rowCount() != 8 || !events.more() ||
                root.property("currentEventCount").toInt() != 8 || !events.detail().isEmpty()) { return false; }
            for (int row = 0; row < 8; ++row) {
                const auto prefix = QStringLiteral("#%1 ·").arg(first + row * stride);
                if (!events.data(events.index(row, 0), Qt::DisplayRole).toString().startsWith(prefix)) { return false; }
            }
            return keyboard_inspect(*window, root, "eventKeyboardList", 0) &&
                root.property("currentEventDetail").toString().startsWith(QStringLiteral("Event ID: %1\n").arg(first));
        };
        const QStringList routes = {QStringLiteral("dashboard"), QStringLiteral("assets"),
            QStringLiteral("detections"), QStringLiteral("alerts"), QStringLiteral("investigations")};
        const int scales[] = {100, 125, 150};
        for (int cycle = 0; cycle < 12; ++cycle) {
            if (!navigate(routes.at(cycle % routes.size())) || !navigate(QStringLiteral("settings"))) { return fail("navigation"); }
            if (!apply_search_preset(root, "textScaleControl", cycle % 3) ||
                root.property("textScalePercent").toInt() != scales[cycle % 3]) { return fail("scale"); }
            const bool compact = cycle % 2 == 1;
            window->resize(compact ? 700 : 1600, compact ? 600 : 900);
            QEventLoop layout;
            QTimer::singleShot(100, &layout, &QEventLoop::quit);
            layout.exec();
            if (!navigate(QStringLiteral("events")) ||
                root.property("textScalePercent").toInt() != scales[cycle % 3] ||
                (compact && !root.property("currentPageCompact").toBool())) { return fail("layout"); }
            QElapsedTimer filter;
            filter.start();
            const int preset = compact ? 1 : 0;
            if (!apply_search_preset(root, "eventPresetControl", preset)) { return fail("filter"); }
            QCoreApplication::processEvents();
            filters.push_back(milliseconds(filter));
            if (!search_index_matches(root, "eventOutcomeControl", compact ? 3 : 0) ||
                !search_index_matches(root, "eventOrderControl", compact ? 1 : 0) ||
                events.busy() || events.rowCount() != 0) { return fail("filter-authority"); }
            const int first = compact ? 128 : 1;
            const int stride = compact ? -2 : 1;
            if (!request("currentEventSearchButton", first, stride) ||
                !request("currentEventNextButton", first + 8 * stride, stride)) { return fail("page"); }
        }
        // Actual Qt Quick render-completion intervals (not compositor/vsync
        // presentation). The software offscreen workload is deliberately bounded.
        struct FrameSamples {
            std::mutex lock;
            std::vector<double> intervals;
            std::chrono::steady_clock::time_point last{};
            bool overflow{};
        };
        auto samples = std::make_shared<FrameSamples>();
        samples->intervals.reserve(512);
        QEventLoop rendering;
        QTimer updates, renderDeadline;
        updates.setTimerType(Qt::PreciseTimer);
        renderDeadline.setSingleShot(true);
        const auto frameConnection = QObject::connect(window, &QQuickWindow::afterRendering, &rendering, [samples] {
            const auto now = std::chrono::steady_clock::now();
            const std::lock_guard guard(samples->lock);
            if (samples->last != std::chrono::steady_clock::time_point{}) {
                if (samples->intervals.size() < 512U) {
                    samples->intervals.push_back(std::chrono::duration<double, std::milli>(now - samples->last).count());
                } else { samples->overflow = true; }
            }
            samples->last = now;
        }, Qt::DirectConnection);
        int ticks = 0;
        bool renderFailed = false;
        QObject::connect(&renderDeadline, &QTimer::timeout, &rendering, [&] { renderFailed = true; rendering.quit(); });
        QObject::connect(&updates, &QTimer::timeout, &rendering, [&] {
            const int row = ticks % 8;
            events.select(row);
            if (events.rowCount() != 8 || events.busy() ||
                !root.property("currentEventDetail").toString().startsWith(QStringLiteral("Event ID: %1\n").arg(112 - row * 2))) {
                renderFailed = true; rendering.quit(); return;
            }
            window->update();
            if (++ticks == 100) { updates.stop(); QTimer::singleShot(40, &rendering, &QEventLoop::quit); }
        });
        updates.start(20);
        renderDeadline.start(8000);
        rendering.exec();
        updates.stop(); renderDeadline.stop();
        QObject::disconnect(frameConnection);
        std::vector<double> intervals;
        {
            const std::lock_guard guard(samples->lock);
            if (samples->overflow) { return fail("frame-overflow"); }
            intervals = samples->intervals;
        }
        if (renderFailed || ticks != 100 || intervals.size() < 60U) { return fail("frame-samples"); }
        if (!navigate(QStringLiteral("dashboard"))) { return fail("final-clear"); }
        struct rusage usage {};
        if (getrusage(RUSAGE_SELF, &usage) != 0 || usage.ru_maxrss <= 0) { return fail("rss"); }
        const double navigationP95 = p95(navigation), filterP95 = p95(filters), frameP95 = p95(intervals);
        std::cout << "M8.9 metrics: navigation_samples=" << navigation.size() << " navigation_p95_ms=" << navigationP95
                  << " filter_samples=" << filters.size() << " filter_p95_ms=" << filterP95
                  << " query_samples=" << queries.size() << " query_p95_ms=" << p95(queries)
                  << " frame_samples=" << intervals.size() << " frame_p95_ms=" << frameP95
                  << " peak_rss_kib=" << usage.ru_maxrss << " device_pixel_ratio=" << window->devicePixelRatio() << '\n';
        if (navigationRoutes.size() != static_cast<qsizetype>(navigation.size())) { return fail("route-inventory"); }
        for (qsizetype routeIndex = 0; routeIndex < navigationRoutes.size(); ++routeIndex) {
            std::cout << "LIVE5 navigation: destination=" << navigationRoutes.at(routeIndex).toStdString()
                      << " ms=" << navigation.at(static_cast<std::size_t>(routeIndex)) << '\n';
        }
        if (navigation.size() != 37U || filters.size() != 12U || queries.size() != 24U ||
            navigationP95 > 200.0 || filterP95 > 200.0 || frameP95 > 50.0 || usage.ru_maxrss > 1048576L) {
            return fail("budget");
        }
        std::cout << "M8.9 bounded GUI workload and responsiveness: PASS\n";
        return 0;
    }
    if (parser.isSet(events_smoke_test)) {
        if (!parser.isSet(QStringLiteral("ipc-dir"))) { return 1; }
        QObject* root = engine.rootObjects().constFirst();
        if (!root->setProperty("navigationRequest", QStringLiteral("events"))) { return 1; }
        QCoreApplication::processEvents();
        // Exercise the actual preset, save, cross-view and restore handlers
        // without executing a stored request. Categorical views exclude source.
        auto* source = search_control(*root, "eventSourceControl");
        if (!source || !apply_search_preset(*root, "eventPresetControl", 1) ||
            !search_index_matches(*root, "eventCollectorControl", 2) ||
            !search_index_matches(*root, "eventOutcomeControl", 3) ||
            !search_index_matches(*root, "eventOrderControl", 1) ||
            !source->setProperty("text", QStringLiteral("ssh.service")) ||
            !click_search_control(*root, "eventSaveControl") || events.busy() || events.rowCount() != 0 ||
            !click_search_control(*root, "searchAlertsRoute") ||
            root->property("activeSection").toString() != QStringLiteral("alerts") || alerts.busy() || alerts.rowCount() != 0 ||
            !click_search_control(*root, "searchEventsRoute") ||
            root->property("activeSection").toString() != QStringLiteral("events") ||
            !click_search_control(*root, "eventRestoreControl")) { return 1; }
        source = search_control(*root, "eventSourceControl");
        if (!source || !source->property("text").toString().isEmpty() ||
            !search_index_matches(*root, "eventCollectorControl", 2) ||
            !search_index_matches(*root, "eventOutcomeControl", 3) ||
            !search_index_matches(*root, "eventOrderControl", 1) ||
            !click_search_control(*root, "eventForgetControl") ||
            !apply_search_preset(*root, "eventPresetControl", 0) || events.busy() || events.rowCount() != 0) { return 1; }
        events.search(QStringLiteral("*.service"), -1, -1, false);
        if (events.busy() || events.rowCount() != 0 || !events.status().startsWith(QStringLiteral("Invalid"))) { return 1; }
        QObject* search_button = root->property("currentEventSearchButton").value<QObject*>();
        QObject* next_button = root->property("currentEventNextButton").value<QObject*>();
        if (!search_button || !next_button || !QMetaObject::invokeMethod(search_button, "clicked")) { return 1; }
        QEventLoop loop;
        QTimer check;
        QTimer deadline;
        deadline.setSingleShot(true);
        int stage = 0;
        QObject::connect(&deadline, &QTimer::timeout, &loop, [&loop] { loop.exit(1); });
        QObject::connect(&check, &QTimer::timeout, &loop, [&] {
            if (events.busy()) { return; }
            const auto count = root->property("currentEventCount").toInt();
            if (stage == 0) {
                if (count != 8 || !events.more() || !events.status().contains(QStringLiteral("More matching records available.")) ||
                    !events.data(events.index(0, 0), Qt::DisplayRole).toString().startsWith(QStringLiteral("#1 ·"))) { loop.exit(1); return; }
                check.stop();
                const bool layoutsValid = structured_record_layouts(*window, *root, "eventKeyboardList");
                check.start(50);
                if (!layoutsValid) { std::cerr << "UX3 event responsive record layout: FAIL\n"; loop.exit(1); return; }
                if (!keyboard_inspect(*window, *root, "eventKeyboardList", 0)) { loop.exit(1); return; }
                if (!root->property("currentEventDetail").toString().startsWith(QStringLiteral("Event ID: 1\n")) ||
                    !root->property("currentEventStatus").toString().contains(QStringLiteral("stored snapshot")) ||
                    !QMetaObject::invokeMethod(next_button, "clicked")) { loop.exit(1); return; }
                ++stage;
            } else if (stage == 1) {
                if (count != 8 || !events.more() || !events.detail().isEmpty() ||
                    !events.data(events.index(0, 0), Qt::DisplayRole).toString().startsWith(QStringLiteral("#9 ·"))) { loop.exit(1); return; }
                auto* exactSource = search_control(*root, "eventSourceControl");
                if (!apply_search_preset(*root, "eventPresetControl", 1) || !exactSource ||
                    !exactSource->setProperty("text", QStringLiteral("ssh.service")) ||
                    events.busy() || events.rowCount() != 0 || events.more() ||
                    !QMetaObject::invokeMethod(search_button, "clicked")) { loop.exit(1); return; }
                ++stage;
            } else if (stage == 2) {
                if (count != 8 || !events.more() || !events.data(events.index(0, 0), Qt::DisplayRole).toString().startsWith(QStringLiteral("#20 ·"))) { loop.exit(1); return; }
                events.select(0);
                if (events.detail().isEmpty() || !click_search_control(*root, "searchTimelineRoute") ||
                    root->property("activeSection").toString() != QStringLiteral("investigations") ||
                    events.rowCount() != 0 || events.more() || !events.detail().isEmpty() || timeline.busy() || !timeline.entries().isEmpty() ||
                    !click_search_control(*root, "searchEventsRoute")) { loop.exit(1); return; }
                events.search(QStringLiteral("fixture.service"), -1, -1, false);
                ++stage;
            } else {
                if (count != 0 || events.more() || !root->property("currentEventStatus").toString().startsWith(QStringLiteral("No matching stored events")) ||
                    !root->setProperty("navigationRequest", QStringLiteral("dashboard")) || events.rowCount() != 0 || !events.detail().isEmpty()) { loop.exit(1); return; }
                std::cout << "M8.7 event keyboard inspection: PASS\nM8.8 event record palette pairing: PASS\nUX3 event visible record cells and palette: PASS\n";
                std::cout << "M8.6 rendered event presets, saved views and cross-view clearing: PASS\n";
                std::cout << "M6.8 rendered event explorer: PASS\n";
                loop.exit(0);
            }
        });
        check.start(50); deadline.start(10000);
        return loop.exec();
    }
    if (parser.isSet(notifications_test)) {
        const auto mode = parser.value(notifications_test);
        if (!parser.isSet(QStringLiteral("ipc-dir")) ||
            (mode != QStringLiteral("read") && mode != QStringLiteral("denied"))) { return 1; }
        const bool authorized = mode == QStringLiteral("read");
        QObject* root = engine.rootObjects().constFirst();
        auto navigate = [&](const QString& section) {
            return root->setProperty("navigationRequest", section) && root->property("activeSection").toString() == section;
        };
        auto toggle = [&](const char* name, bool checked) {
            auto* item = search_control(*root, name);
            return item && item->setProperty("checked", checked) && QMetaObject::invokeMethod(item, "toggled");
        };
        auto refresh = [&] { return click_search_control(*root, "alertRefreshButton"); };
        // Drive the test by actual list completion, never by polling busy().
        // Queue transitions out of AlertModel::advance() and use a single
        // terminal verdict even if another event is already queued.
        QEventLoop loop;
        QTimer deadline;
        deadline.setSingleShot(true);
        int completed = 0;
        bool requestPending = false;
        bool finished = false;
        const int retainedRequests = authorized ? 9 : 1;
        const int totalRequests = retainedRequests + 2;
        auto fail = [&](const char* stage) {
            if (finished) { return; }
            finished = true;
            deadline.stop();
            std::cerr << "M8.8 notification self-test: FAIL " << stage << '\n';
            loop.exit(1);
        };
        auto submit = [&] {
            if (requestPending || alerts.busy() || !refresh() || !alerts.busy()) {
                fail("submit-not-pending"); return;
            }
            requestPending = true;
        };
        QObject::connect(&deadline, &QTimer::timeout, &loop, [&] { fail("deadline"); });
        QObject::connect(&alerts, &knetsentry::desktop::AlertModel::pageRequestFinished, &loop, [&] {
            if (finished) { return; }
            if (!requestPending || alerts.busy() || completed >= totalRequests) {
                fail("unexpected-completion"); return;
            }
            requestPending = false;
            ++completed;
            const auto* indicator = search_control(*root, "alertPageIndicator");
            const int expected = authorized ? 8 : -1;
            const auto prefix = authorized ? QStringLiteral("Active stored alerts on current page: 8")
                                           : QStringLiteral("Active stored alerts on current page: unavailable");
            if (!indicator || alerts.activePageCount() != expected ||
                !indicator->property("text").toString().startsWith(prefix)) {
                fail("page-indicator"); return;
            }
            if (completed == 1) {
                if (alerts.notificationCount() != 0 || !alerts.notificationHistoryText().isEmpty()) {
                    fail("default-history"); return;
                }
                if (!navigate(QStringLiteral("settings")) || !toggle("notificationToggle", true) ||
                    !alerts.notificationsEnabled() || !navigate(QStringLiteral("alerts")) ||
                    alerts.activePageCount() != -1) { fail("enable-history"); return; }
                submit(); return;
            }
            const int count = completed == totalRequests ? 1 : std::min(completed - 1, 8);
            const auto notices = alerts.notificationHistoryText().split(QLatin1Char('\n'));
            if (alerts.notificationCount() != count || notices.size() != count) {
                fail("history-count"); return;
            }
            for (const auto& notice : notices) {
                if (notice != QStringLiteral("Stored alert page request ended. Consult Alerts for current status.")) {
                    fail("history-content"); return;
                }
            }
            if (completed < retainedRequests + 1) { submit(); return; }
            if (completed == retainedRequests + 1) {
                if (!navigate(QStringLiteral("settings")) || alerts.activePageCount() != -1) {
                    fail("clear-navigation"); return;
                }
                const auto* page = root->property("currentSectionPage").value<QObject*>();
                if (!page || page->property("notificationHistoryText").toString() != alerts.notificationHistoryText() ||
                    !click_search_control(*root, "clearHistoryControl") || alerts.notificationCount() != 0 ||
                    !alerts.notificationHistoryText().isEmpty()) { fail("clear-history"); return; }
                if (!navigate(QStringLiteral("alerts")) || alerts.activePageCount() != -1) {
                    fail("refresh-navigation"); return;
                }
                submit(); return;
            }
            if (!navigate(QStringLiteral("settings")) || !toggle("notificationToggle", false) ||
                alerts.notificationsEnabled() || alerts.notificationCount() != 0 ||
                !alerts.notificationHistoryText().isEmpty() || alerts.activePageCount() != -1) {
                fail("disable-history"); return;
            }
            finished = true;
            deadline.stop();
            std::cout << "M8.8 notification privacy, bounded history and current-page indicator: PASS\n";
            loop.exit(0);
        }, Qt::QueuedConnection);
        // Start with an active dispatcher; no socket is opened during startup
        // page construction before the test's event loop is running.
        QTimer::singleShot(0, &loop, [&] {
            if (finished) { return; }
            if (alerts.notificationsEnabled() || alerts.attentionEnabled() || alerts.notificationCount() != 0 ||
                !navigate(QStringLiteral("settings")) || !toggle("attentionToggle", true) || !alerts.attentionEnabled() ||
                !toggle("attentionToggle", false) || alerts.attentionEnabled() ||
                !navigate(QStringLiteral("alerts")) || alerts.activePageCount() != -1) {
                fail("initial-controls"); return;
            }
            submit();
        });
        deadline.start(12000);
        return loop.exec();
    }
    if (parser.isSet(alerts_smoke_test)) {
        if (!parser.isSet(QStringLiteral("ipc-dir"))) { return 1; }
        QObject* root = engine.rootObjects().constFirst();
        if (!root->setProperty("navigationRequest", QStringLiteral("alerts"))) { return 1; }
        QCoreApplication::processEvents();
        if (!apply_search_preset(*root, "alertPresetControl", 1) ||
            !search_index_matches(*root, "alertSeverityControl", 4) ||
            !click_search_control(*root, "alertSaveControl") || alerts.busy() || alerts.rowCount() != 0 ||
            !click_search_control(*root, "searchTimelineRoute") ||
            root->property("activeSection").toString() != QStringLiteral("investigations") || timeline.busy() || !timeline.entries().isEmpty() ||
            !click_search_control(*root, "searchAlertsRoute") ||
            root->property("activeSection").toString() != QStringLiteral("alerts") ||
            !click_search_control(*root, "alertRestoreControl") ||
            !search_index_matches(*root, "alertSeverityControl", 4) || alerts.busy() || alerts.rowCount() != 0 ||
            !apply_search_preset(*root, "alertPresetControl", 0)) { return 1; }
        alerts.search(6);
        if (alerts.busy() || alerts.rowCount() != 0 || !alerts.status().startsWith(QStringLiteral("Invalid"))) { return 1; }
        alerts.setNotificationsEnabled(true);
        QObject* refresh = root->property("currentAlertRefreshButton").value<QObject*>();
        QObject* ack = root->property("currentAlertAckButton").value<QObject*>();
        if (!refresh || !ack || !QMetaObject::invokeMethod(refresh,"clicked")) { return 1; }
        QEventLoop loop; QTimer check; QTimer deadline; deadline.setSingleShot(true); int stage = 0;
        QObject::connect(&deadline,&QTimer::timeout,&loop,[&loop] { loop.exit(1); });
        QObject::connect(&check,&QTimer::timeout,&loop,[&] {
            if (alerts.busy()) { return; }
            if (stage == 0) {
                if (root->property("currentAlertCount").toInt() != 8 || !alerts.more() || alerts.notificationCount() != 1 || alerts.activePageCount() != 8) { loop.exit(1); return; }
                check.stop();
                const bool layoutsValid = structured_record_layouts(*window, *root, "alertKeyboardList");
                check.start(50);
                if (!layoutsValid) { std::cerr << "UX3 alert responsive record layout: FAIL\n"; loop.exit(1); return; }
                if (!keyboard_inspect(*window, *root, "alertKeyboardList", 1)) { loop.exit(1); return; } // first alert already acknowledged
                if (!root->property("currentAlertDetail").toString().contains(QStringLiteral("Alert 1/3")) || !alerts.canAcknowledge()) { loop.exit(1); return; }
                alerts.inspectEvidence(0); ++stage;
            } else if (stage == 1) {
                if (alerts.notificationCount() != 1 || !root->property("currentAlertEvidence").toString().contains(QStringLiteral("Verified stored evidence #2")) || !QMetaObject::invokeMethod(ack,"clicked")) { loop.exit(1); return; }
                ++stage;
            } else if (stage == 2) {
                if (alerts.notificationCount() != 1 || alerts.activePageCount() != -1 || !alerts.status().startsWith(QStringLiteral("Acknowledgement committed"))) { loop.exit(1); return; }
                if (!click_search_control(*root, "alertRestoreControl") ||
                    !search_index_matches(*root, "alertSeverityControl", 4) ||
                    !click_search_control(*root, "alertForgetControl") || alerts.busy() || alerts.rowCount() != 0 ||
                    !QMetaObject::invokeMethod(refresh, "clicked")) { loop.exit(1); return; }
                ++stage;
            } else if (stage == 3) {
                alerts.select(1);
                if (alerts.notificationCount() != 2 || alerts.rowCount() != 8 || alerts.canAcknowledge() || !alerts.detail().contains(QStringLiteral("Acknowledged"))) { loop.exit(1); return; }
                alerts.next(); ++stage;
            } else if (stage == 4) {
                if (alerts.notificationCount() != 3 || alerts.rowCount() != 3 || alerts.more() || !alerts.status().contains(QStringLiteral("End of matching results."))) { loop.exit(1); return; }
                alerts.select(0);
                if (alerts.detail().isEmpty() || !click_search_control(*root, "searchEventsRoute") ||
                    root->property("activeSection").toString() != QStringLiteral("events") ||
                    alerts.rowCount() != 0 || alerts.more() || !alerts.detail().isEmpty() || alerts.canAcknowledge() ||
                    events.busy() || events.rowCount() != 0 || !click_search_control(*root, "searchAlertsRoute")) { loop.exit(1); return; }
                auto* currentRefresh = root->property("currentAlertRefreshButton").value<QObject*>();
                if (!apply_search_preset(*root, "alertPresetControl", 2) || alerts.busy() || alerts.rowCount() != 0 || alerts.more() ||
                    !currentRefresh || !QMetaObject::invokeMethod(currentRefresh, "clicked")) { loop.exit(1); return; }
                ++stage;
            } else {
                if (alerts.notificationCount() != 4 || alerts.activePageCount() != 0 || alerts.rowCount() != 0 || !alerts.status().startsWith(QStringLiteral("No matching")) || !root->setProperty("navigationRequest",QStringLiteral("dashboard")) || alerts.rowCount() != 0 || !alerts.detail().isEmpty()) { loop.exit(1); return; }
                std::cout << "M8.7 alert keyboard inspection: PASS\nM8.8 alert record palette pairing: PASS\nUX3 alert visible record cells and palette: PASS\n";
                std::cout << "M8.6 rendered alert presets, saved views and cross-view clearing: PASS\n";
                std::cout << "M7.7 rendered alert interface: PASS\n"; loop.exit(0);
            }
        });
        check.start(50); deadline.start(12000); return loop.exec();
    }
    if (parser.isSet(telemetry_smoke_test)) {
        if (!parser.isSet(QStringLiteral("agent-status-stdin"))) { return 1; }
        QObject* root = engine.rootObjects().constFirst();
        if (!select_initial_dashboard_tab(*root, "dashboardTelemetryTab", 2)) { return 1; }
        QEventLoop loop;
        QTimer check;
        QTimer deadline;
        deadline.setSingleShot(true);
        int stage = 0;
        QObject::connect(&deadline, &QTimer::timeout, &loop, [&loop] { loop.exit(1); });
        QObject::connect(&check, &QTimer::timeout, &loop, [&] {
            if (stage < 2 && root->property("currentPageTelemetryStatus").toString().startsWith(QStringLiteral("Current local report"))) {
                if (!root->property("currentPageTelemetryVisible").toBool() ||
                    root->property("currentPageTelemetryCollector").toString() != QStringLiteral("Journal metadata") ||
                    root->property("currentPageTelemetryRate").toString() != QStringLiteral("2.00 observations/s (2 in 1000 ms)") ||
                    !root->property("currentPageTelemetryQueue").toString().startsWith(QStringLiteral("12 / 128"))) {
                    loop.exit(1); return;
                }
                if (stage == 0) {
                    if (root->property("currentPageSection").toString() != QStringLiteral("dashboard") ||
                        !dashboard_tab_matches(*root, 2) ||
                        !root->setProperty("navigationRequest", QStringLiteral("assets"))) { loop.exit(1); return; }
                    stage = 1;
                } else {
                    if (root->property("currentPageSection").toString() != QStringLiteral("assets")) { loop.exit(1); return; }
                    stage = 2;
                    std::cout << "M5.9 rendered current aggregate: PASS\n" << std::flush;
                }
            } else if (stage == 2 && root->property("currentPageTelemetryStatus").toString().contains(QStringLiteral("disconnected"))) {
                if (root->property("currentPageTelemetryCollector").toString() != QStringLiteral("Unavailable") ||
                    root->property("currentPageTelemetryRate").toString() != QStringLiteral("Unavailable") ||
                    root->property("currentPageTelemetryQueue").toString() != QStringLiteral("Unavailable")) {
                    loop.exit(1); return;
                }
                std::cout << "M5.9 rendered disconnect clears measurements: PASS\n";
                std::cout << "UX2 rendered Telemetry tab startup: PASS\n" << std::flush;
                loop.exit(0);
            }
        });
        check.start(50);
        deadline.start(10000);
        return loop.exec();
    }
    if (parser.isSet(control_smoke_test)) {
        if (::geteuid() == 0 || parser.isSet(QStringLiteral("ipc-dir"))) { return 1; }
        QObject* root = engine.rootObjects().constFirst();
        QObject* play = root->property("toolbarStartButton").value<QObject*>();
        QObject* stop = root->property("toolbarStopButton").value<QObject*>();
        if (play == nullptr || stop == nullptr || !play->property("enabled").toBool() ||
            stop->property("enabled").toBool()) { return 1; }
        QEventLoop loop;
        QTimer check;
        QTimer deadline;
        deadline.setSingleShot(true);
        QObject::connect(&deadline, &QTimer::timeout, &loop, [&loop] { loop.exit(1); });
        int stage = 0;
        QObject::connect(&check, &QTimer::timeout, &loop, [&] {
            if (root->property("toolbarTone").toInt() != control.tone() ||
                root->property("toolbarPulse").toBool() != control.pulse()) { loop.exit(1); return; }
            if ((stage == 0 || stage == 2) && control.tone() == 2 && control.pulse()) {
                if (!health.available() || play->property("enabled").toBool() ||
                    !stop->property("enabled").toBool()) { loop.exit(1); return; }
                if (!root->setProperty("navigationRequest", QStringLiteral("settings")) ||
                    root->property("activeSection").toString() != QStringLiteral("settings") ||
                    !QMetaObject::invokeMethod(stop, "clicked")) { loop.exit(1); return; }
                ++stage;
            } else if (stage == 4 && control.tone() == 2 && health.available()) {
                // Exercise the actual window close, not the Stop button.
                if (!window->close()) { loop.exit(1); return; }
                ++stage;
                loop.exit(0);
            } else if ((stage == 1 || stage == 3) && control.tone() == 0 && control.canStart()) {
                if (health.available() || control.pulse() || stop->property("enabled").toBool() ||
                    control.status() != QStringLiteral("Desktop-owned daemon stopped")) {
                    loop.exit(1); return;
                }
                ++stage;
                if (!QMetaObject::invokeMethod(play, "clicked")) { loop.exit(1); }
            }
        });
        if (!QMetaObject::invokeMethod(play, "clicked")) { return 1; }
        check.start(50);
        deadline.start(20000);
        const int result = loop.exec();
        check.stop();
        deadline.stop();
        if (!control.shutdown() || result != 0 || stage != 5 || window->isVisible()) { return 1; }
        std::cout << "M2.9 toolbar start, stop, restart and navigation: PASS\n";
        std::cout << "M2.9 window close with running owned manager: PASS\n";
        return 0;
    }
    if (parser.isSet(health_smoke_test)) {
        // The external synthetic test harness controls the real daemon. This
        // bounded test-only cadence never changes normal 30-second polling.
        if (!parser.isSet(QStringLiteral("ipc-dir"))) { return 1; }
        QEventLoop loop;
        QTimer check;
        QTimer deadline;
        deadline.setSingleShot(true);
        QObject::connect(&deadline, &QTimer::timeout, &loop, [&loop] { loop.exit(1); });
        QObject* root = engine.rootObjects().constFirst();
        if (!select_initial_dashboard_tab(*root, "dashboardHealthTab", 1)) { return 1; }
        QObject* play = root->property("toolbarStartButton").value<QObject*>();
        QObject* stop = root->property("toolbarStopButton").value<QObject*>();
        if (play == nullptr || stop == nullptr || play->property("enabled").toBool() ||
            stop->property("enabled").toBool()) { return 1; }
        int stage = 0;
        QObject::connect(&check, &QTimer::timeout, &loop, [&] {
            if (play->property("enabled").toBool() || stop->property("enabled").toBool() ||
                root->property("toolbarTone").toInt() != control.tone()) { loop.exit(1); return; }
            const bool matches = root->property("currentPageHealthStatus").toString() == health.status() &&
                root->property("currentPageHealthResources").toString() == health.resources() &&
                root->property("currentPageHealthErrors").toString() == health.errors() &&
                root->property("currentPageHealthComponents").toString() == health.components();
            if (!matches) { loop.exit(1); return; }
            if (stage == 0 && health.available()) {
                if (!dashboard_tab_matches(*root, 1) ||
                    !health.resources().contains(QStringLiteral("KiB")) ||
                    !root->setProperty("navigationRequest", QStringLiteral("settings"))) {
                    loop.exit(1); return;
                }
                stage = 1;
                return; // Let the page replacement settle before inspecting it.
            } else if (stage == 1 && health.available()) {
                if (!scope_page_matches(*root, true, true) ||
                    !root->setProperty("navigationRequest", QStringLiteral("assets"))) { loop.exit(1); return; }
                stage = 2;
                return;
            } else if (stage == 2 && health.available()) {
                if (health.agentRegistryStatus().startsWith(QStringLiteral("Checking"))) { return; }
                if (!root->property("currentPageAgentRosterVisible").toBool() ||
                    !root->property("currentPageAgentRegistry").toString().startsWith(QStringLiteral("Verified registry snapshot")) ||
                    health.dashboardRegistry() != QStringLiteral("1 approved, 1 revoked registry identities (not live sessions).\n"
                                                                  "Monitored assets unavailable.") ||
                    root->property("currentPageApprovedAgents").toString() != QStringLiteral("01010101010101010101010101010101") ||
                    root->property("currentPageRevokedAgents").toString() != QStringLiteral("02020202020202020202020202020202")) {
                    loop.exit(1); return;
                }
                std::cout << "M4.7 GUI approved and revoked registry identities: PASS\n";
                std::cout << "M2.6 GUI connected\n" << std::flush;
                stage = 3;
            } else if (stage == 3 && !health.available() &&
                       health.status() == QStringLiteral("Disconnected or unavailable")) {
                if (health.resources() != QStringLiteral("Uptime, CPU time and memory unavailable.") ||
                    health.errors() != QStringLiteral("Operational error counters unavailable.") ||
                    !health.dashboardRegistry().startsWith(QStringLiteral("Unavailable")) ||
                    !root->property("currentPageApprovedAgents").toString().startsWith(QStringLiteral("Unavailable")) ||
                    !root->property("currentPageRevokedAgents").toString().startsWith(QStringLiteral("Unavailable")) ||
                    !root->setProperty("navigationRequest", QStringLiteral("settings"))) {
                    loop.exit(1); return;
                }
                stage = 4;
                return;
            } else if (stage == 4 && !health.available()) {
                if (!scope_page_matches(*root, false)) { loop.exit(1); return; }
                std::cout << "M2.6 GUI disconnected\n" << std::flush;
                stage = 5;
            } else if (stage == 5 && health.available()) {
                if (!scope_page_matches(*root, true, false, true) ||
                    !root->setProperty("navigationRequest", QStringLiteral("assets"))) {
                    loop.exit(1); return;
                }
                stage = 6;
                return;
            } else if (stage == 6 && health.available()) {
                if (health.agentRegistryStatus().startsWith(QStringLiteral("Checking"))) { return; }
                if (!root->property("currentPageAgentRegistry").toString().startsWith(QStringLiteral("Unavailable")) ||
                    !health.dashboardRegistry().startsWith(QStringLiteral("Unavailable")) ||
                    !root->property("currentPageApprovedAgents").toString().startsWith(QStringLiteral("Unavailable")) ||
                    !root->property("currentPageRevokedAgents").toString().startsWith(QStringLiteral("Unavailable")) ||
                    !root->setProperty("navigationRequest", QStringLiteral("dashboard"))) { loop.exit(1); return; }
                stage = 7;
                return;
            } else if (stage == 7 && health.available()) {
                // Returning to Dashboard creates a fresh page on Overview.
                // Select the actual Health tab before checking its rendered cards.
                if (!dashboard_tab_matches(*root, 0) ||
                    !select_dashboard_tab(*root, "dashboardHealthTab", 1)) {
                    std::cerr << "UX2 tab startup failure: health-return-selection\n";
                    loop.exit(1); return;
                }
                stage = 8;
                return;
            } else if (stage == 8 && health.available()) {
                if (!dashboard_tab_matches(*root, 1) ||
                    root->property("currentPageSection").toString() != QStringLiteral("dashboard") ||
                    root->property("currentPageScopeVisible").toBool() ||
                    root->property("currentPageAgentRosterVisible").toBool() ||
                    root->property("currentPageHealthStatus").toString() != health.status()) {
                    loop.exit(1); return;
                }
                std::cout << "M4.7 GUI registry cleared on disconnect and unconfigured restart: PASS\n";
                std::cout << "M3.8 scope connected, denied IPC, disconnected and reconnected: PASS\n";
                std::cout << "UX2 rendered Health tab startup and return: PASS\n";
                std::cout << "M2.6 GUI reconnected: PASS\n" << std::flush;
                loop.exit(0);
                return;
            }
            health.refresh();
        });
        health.start();
        check.start(500);
        deadline.start(15000);
        return loop.exec();
    }
    const bool lifecycle_test = parser.isSet(live_lifecycle_test);
    if (lifecycle_test && (::geteuid() == 0 || options.size() != 1 || live_session)) { return 1; }
    bool lifecycle_verified = false;
    QTimer lifecycle_deadline;
    lifecycle_deadline.setSingleShot(true);
    if (lifecycle_test) {
        QObject::connect(&lifecycle_deadline, &QTimer::timeout, &app, [&app] { app.exit(1); });
        QObject::connect(&control, &knetsentry::desktop::DaemonControl::changed, &app, [&] {
            if (control.tone() == 2 && health.available() && !liveLan.active() && !liveLan.detectionAttention() && !liveLan.relationshipsAvailable() &&
                !liveLan.canAcknowledgeKernel() && !liveLan.canAcknowledgePassive() &&
                liveLan.cachedNeighborCount() == -1 && liveLan.scopedTcpCount() == -1 && liveLan.cachedAddresses().isEmpty() && !lifecycle_verified) {
                lifecycle_verified = true;
                QTimer::singleShot(0, &app, [window, &app] { if (!window->close()) { app.exit(1); } });
            }
        });
        lifecycle_deadline.start(8000);
    }
    if (live_session || lifecycle_test) { control.startManager(); }
    else { health.start(); }
    const int result = app.exec();
    liveLan.stop();
    if (!control.shutdown()) {
        std::cerr << "KnetSentry: owned manager shutdown incomplete; private entries preserved.\n";
        return 1;
    }
    if (lifecycle_test) {
        if (result != 0 || !lifecycle_verified || window->isVisible() || liveLan.active() || liveLan.detectionAttention() ||
            liveLan.canAcknowledgeKernel() || liveLan.canAcknowledgePassive() ||
            liveLan.relationshipsAvailable() || liveLan.cachedNeighborCount() != -1 || liveLan.scopedTcpCount() != -1 ||
            !liveLan.cachedAddresses().isEmpty()) { return 1; }
        std::cout << "LIVE1 automatic owned-manager startup and window-close shutdown: PASS\n";
    }
    return result;
}
