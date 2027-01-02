// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "status_message.hpp"
#include "keyboard_navigation.hpp"
#include "ui_scale_geometry.hpp"
#include <utility>
#include "window.hpp"
#include "audit_dialog.hpp"
#include "asset_dialog.hpp"
#include "local_log_dialog.hpp"
#include "event_dialog.hpp"
#include "communication_dialog.hpp"
#include "notice_center.hpp"
#include "asset_scope.hpp"
#include "normalized_dialog.hpp"
#include "traffic_page.hpp"
#include "alerts_page.hpp"
#include "playbooks_page.hpp"
#include "reports_page.hpp"
#include "events_page.hpp"
#include <QCloseEvent>
#include "cve_page.hpp"
#include "attack_page.hpp"
#include "service_dialog.hpp"
#include <QScreen>
#include <QSpinBox>
#include <QApplication>
#include <QGraphicsScene>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QVBoxLayout>
#include <QMessageBox>
#include <QInputDialog>
#include <QLineEdit>
#include <QPainter>
#include <QSplitter>
#include <QSizePolicy>
#include <QWheelEvent>
#include <QSignalBlocker>
#include <QStyle>
#include <QEvent>
#include <QGroupBox>
#include <QFont>
#include <QStringList>
#include <QVariant>
#include <QPalette>
#include <algorithm>
#include <QContextMenuEvent>
#include <QMenu>
#include <QAction>
#include <QScrollBar>
#include <QFileDialog>
#include <QFileInfo>
#include <QFile>
#include <QDialog>
#include <QDialogButtonBox>
#include <QTimeZone>
#include <QHostInfo>
#include <QFontMetrics>
#include <QColor>
#include <QTabWidget>
#include <QTabBar>
#include <QScrollArea>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonDocument>
#include <QUuid>
#include <fstream>
#include <filesystem>
#include <iterator>

namespace ks {
static QString ip_text(Ip address) { return QString::fromStdString(ipv4(address)); }
static QString scope_text(const Scope& scope) {
    return ip_text(scope.network) + '/' + QString::number(scope.prefix);
}
MapView::MapView(QGraphicsScene* scene, QWidget* parent) : QGraphicsView(scene, parent) {
    setDragMode(QGraphicsView::ScrollHandDrag);
    setAlignment(Qt::AlignLeft | Qt::AlignTop);
    setTransformationAnchor(QGraphicsView::AnchorUnderMouse);
    setRenderHint(QPainter::Antialiasing);
    setViewportUpdateMode(QGraphicsView::MinimalViewportUpdate);
    setBackgroundBrush(palette().brush(QPalette::Base));
}
void MapView::wheelEvent(QWheelEvent* event) {
    if (!event->modifiers().testFlag(Qt::ControlModifier)) {
        QGraphicsView::wheelEvent(event);
        return;
    }
    const int delta = event->angleDelta().y() != 0 ? event->angleDelta().y() : event->pixelDelta().y();
    if (delta == 0) { event->accept(); return; }
    const qreal factor = delta > 0 ? 1.15 : 1.0 / 1.15;
    const qreal next = transform().m11() * factor;
    if (next >= 0.15 && next <= 3.0) scale(factor, factor);
    event->accept();
}
void MapView::reset_camera() {
    resetTransform();
    horizontalScrollBar()->setValue(horizontalScrollBar()->minimum());
    verticalScrollBar()->setValue(verticalScrollBar()->minimum());
}
void MapView::contextMenuEvent(QContextMenuEvent* event) {
    QMenu menu(this);
    if (auto* node = dynamic_cast<DeviceNode*>(itemAt(event->pos()))) {
        // Copy the address before entering a nested event loop: a refresh can remove the node.
        const auto address = node->address();
        if (populate_device_menu) populate_device_menu(menu, address);
        if (!menu.isEmpty()) menu.exec(event->globalPos());
        event->accept();
        return;
    }
    auto* reset = menu.addAction(QStringLiteral("Reset map layout and view"));
    if (menu.exec(event->globalPos()) == reset && reset_layout) reset_layout();
    event->accept();
}
DeviceNode::DeviceNode(Ip address) : address_(address) {
    setFlags(ItemIsMovable | ItemIsSelectable | ItemSendsGeometryChanges);
    setCursor(Qt::OpenHandCursor);
}
QVariant DeviceNode::itemChange(GraphicsItemChange change, const QVariant& value) {
    if (change == ItemPositionHasChanged && moved) moved();
    return QGraphicsItem::itemChange(change, value);
}
namespace {
QString inventory_key(const Lan& lan);
constexpr qreal card_width = 212, card_height = 152, step_x = 228, step_y = 168, margin = 14;
constexpr std::size_t columns = 6;
QString kind_text(DeviceKind kind) {
    const auto text = device_kind_name(kind);
    return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size()));
}
DeviceKind kind_of(const Device& d) {
    return device_kind(d.local, d.gateway, d.hostname.toStdString(), d.ports);
}
// Original vector glyphs, drawn once per paint; no icon pack or runtime dependency.
void draw_device_icon(QPainter* p, DeviceKind kind, const QColor& color) {
    p->save(); p->translate(12, 12); p->setPen(QPen(color, 1.8, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    p->setBrush(Qt::NoBrush);
    const auto line = [&](qreal x, qreal y, qreal x2, qreal y2) { p->drawLine(QPointF(x, y), QPointF(x2, y2)); };
    const auto box = [&](qreal x, qreal y, qreal w, qreal h) { p->drawRoundedRect(QRectF(x, y, w, h), 3, 3); };
    switch (kind) {
    case DeviceKind::gateway:
        box(2, 21, 32, 12); line(8, 21, 8, 7); line(28, 21, 28, 7);
        p->drawArc(QRectF(10, 1, 16, 15), 30 * 16, 120 * 16);
        for (int x : {9, 15, 21, 27}) line(x, 27, x+1, 27);
        break;
    case DeviceKind::local: case DeviceKind::computer: case DeviceKind::media:
        box(2, 3, 32, 23); line(18, 26, 18, 32); line(10, 32, 26, 32);
        if (kind == DeviceKind::media) { line(14, 9, 24, 14); line(24, 14, 14, 19); line(14, 19, 14, 9); }
        break;
    case DeviceKind::printer:
        box(8, 2, 20, 12); box(2, 13, 32, 16); box(8, 23, 20, 12);
        line(12, 28, 24, 28); line(12, 32, 24, 32); line(27, 18, 30, 18); break;
    case DeviceKind::mobile:
        box(8, 1, 20, 34); line(13, 5, 23, 5); line(16, 30, 20, 30); break;
    case DeviceKind::storage:
        box(2, 3, 32, 30); box(6, 7, 10, 22); box(20, 7, 10, 22);
        line(9, 24, 13, 24); line(23, 24, 27, 24); break;
    case DeviceKind::server:
        for (int y : {2, 14, 26}) { box(3, y, 30, 9); line(8, y+4, 10, y+4); line(17, y+4, 28, y+4); }
        break;
    case DeviceKind::single_board:
        box(2, 3, 32, 30); box(10, 10, 16, 16);
        for (int x : {7, 14, 21, 28}) line(x, 3, x, 7);
        for (int y : {12, 19, 26}) line(26, y, 32, y);
        break;
    default:
        box(3, 3, 30, 30); p->drawText(QRectF(3, 3, 30, 30), Qt::AlignCenter, QStringLiteral("?")); break;
    }
    p->restore();
}
}
QRectF DeviceNode::boundingRect() const { return {-3, -3, card_width + 6, card_height + 6}; }
void DeviceNode::update_device(const Device& device) {
    confirmed_ = device.local || device.responded || device.passive_source;
    mark_ = device.mark;
    hostname_ = !device.alias.isEmpty() ? QStringLiteral("Alias: ")+device.alias : !device.hostname.isEmpty() ? device.hostname : device.dhcp_name.isEmpty() ? QString{} : QStringLiteral("DHCP: ")+device.dhcp_name;
    manufacturer_ = device.manufacturer;
    mac_ = device.mac;
    kind_ = kind_of(device);
    open_ports_ = static_cast<unsigned>(std::count_if(device.ports.begin(), device.ports.end(),
        [](const auto& entry) { return entry.second == Outcome::open; }));
    state_ = device.local ? QStringLiteral("This computer") :
        device.passive_source ? QStringLiteral("IPv4 source observed") :
        device.passive ? QStringLiteral("IPv4 target observed") :
        mark_ == RefreshMark::missing ? QStringLiteral("Not confirmed this sweep") :
        device.responded ? QStringLiteral("TCP response observed") :
        device.cached ? QStringLiteral("Cached ARP hint") : device.historical ? QStringLiteral("Saved snapshot · not live") : device.gateway ? QStringLiteral("Route only · unconfirmed") : QStringLiteral("Awaiting observation");
    update();
}
void DeviceNode::paint(QPainter* p, const QStyleOptionGraphicsItem*, QWidget*) {
    const auto pal = QApplication::palette();
    const auto fg = pal.color(QPalette::Text);
    const auto accent = pal.color(QPalette::Highlight);
    const auto border = mark_ == RefreshMark::added ? (colorblind_mode()?status_color(StatusTone::warning,pal.color(QPalette::AlternateBase),fg):QColor(235, 191, 25)) :
        mark_ == RefreshMark::missing ? QColor(128, 128, 128) :
        isSelected() ? accent : pal.color(QPalette::Mid);
    p->setPen(QPen(border, mark_ != RefreshMark::normal ? 3 : isSelected() ? 2 : 1,
                   colorblind_mode()&&mark_==RefreshMark::missing?Qt::DashLine:Qt::SolidLine));
    p->setBrush(pal.color(QPalette::AlternateBase));
    p->drawRoundedRect(QRectF(0, 0, card_width, card_height), 9, 9);
    if (isSelected() && mark_ != RefreshMark::normal) {
        p->setPen(QPen(accent, 1)); p->setBrush(Qt::NoBrush);
        p->drawRoundedRect(QRectF(4, 4, card_width - 8, card_height - 8), 7, 7);
    }
    draw_device_icon(p, kind_, confirmed_ ? accent : fg);
    p->setPen(fg);
    auto font = p->font(); font.setBold(true); p->setFont(font);
    QFontMetrics bold(font);
    p->drawText(QRectF(57, 9, 145, 23), Qt::AlignVCenter | Qt::AlignLeft,
                bold.elidedText(ip_text(address_), Qt::ElideRight, 145));
    font.setBold(false); p->setFont(font);
    const QFontMetrics metrics(font);
    p->drawText(QRectF(57, 31, 145, 23), Qt::AlignVCenter | Qt::AlignLeft,
                metrics.elidedText(kind_text(kind_), Qt::ElideRight, 145));
    p->setPen(pal.color(QPalette::Mid)); p->drawLine(QPointF(12, 57), QPointF(card_width - 12, 57));
    p->setPen(fg);
    p->drawText(QRectF(12, 60, 188, 21), Qt::AlignVCenter | Qt::AlignLeft,
                metrics.elidedText(hostname_.isEmpty() ? QStringLiteral("Unknown hostname") : hostname_, Qt::ElideRight, 188));
    p->drawText(QRectF(12, 82, 188, 21), Qt::AlignVCenter | Qt::AlignLeft,
                metrics.elidedText(!manufacturer_.isEmpty() ? manufacturer_ : !mac_.isEmpty() ? mac_ : QStringLiteral("Unknown MAC / registrant"), Qt::ElideRight, 188));
    const auto state=colorblind_mode()&&mark_==RefreshMark::added?QStringLiteral("New: ")+state_:state_;
    p->drawText(QRectF(12, 104, 188, 21), Qt::AlignVCenter | Qt::AlignLeft,
                metrics.elidedText(state, Qt::ElideRight, 188));
    p->drawText(QRectF(12, 125, 188, 21), Qt::AlignVCenter | Qt::AlignLeft,
                metrics.elidedText(QStringLiteral("%1 open TCP ports observed").arg(open_ports_), Qt::ElideRight, 188));
}
Window::Window(bool temporary) : storage_(temporary) {
    apply_colorblind_mode(storage_.colorblind);
    system_style_ = QApplication::style()->objectName();
    setWindowTitle(QStringLiteral("KnetSentry"));
    // Keep the default client area constant relative to native platform DPI,
    // independently of the accessibility multiplier applied before QApplication.
    const int startup_scale=validated_ui_scale(qApp->property("ksStartupScale").toInt());
    const auto available = screen() ? screen()->availableGeometry().size() :
        QSize(window_logical_units(1920,startup_scale),window_logical_units(1080,startup_scale));
    const QSize startup_size(startup_window_extent(available.width(),1920,24,320,startup_scale),
                             startup_window_extent(available.height(),1080,64,240,startup_scale));
    auto* root = new QWidget(this);
    auto* layout = new QVBoxLayout(root);
    auto* heading_row = new QHBoxLayout;
    auto* title = new QLabel(QStringLiteral("Network Map:"), root);
    auto title_font = title->font(); title_font.setPointSize(std::max(10, title_font.pointSize()) + 6); title_font.setBold(true); title->setFont(title_font);
    title->setObjectName(QStringLiteral("networkMapTitle"));
    auto* description = new QLabel(QStringLiteral("IPv4 discovery · TCP responses, Linux ARP hints and optional hostnames · Traffic links show recent observed IPv4 communications, not physical topology"), root);
    description->setObjectName(QStringLiteral("networkMapDescription")); description->setWordWrap(true);
    scope_label_ = new QLabel(QStringLiteral("No network approved"), root);
    scope_label_->setObjectName(QStringLiteral("networkScopeLabel"));
    scope_label_->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    heading_row->addWidget(title, 0, Qt::AlignVCenter); heading_row->addWidget(description, 1);
    heading_row->addWidget(scope_label_, 0, Qt::AlignRight | Qt::AlignBottom);
    layout->addLayout(heading_row);
    auto* communication_button=new QPushButton(QStringLiteral("Observed communication graph..."),root);communication_button->setObjectName(QStringLiteral("communicationGraphButton"));heading_row->addWidget(communication_button);
    // Compact upper controls: discovery and capture on the left, aligned action groups on the right.
    auto* upper = new QGridLayout;
    upper->setObjectName(QStringLiteral("networkUpperControls"));
    upper->setColumnStretch(0, 3); upper->setColumnStretch(2, 1);
    auto* interface_panel = new QWidget(root);
    interface_panel->setObjectName(QStringLiteral("networkInterfaceActions"));
    interface_panel->setMaximumWidth(420);
    auto* controls = new QHBoxLayout(interface_panel); controls->setContentsMargins(0, 0, 0, 0);
    interfaces_ = new QComboBox(root);
    interfaces_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    interfaces_->setMinimumContentsLength(20);
    connect(interfaces_, &QComboBox::currentTextChanged, interfaces_, &QWidget::setToolTip);
    auto* reload = new QPushButton(QStringLiteral("Refresh interfaces"), root);
    scan_ = new QPushButton(QStringLiteral("Discover LAN"), root);
    stop_ = new QPushButton(QStringLiteral("Stop"), root);
    stop_->setEnabled(false);
    controls->addWidget(reload); controls->addWidget(scan_); controls->addWidget(stop_);
    upper->addWidget(interfaces_, 0, 0, 1, 2);
    upper->addWidget(interface_panel, 0, 2);
    auto* discovery_panel = new QWidget(root);
    discovery_panel->setObjectName(QStringLiteral("networkDiscoveryStatusPanel"));
    auto* discovery_controls = new QVBoxLayout(discovery_panel);
    discovery_controls->setContentsMargins(0, 8, 0, 0);
    upper->addWidget(discovery_panel, 1, 0, Qt::AlignTop);
    auto* capture_panel = new QWidget(root);
    capture_panel->setObjectName(QStringLiteral("networkCapturePanel"));
    auto* capture_layout = new QVBoxLayout(capture_panel);
    capture_layout->setContentsMargins(0, 8, 0, 0);
    upper->addWidget(capture_panel, 1, 1, Qt::AlignTop);
    auto* vendor_panel = new QWidget(root);
    vendor_panel->setObjectName(QStringLiteral("networkManufacturerPanel"));
    vendor_panel->setMaximumWidth(420);
    auto* vendor_layout = new QVBoxLayout(vendor_panel); vendor_layout->setContentsMargins(0, 8, 0, 0);
    upper->addWidget(vendor_panel, 1, 2, Qt::AlignTop);
    auto* dhcp_panel = new QWidget(root);
    dhcp_panel->setObjectName(QStringLiteral("networkDhcpPanel"));
    auto* dhcp_layout = new QVBoxLayout(dhcp_panel); dhcp_layout->setContentsMargins(0, 8, 0, 0);
    upper->addWidget(dhcp_panel, 1, 3, Qt::AlignTop);
    auto* options_panel = new QWidget(root);
    options_panel->setObjectName(QStringLiteral("networkDiscoveryOptions"));
    auto* options = new QHBoxLayout(options_panel);
    options->setContentsMargins(0, 0, 0, 0);
    upper->addWidget(options_panel, 0, 3);
    auto_scan_ = new QCheckBox(QStringLiteral("Repeat every"), root);
    auto_scan_->setChecked(storage_.repeat_discovery);
    auto* repeat_minutes = new QSpinBox(root); repeat_minutes->setObjectName(QStringLiteral("discoveryRepeatMinutes"));
    repeat_minutes->setRange(1,1440); repeat_minutes->setSuffix(QStringLiteral(" min")); repeat_minutes->setValue(storage_.discovery_minutes);
    repeat_minutes->setToolTip(QStringLiteral("Delay after a completed authorized sweep. Stop or a LAN change revokes discovery approval."));
    resolve_names_ = new QCheckBox(QStringLiteral("Resolve hostnames"), root);
    resolve_names_->setChecked(true);
    resolve_names_->setToolTip(QStringLiteral("Uses the system resolver (queries can leave the LAN), then direct and link-local multicast mDNS PTR and NetBIOS node status for unnamed addresses."));
    options->addWidget(auto_scan_); options->addWidget(repeat_minutes); options->addWidget(resolve_names_); options->addStretch();
    auto* traffic_controls = new QHBoxLayout;
    capture_start_ = new QPushButton(QStringLiteral("Start traffic capture"), root);
    capture_stop_ = new QPushButton(QStringLiteral("Stop capture"), root); capture_stop_->setEnabled(false);
    promiscuous_ = new QCheckBox(QStringLiteral("Promiscuous mode"), root);
    promiscuous_->setToolTip(QStringLiteral("Optional: observe additional frames delivered to this interface; not whole-LAN visibility."));
    traffic_controls->addWidget(capture_start_); traffic_controls->addWidget(capture_stop_);
    traffic_controls->addWidget(promiscuous_); traffic_controls->addStretch(); capture_layout->addLayout(traffic_controls);
    capture_idle_status_ = new QLabel(capture_panel);
    capture_idle_status_->setTextFormat(Qt::PlainText);
    capture_idle_status_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); capture_idle_status_->setWordWrap(true);
    capture_layout->addWidget(capture_idle_status_);
    capture_status_ = new QLabel(root);
    capture_status_->setObjectName(QStringLiteral("networkCaptureDetails"));
    capture_status_->setTextFormat(Qt::PlainText);
    capture_status_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred); capture_status_->setWordWrap(true);
    set_capture_status(StatusTone::notice, QStringLiteral("Capture stopped · no traffic measured"), false);
    capture_tick_.setInterval(100);
    connect(&capture_tick_, &QTimer::timeout, this, [this] { poll_capture(); });
    connect(capture_start_, &QPushButton::clicked, this, [this] { start_capture(); });
    connect(capture_stop_, &QPushButton::clicked, this, [this] { stop_capture(QStringLiteral("Capture stopped · links cleared")); });
    summary_ = new QLabel(root); summary_->setWordWrap(true); discovery_controls->addWidget(summary_);
    status_ = new QLabel(QStringLiteral("Choose your LAN and select Discover LAN. No network traffic is generated until you approve."), root); mark_status(status_,StatusTone::notice);
    status_->setWordWrap(true); discovery_controls->addWidget(status_);
    dhcp_import_ = new QPushButton(QStringLiteral("Import authorized DHCP leases…"), dhcp_panel);
    dhcp_import_->setObjectName(QStringLiteral("importDhcpLeases")); dhcp_layout->addWidget(dhcp_import_);
    auto* dhcp_actions = new QHBoxLayout;
    dhcp_view_ = new QPushButton(QStringLiteral("View leases…"), dhcp_panel);
    dhcp_clear_ = new QPushButton(QStringLiteral("Clear leases"), dhcp_panel);
    dhcp_actions->addWidget(dhcp_view_); dhcp_actions->addWidget(dhcp_clear_); dhcp_layout->addLayout(dhcp_actions);
    dhcp_status_ = new QLabel(QStringLiteral("No DHCP lease snapshot"), dhcp_panel); mark_status(dhcp_status_,StatusTone::notice); dhcp_status_->setWordWrap(true);
    auto dhcp_policy = dhcp_status_->sizePolicy(); dhcp_policy.setHorizontalPolicy(QSizePolicy::Ignored); dhcp_status_->setSizePolicy(dhcp_policy);
    dhcp_layout->addWidget(dhcp_status_);
    connect(dhcp_import_, &QPushButton::clicked, this, [this]{ import_dhcp(); });
    connect(dhcp_view_, &QPushButton::clicked, this, [this]{ show_dhcp(); });
    connect(dhcp_clear_, &QPushButton::clicked, this, [this]{ clear_dhcp(); });
    dhcp_tick_.setInterval(10000); connect(&dhcp_tick_, &QTimer::timeout, this, [this]{
        if (dhcp_lan_ && (!displayed_lan_ || *displayed_lan_ != *dhcp_lan_ || !still_available(*dhcp_lan_))) clear_dhcp();
        else refresh_dhcp();
    });
    auto* vendor_button = new QPushButton(QStringLiteral("Load manufacturer list…"), vendor_panel);
    vendor_status_ = new QLabel(QStringLiteral("No manufacturer list loaded"), vendor_panel); mark_status(vendor_status_,StatusTone::notice);
    vendor_button->setObjectName(QStringLiteral("loadManufacturerList"));
    vendor_status_->setWordWrap(true);
    auto vendor_policy = vendor_status_->sizePolicy(); vendor_policy.setHorizontalPolicy(QSizePolicy::Ignored); vendor_status_->setSizePolicy(vendor_policy);
    vendor_layout->addWidget(vendor_button); vendor_layout->addWidget(vendor_status_);
    connect(vendor_button, &QPushButton::clicked, this, [this] {
        const auto path = QFileDialog::getOpenFileName(this, QStringLiteral("Load local IEEE OUI text list"), {}, QStringLiteral("Text files (*.txt);;All files (*)"));
        if (!path.isEmpty()) load_manufacturers(path);
    });
    layout->addLayout(upper);
    layout->addWidget(capture_status_); // Detailed reports wrap across the full progress-bar width.
    progress_ = new QProgressBar(root); progress_->setRange(0, 1); progress_->setValue(0); layout->addWidget(progress_);
    auto* split = new QSplitter(root);
    split->setObjectName(QStringLiteral("networkMapSplitter"));
    split->setHandleWidth(9);
    // Theme-aware one-pixel divider with a comfortable, draggable handle.
    split->setStyleSheet(QStringLiteral("QSplitter::handle:horizontal { background: palette(mid); border-left: 4px solid palette(window); border-right: 4px solid palette(window); }"));
    auto* map_panel = new QWidget(split);
    auto* map_layout = new QVBoxLayout(map_panel); map_layout->setContentsMargins(0, 0, 8, 0);
    auto* map_toolbar = new QHBoxLayout;
    auto* legend = new QLabel(storage_.colorblind?QStringLiteral("Orange: new · Dashed grey: not confirmed"):QStringLiteral("Yellow: new · Grey: not confirmed"), map_panel);
    legend->setObjectName(QStringLiteral("networkMapLegend"));
    legend->setWordWrap(false);
    legend->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    legend->setToolTip(QStringLiteral("Grey does not prove a device is offline. Scroll with the wheel; Ctrl+wheel zooms. Right-click a card for device actions or blank map space to reset."));
    map_toolbar->addWidget(legend);
    map_toolbar->addWidget(new QLabel(QStringLiteral("·"), map_panel));
    gateway_status_ = new QLabel(QStringLiteral("Gateway: unknown"), map_panel); mark_status(gateway_status_,StatusTone::notice);
    gateway_status_->setObjectName(QStringLiteral("networkGatewayStatus"));
    gateway_status_->setWordWrap(false); gateway_status_->setMinimumWidth(0);
    gateway_status_->setToolTip(gateway_status_->text());
    auto gateway_policy = gateway_status_->sizePolicy(); gateway_policy.setHorizontalPolicy(QSizePolicy::Ignored); gateway_status_->setSizePolicy(gateway_policy);
    map_toolbar->addWidget(gateway_status_, 1);
    map_layout_ = new QComboBox(map_panel);
    map_layout_->addItem(QStringLiteral("IP order"));
    map_layout_->addItem(QStringLiteral("Gateway first"));
    map_layout_->setToolTip(QStringLiteral("Gateway first groups the configured route separately; it does not imply physical links or observed traffic."));
    map_toolbar->addWidget(map_layout_);
    auto* fit = new QPushButton(QStringLiteral("Fit map"), map_panel); map_toolbar->addWidget(fit); map_layout->addLayout(map_toolbar);
    scene_ = new QGraphicsScene(this); scene_->setSceneRect(0, 0, 710, 420);
    view_ = new MapView(scene_, map_panel); view_->reset_layout = [this] { layout_map(true); };
    view_->populate_device_menu = [this](QMenu& menu, Ip address) { device_menu(menu, address); };
    view_->setAccessibleName(QStringLiteral("Network device map")); view_->setFocusPolicy(Qt::StrongFocus);
    view_->setToolTip(QStringLiteral("Mouse wheel: scroll. Ctrl+mouse wheel: zoom. Right-click a device card for alias, service inspection and saved traffic; right-click blank space to reset."));
    map_layout->addWidget(view_, 1);
    connect(map_layout_, &QComboBox::currentIndexChanged, this, [this](int) { layout_map(true); });
    auto* right = new QWidget(split);
    auto* right_layout = new QVBoxLayout(right); right_layout->setContentsMargins(8, 0, 0, 0);
    right_layout->addWidget(new QLabel(QStringLiteral("Addresses"), right));
    list_ = new QListWidget(right); list_->setAccessibleName(QStringLiteral("Network addresses")); list_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding); right_layout->addWidget(list_, 1);
    right_layout->addWidget(new QLabel(QStringLiteral("Selected device"), right));
    inspector_ = new QPlainTextEdit(right); inspector_->setAccessibleName(QStringLiteral("Selected device information")); inspector_->setReadOnly(true); inspector_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding); right_layout->addWidget(inspector_, 1);
    split->addWidget(map_panel); split->addWidget(right); split->setStretchFactor(0, 3); split->setStretchFactor(1, 1);
    split->setSizes({1450, 420}); layout->addWidget(split, 1);
    auto* tabs = new QTabWidget(this);
    auto* dashboard = new QWidget(tabs); auto* dash = new QVBoxLayout(dashboard);
    auto* workspace_bar=new QWidget(dashboard);
    auto* workspace_controls=new QGridLayout(workspace_bar);
    auto* profile_label=new QLabel(QStringLiteral("Workspace"),workspace_bar);
    auto* profile=new QComboBox(workspace_bar);profile->setObjectName(QStringLiteral("workspaceProfile"));
    profile->addItems({QStringLiteral("Dashboard"),QStringLiteral("Investigation"),QStringLiteral("Wallboard-ready")});
    profile_label->setBuddy(profile);profile->setAccessibleName(QStringLiteral("Workspace profile"));
    workspace_controls->addWidget(profile_label,0,0);workspace_controls->addWidget(profile,0,1);
    auto* overview_toggle=new QCheckBox(QStringLiteral("SOC overview"),workspace_bar);overview_toggle->setObjectName(QStringLiteral("workspaceOverview"));
    auto* details_toggle=new QCheckBox(QStringLiteral("Operational details and investigation"),workspace_bar);details_toggle->setObjectName(QStringLiteral("workspaceDetails"));
    workspace_controls->addWidget(overview_toggle,1,0,1,2);workspace_controls->addWidget(details_toggle,1,2,1,2);
    auto* wallboard_open=new QPushButton(QStringLiteral("Open aggregate wallboard"),workspace_bar);workspace_controls->addWidget(wallboard_open,0,2);
    auto* workspace_reset=new QPushButton(QStringLiteral("Reset layout"),workspace_bar);workspace_reset->setObjectName(QStringLiteral("workspaceReset"));workspace_controls->addWidget(workspace_reset,0,3);workspace_controls->setColumnStretch(4,1);
    dash->addWidget(workspace_bar);
    auto* workspace_status=new QLabel(dashboard);workspace_status->setWordWrap(true);dash->addWidget(workspace_status);
    soc_panel_=new dashboard::Panel(dashboard);dash->addWidget(soc_panel_);
    auto* operational=new QWidget(dashboard);operational->setObjectName(QStringLiteral("workspaceOperationalPanel"));
    auto* operational_layout=new QVBoxLayout(operational);operational_layout->setContentsMargins(0,0,0,0);dash->addWidget(operational);
    const auto layout_apply=[this,profile,overview_toggle,details_toggle,operational,workspace_status,workspace_bar]{
        const QSignalBlocker p(profile),o(overview_toggle),d(details_toggle);
        const auto& selected=storage_.workspace_layout;
        profile->setCurrentIndex(static_cast<int>(selected.profile));overview_toggle->setChecked(selected.overview);details_toggle->setChecked(selected.details);
        const bool simple=simple_mode();
        workspace_bar->setVisible(!simple);
        soc_panel_->setVisible(!simple&&selected.overview);operational->setVisible(!simple&&selected.details);
        status_message(workspace_status,!storage_.settings_status.isEmpty()?StatusTone::error:StatusTone::neutral,!storage_.settings_status.isEmpty()?storage_.settings_status:
            !selected.overview&&!selected.details?QStringLiteral("Both panels hidden. Re-enable either above or reset layout."):
            selected.profile==workspace::Profile::wallboard?QStringLiteral("Dashboard may contain private details. Open aggregate wallboard for redacted display."):QString{});
        workspace_status->setVisible(!simple&&!workspace_status->text().isEmpty());
        if(simple_dashboard_)simple_dashboard_->setVisible(simple);
    };
    connect(profile,&QComboBox::currentIndexChanged,this,[this,layout_apply](int index){
        if(index<0)return;
        storage_.workspace_layout=workspace::preset(workspace::profile(index));storage_.persist();layout_apply();refresh_soc();
    });
    connect(overview_toggle,&QCheckBox::toggled,this,[this,layout_apply](bool checked){
        storage_.workspace_layout.overview=checked;storage_.persist();layout_apply();refresh_soc();
    });
    connect(details_toggle,&QCheckBox::toggled,this,[this,layout_apply](bool checked){
        storage_.workspace_layout.details=checked;storage_.persist();layout_apply();
    });
    connect(workspace_reset,&QPushButton::clicked,this,[this,layout_apply]{
        storage_.workspace_layout={};storage_.persist();layout_apply();refresh_soc();
    });
    connect(wallboard_open,&QPushButton::clicked,this,[this]{show_soc_wallboard();});
    layout_apply();
    soc_panel_->navigate=[tabs](int index){tabs->setCurrentIndex(index);};
    soc_panel_->inspect_rules=[this,tabs](int source){tabs->setCurrentIndex(4);alerts_page_->dashboard_review(source);};
    soc_panel_->wallboard=[this]{show_soc_wallboard();};
    soc_panel_->refresh=[this]{refresh_soc(true);};
    auto* heading=new QLabel(QStringLiteral("Detailed operational status and investigation"),dashboard);operational_layout->addWidget(heading);
    for (auto** label : {&dashboard_summary_, &dashboard_discovery_, &dashboard_capture_, &dashboard_storage_}) { *label = new QLabel(dashboard); (*label)->setTextFormat(Qt::PlainText); (*label)->setWordWrap(true); (*label)->setTextInteractionFlags(Qt::TextSelectableByMouse); operational_layout->addWidget(*label); }
    auto* go = new QPushButton(QStringLiteral("Open Network"), dashboard); operational_layout->addWidget(go);
    auto* sessions = new QPushButton(QStringLiteral("View recent capture sessions…"),dashboard); sessions->setObjectName(QStringLiteral("captureSessionsButton")); operational_layout->addWidget(sessions);
    connect(sessions,&QPushButton::clicked,this,[this] {
        QString error; const auto rows=storage_.capture_sessions(error);
        QDialog dialog(this); dialog.setWindowTitle(QStringLiteral("Saved capture-session provenance"));
        auto* layout=new QVBoxLayout(&dialog);
        auto* description=new QLabel(QStringLiteral("Last 20 saved session checkpoints, not live status. An active checkpoint may indicate an interrupted session. Coverage is unverified; missing records do not prove no activity."),&dialog);
        description->setWordWrap(true); layout->addWidget(description);
        auto* view=new QPlainTextEdit(&dialog); view->setReadOnly(true); layout->addWidget(view);
        QStringList reports;
        for (const auto& row:rows) reports.append(QString::fromUtf8(row.data.data(),static_cast<qsizetype>(row.data.size())));
        view->setPlainText(!error.isEmpty()?error:reports.isEmpty()?QStringLiteral("No saved sessions."):reports.join(QStringLiteral("\n\n")));
        auto* normalize=new QPushButton(QStringLiteral("Preview normalized capture checkpoint..."),&dialog);layout->addWidget(normalize);
        connect(normalize,&QPushButton::clicked,&dialog,[&]{
            QStringList choices;std::vector<events::Event> candidates;
            for(const auto& row:rows){
                QJsonParseError parse_error;const auto doc=QJsonDocument::fromJson(QByteArray::fromStdString(row.data),&parse_error);if(parse_error.error!=QJsonParseError::NoError||!doc.isObject())continue;
                const auto obj=doc.object();const auto session=obj.value(QStringLiteral("session_id")).toString();const auto at=QDateTime::fromString(obj.value(QStringLiteral("checkpoint_utc")).toString(),Qt::ISODateWithMs);if(!at.isValid())continue;
                const auto count=[&](const char* key)->std::optional<std::uint64_t>{bool ok=false;const auto n=obj.value(QString::fromLatin1(key)).toString().toULongLong(&ok);if(ok)return n;return {};};
                const auto gap=obj.value(QStringLiteral("provenance_gap"));if(!gap.isBool())continue;
                auto event=events::checkpoint(session.toStdString(),at.toMSecsSinceEpoch(),{obj.value(QStringLiteral("state")).toString().toStdString(),count("detection_accepted"),count("kernel_drops"),gap.toBool()});
                if(event){choices.append(session+QStringLiteral(" · ")+at.toString(Qt::ISODateWithMs));candidates.push_back(std::move(*event));}
            }
            if(candidates.empty()){show_normalized(&dialog,{});return;}bool accepted=false;const auto choice=QInputDialog::getItem(&dialog,QStringLiteral("Select saved checkpoint"),QStringLiteral("Session checkpoint:"),choices,0,false,&accepted);const auto index=choices.indexOf(choice);if(accepted&&index>=0)show_normalized(&dialog,candidates[static_cast<std::size_t>(index)]);
        });
        auto* close=new QDialogButtonBox(QDialogButtonBox::Close,&dialog); layout->addWidget(close);
        connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject); dialog.resize(760,520); dialog.exec();
    });
    auto* findings_status = new QLabel(QStringLiteral("Saved traffic findings: not analyzed yet"), dashboard); findings_status->setTextFormat(Qt::PlainText); findings_status->setWordWrap(true); operational_layout->addWidget(findings_status);
    auto* go_alerts = new QPushButton(QStringLiteral("Open Alerts"), dashboard); operational_layout->addWidget(go_alerts);
    dashboard_audit_=new QLabel(dashboard);dashboard_audit_->setTextFormat(Qt::PlainText);dashboard_audit_->setWordWrap(true);operational_layout->addWidget(dashboard_audit_);
    auto* audit_button=new QPushButton(QStringLiteral("View operational journal and evidence integrity..."),dashboard);audit_button->setObjectName(QStringLiteral("operationalAuditButton"));operational_layout->addWidget(audit_button);
    connect(audit_button,&QPushButton::clicked,this,[this]{show_operational_audit(this,storage_);});
    auto* asset_consent=new QCheckBox(QStringLiteral("Retain scoped asset observations on newly approved activity (local disk)"),dashboard);
    asset_consent->setObjectName(QStringLiteral("assetHistoryConsent"));asset_consent->setEnabled(!temporary);operational_layout->addWidget(asset_consent);
    asset_status_=new QLabel(dashboard);asset_status_->setTextFormat(Qt::PlainText);asset_status_->setWordWrap(true);operational_layout->addWidget(asset_status_);
    auto* asset_button=new QPushButton(QStringLiteral("View scoped asset history and relationships..."),dashboard);asset_button->setObjectName(QStringLiteral("assetHistoryButton"));operational_layout->addWidget(asset_button);
    connect(asset_button,&QPushButton::clicked,this,[this]{show_asset_history(this,storage_);});
    auto* log_button=new QPushButton(QStringLiteral("Import and review authorized local logs..."),dashboard);
    log_button->setObjectName(QStringLiteral("localLogButton"));operational_layout->addWidget(log_button);
    connect(log_button,&QPushButton::clicked,this,[this]{show_local_logs(this,storage_);});
    connect(communication_button,&QPushButton::clicked,this,[this,tabs]{show_communication_graph(this,storage_,*traffic_page_,*alerts_page_,[this,tabs](const QString& path,Address address,std::int64_t id,unsigned vlan){tabs->setCurrentIndex(2);traffic_page_->select_evidence(path,address,id,vlan);});});
    connect(asset_consent,&QCheckBox::toggled,this,[this](bool enabled){storage_.asset_history_requested=enabled;if(!enabled){asset_discovery_=asset_capture_=false;if(!asset_pending_.empty())storage_.asset_gap();asset_pending_.clear();asset_seen_.clear();}update_dashboard();});
    // Simple-mode front door: plain-language task cards. Hidden in Advanced mode.
    simple_dashboard_=new QWidget(dashboard);
    simple_dashboard_->setObjectName(QStringLiteral("simpleDashboard"));
    auto* simple_layout=new QVBoxLayout(simple_dashboard_);
    auto* simple_heading=new QLabel(QStringLiteral("What would you like to do?"),simple_dashboard_);
    auto simple_font=simple_heading->font();simple_font.setPointSize(simple_font.pointSize()+4);simple_font.setBold(true);simple_heading->setFont(simple_font);
    simple_layout->addWidget(simple_heading);
    simple_now_=new QLabel(simple_dashboard_);
    simple_now_->setObjectName(QStringLiteral("simpleNowStatus"));
    simple_now_->setTextFormat(Qt::PlainText);simple_now_->setWordWrap(true);
    simple_layout->addWidget(simple_now_);
    auto* cards_grid=new QGridLayout;
    auto* simple_dash=simple_dashboard_;
    const auto make_card=[simple_dash,cards_grid](int row,int col,const QString& title,const QString& button_text,QLabel** status_out){
        auto* card=new QGroupBox(title,simple_dash);
        auto* card_layout=new QVBoxLayout(card);
        auto* status=new QLabel(card);status->setTextFormat(Qt::PlainText);status->setWordWrap(true);
        status->setObjectName(QStringLiteral("simpleCardStatus%1").arg(row*2+col));
        card_layout->addWidget(status);
        auto* button=new QPushButton(button_text,card);
        card_layout->addWidget(button);
        cards_grid->addWidget(card,row,col);
        *status_out=status;
        return button;
    };
    auto* devices_button=make_card(0,0,QStringLiteral("See my devices"),QStringLiteral("Open Network"),&simple_devices_status_);
    auto* problems_button=make_card(0,1,QStringLiteral("Check for problems"),QStringLiteral("Open Alerts"),&simple_problems_status_);
    auto* investigate_button=make_card(1,0,QStringLiteral("Investigate something"),QStringLiteral("Open Events"),&simple_investigate_status_);
    auto* storage_button=make_card(1,1,QStringLiteral("See what's stored"),QStringLiteral("Open Reports"),&simple_storage_status_);
    for(const auto& entry:{std::pair{devices_button,1},std::pair{problems_button,4},std::pair{investigate_button,3},std::pair{storage_button,7}})
        connect(entry.first,&QPushButton::clicked,this,[tabs,index=entry.second]{tabs->setCurrentIndex(index);});
    simple_layout->addLayout(cards_grid);
    simple_layout->addStretch();
    dash->addWidget(simple_dashboard_);
    layout_apply(); // Set initial mode-dependent visibility now that simple_dashboard_ exists
    dash->addStretch();
    auto* dash_scroll=new QScrollArea(tabs);dash_scroll->setWidgetResizable(true);dash_scroll->setWidget(dashboard);dash_scroll->setFocusPolicy(Qt::StrongFocus);
    tabs->addTab(dash_scroll, QStringLiteral("Dashboard")); tabs->addTab(scrollable_page(root,tabs), QStringLiteral("Network"));
    auto* scroll = new QScrollArea(tabs); scroll->setWidgetResizable(true);
    auto* settings_page = new QWidget(scroll);
    auto* settings_layout = new QVBoxLayout(settings_page);
    auto* policy=new QLabel(QStringLiteral("Portable configuration schema v1. Capture, discovery, live metadata and history require session approval; prior explicitly approved NVD schedules may resume. Linux: ordinary host, authorized external receiver or validated existing two-port inline bridge. Windows/macOS: ordinary-host capture candidates; native desktop qualification pending. No automatic bridge, firewall or route changes. Coverage is never inferred from platform support."),settings_page);
    policy->setTextFormat(Qt::PlainText);policy->setWordWrap(true);policy->setObjectName(QStringLiteral("portablePolicySummary"));settings_layout->addWidget(policy);
    auto* accessibility = new QGroupBox(QStringLiteral("Accessibility"), settings_page);
    auto* accessibility_layout = new QVBoxLayout(accessibility);
    auto* appearance = new QHBoxLayout; accessibility_layout->addLayout(appearance);
    auto* theme_label = new QLabel(QStringLiteral("Theme"), accessibility);
    theme_selector_ = new QComboBox(accessibility);
    theme_selector_->setObjectName(QStringLiteral("themeSelector"));
    theme_selector_->addItems({QStringLiteral("System Default"), QStringLiteral("Light"), QStringLiteral("Dark")});
    theme_selector_->setCurrentIndex(static_cast<int>(storage_.theme));
    theme_label->setBuddy(theme_selector_);
    appearance->addWidget(theme_label); appearance->addWidget(theme_selector_);
    auto* scale_label=new QLabel(QStringLiteral("UI scale (restart required)"),accessibility);
    auto* scale_selector=new QComboBox(accessibility);scale_selector->setObjectName(QStringLiteral("uiScaleSelector"));
    for(int percent:{100,125,150})scale_selector->addItem(QString::number(percent)+QLatin1Char('%'),percent);
    scale_selector->setCurrentIndex(scale_selector->findData(storage_.ui_scale));scale_label->setBuddy(scale_selector);
    scale_selector->setAccessibleName(QStringLiteral("UI scale"));
    scale_selector->setToolTip(QStringLiteral("Scale interface contents after restart without enlarging or shrinking the default main window."));
    appearance->addWidget(scale_label);appearance->addWidget(scale_selector);
    auto* colorblind=new QCheckBox(QStringLiteral("Colorblind mode"),accessibility);colorblind->setObjectName(QStringLiteral("colorblindMode"));colorblind->setChecked(storage_.colorblind);
    appearance->addWidget(colorblind);appearance->addStretch();
    auto* scale_status=new QLabel(accessibility);scale_status->setObjectName(QStringLiteral("uiScaleStatus"));scale_status->setWordWrap(true);
    const auto show_scale=[this,scale_status,startup_scale]{
        status_message(scale_status,!storage_.settings_status.isEmpty()?StatusTone::error:storage_.ui_scale!=startup_scale?StatusTone::notice:StatusTone::neutral,
            !storage_.settings_status.isEmpty()?storage_.settings_status:QStringLiteral("Active UI scale: %1% · Saved preference: %2%.").arg(startup_scale).arg(storage_.ui_scale)+
            (storage_.ui_scale!=startup_scale?QStringLiteral(" Close and reopen KnetSentry to apply the change."):QString{}));
    };
    accessibility_layout->addWidget(scale_status);show_scale();
    connect(scale_selector,&QComboBox::currentIndexChanged,this,[this,scale_selector,show_scale](int index){
        if(index<0)return;
        storage_.ui_scale=scale_selector->itemData(index).toInt();storage_.persist();show_scale();update_dashboard();
    });
    connect(colorblind,&QCheckBox::toggled,this,[this,legend,show_scale](bool checked){
        storage_.colorblind=checked;apply_colorblind_mode(checked);
        legend->setText(checked?QStringLiteral("Orange: new · Dashed grey: not confirmed"):QStringLiteral("Yellow: new · Grey: not confirmed"));
        refresh_map_palette();storage_.persist();show_scale();update_dashboard();
    });
    for(const auto& entry:{std::pair{StatusTone::success,QStringLiteral("Success")},std::pair{StatusTone::notice,QStringLiteral("Notification")},std::pair{StatusTone::warning,QStringLiteral("Warning")},std::pair{StatusTone::error,QStringLiteral("Error")}}) {
        auto* example=new QLabel(accessibility);example->setProperty("ksStatusLegend",true);status_message(example,entry.first,entry.second);appearance->addWidget(example);
    }
    auto* guide=new QGroupBox(QStringLiteral("Keyboard navigation and keybindings"),accessibility);
    guide->setObjectName(QStringLiteral("keyboardGuide"));auto* keys=new QGridLayout(guide);
    const std::pair<const char*,const char*> bindings[]={
        {"Ctrl+1 / 2 / 3 / 4 / 5 / 6 / 7 / 8 / 9","Dashboard / Network / Traffic / Events / Alerts / Intelligence / Playbooks / Reports / Settings"},
        {"Ctrl+Shift+1 / 2 / 3 / 4","CVE / CPE / Match Criteria / MITRE ATT&CK"},
        {"F6 / Shift+F6","Focus current page controls / main tab navigation"},
        {"Tab / Shift+Tab","Next / previous control; focus can also enter dialogs and detail panes"},
        {"Arrows / Page Up / Page Down","Navigate lists, tables, tabs and scrollable content; Home / End where supported"},
        {"Space / Enter","Toggle or activate focused controls; Enter opens device actions in Addresses or submits supported fields"},
        {"Shift+F10 / Menu","Open copy menu on focused table cell or device actions on selected address / map"},
        {"Ctrl++ / Ctrl+= / Ctrl+- / Ctrl+0","Network map zoom in / zoom in / zoom out / reset (map or Addresses focused)"},
        {"Ctrl+Shift+F","Fit Network map (map or Addresses focused)"},
        {"Shift+Arrow / Alt+Left or Right","Move selected device card (map focused) / resize map and sidebar (map or Addresses focused)"},
        {"Ctrl+C / Ctrl+V / Ctrl+A","Standard text copy / paste / select all in editable or selectable text"},
        {"Esc","Dismiss menus or cancel/close dialogs; no implicit network approval"}
    };
    int row=0;for(const auto& entry:bindings){
        auto* key=new QLabel(QString::fromLatin1(entry.first),guide);key->setTextFormat(Qt::PlainText);
        auto* explanation=new QLabel(QString::fromUtf8(entry.second),guide);explanation->setTextFormat(Qt::PlainText);explanation->setWordWrap(true);
        keys->addWidget(key,row,0);keys->addWidget(explanation,row++,1);
    }
    keys->setColumnStretch(1,1);accessibility_layout->addWidget(guide);
    settings_layout->addWidget(accessibility);
    auto* response_group=new QGroupBox(QStringLiteral("Response actions"),settings_page);
    auto* response_layout=new QVBoxLayout(response_group);
    auto* response_note=new QLabel(QStringLiteral("The response-action framework is disabled by default. When enabled, actions remain limited to local, evidence-preserving operations on capture segments already associated with an incident, and every execution requires its own explicit approval. No action performs automated containment, changes configuration, or acts against monitored endpoints. Every request outcome is recorded in the incident response log."),settings_page);
    response_note->setWordWrap(true);response_note->setTextFormat(Qt::PlainText);response_layout->addWidget(response_note);
    auto* response_toggle=new QCheckBox(QStringLiteral("Enable response-action framework"),settings_page);
    response_toggle->setObjectName(QStringLiteral("responseActionsToggle"));
    response_toggle->setChecked(storage_.response_actions_enabled);
    response_layout->addWidget(response_toggle);
    connect(response_toggle,&QCheckBox::toggled,this,[this,response_toggle](bool checked){
        if(checked==storage_.response_actions_enabled)return;
        if(checked){
            if(QMessageBox::question(this,QStringLiteral("Enable response actions"),QStringLiteral("Enable the response-action framework? Actions remain limited to local, evidence-preserving operations on incident-associated segments, and every execution still requires its own explicit approval. No automated containment or endpoint actions are possible."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes){response_toggle->setChecked(false);return;}
        }
        storage_.response_actions_enabled=checked;
        storage_.persist();
        if(storage_.settings_status.isEmpty())storage_.audit_event(audit::Kind::settings_changed);
        if(playbooks_page_)playbooks_page_->refresh();
    });
    settings_layout->addWidget(response_group);
    settings_layout->addWidget(storage_panel(storage_, settings_page, [this] { if(storage_.settings_status.isEmpty())storage_.audit_event(audit::Kind::settings_changed); storage_.flush(); if (traffic_page_) traffic_page_->locations_changed(); if (alerts_page_) alerts_page_->invalidate(); update_dashboard(); }));
    scroll->setWidget(settings_page);
    connect(theme_selector_, &QComboBox::currentIndexChanged, this, [this](int index) {
        if (index < 0 || index > 2) return;
        storage_.theme = static_cast<Theme>(index); apply_theme(); storage_.persist(); update_dashboard();
    });
    tabs->addTab(scroll, QStringLiteral("Settings"));
    traffic_page_ = new TrafficPage(storage_, temporary, tabs);
    tabs->insertTab(2, scrollable_page(traffic_page_,tabs), QStringLiteral("Traffic"));
    alerts_page_ = new AlertsPage(storage_, tabs);
    events_page_ = new EventsPage(storage_, *traffic_page_, *alerts_page_, tabs, [this,tabs](const QString& path,Address address,std::int64_t id,unsigned vlan){tabs->setCurrentIndex(2);traffic_page_->select_evidence(path,address,id,vlan);});
    tabs->insertTab(3, scrollable_page(events_page_,tabs), QStringLiteral("Events"));
    tabs->insertTab(4, scrollable_page(alerts_page_,tabs), QStringLiteral("Alerts"));
    auto* intel = new QTabWidget(tabs);
    auto* cve = new CvePage(storage_.intelligence_path(), intel,CvePage::Catalog::cve,{},temporary?QString{}:storage_.settings_path());
    intel->addTab(cve, QStringLiteral("CVE"));
    open_cve_ = [this,tabs,intel,cve](const QString& id) { tabs->setCurrentIndex(5); intel->setCurrentWidget(cve); if(!cve->show_cve(id)) status_box(this,StatusTone::warning,QStringLiteral("Local CVE research"),QStringLiteral("Catalog busy or unavailable. Search locally for %1 when available.").arg(id)); };
    auto* attack = new AttackPage(storage_.attack_path(), intel);
    intel->addTab(attack, QStringLiteral("MITRE ATT&&CK")); // Escape Qt tab mnemonics.
    auto* cpe=new CvePage(storage_.cpe_path(),intel,CvePage::Catalog::cpe,{},temporary?QString{}:storage_.settings_path());
    auto* match=new CvePage(storage_.match_path(),intel,CvePage::Catalog::match,storage_.cpe_path());
    intel->insertTab(1,cpe,QStringLiteral("CPE"));intel->insertTab(2,match,QStringLiteral("Match Criteria"));
    const auto catalog_audit=[this](audit::Kind kind,std::int64_t detail){storage_.audit_event(kind,detail);};
    const auto catalog_receipt=[this](const audit::Receipt& receipt){storage_.audit_import(receipt);};
    for(auto* page:{cve,cpe,match}){page->operational_event=catalog_audit;page->import_receipt=catalog_receipt;}
    attack->operational_event=catalog_audit;attack->import_receipt=catalog_receipt;
    tabs->insertTab(5, scrollable_page(intel,tabs), QStringLiteral("Intelligence"));
    playbooks_page_ = new PlaybooksPage(storage_, tabs);
    tabs->insertTab(6, scrollable_page(playbooks_page_,tabs), QStringLiteral("Playbooks"));
    reports_page_ = new ReportsPage(storage_, tabs);
    reports_page_->index_path=[this]{return traffic_page_->dashboard_index_path();};
    reports_page_->session_rules=[this]{return storage_.imported_rules.size();};
    tabs->insertTab(7, scrollable_page(reports_page_,tabs), QStringLiteral("Reports"));
    reports_page_->refresh();
    alerts_page_->inspect_attack = [tabs, intel, attack](const QString& id) { tabs->setCurrentIndex(5); intel->setCurrentWidget(attack); attack->show_technique(id); };
    alerts_page_->summary = [findings_status](const QString& text,StatusTone tone) { status_message(findings_status,tone,QStringLiteral("Saved traffic findings (last analysis): ") + text); };
    alerts_page_->inspect = [this, tabs](const QString& path, Address address, std::int64_t id, unsigned vlan) { tabs->setCurrentIndex(2); traffic_page_->select_evidence(path, address, id, vlan); };
    traffic_page_->index_changed = [this, tabs] { if (alerts_page_ && (capture_.active() || tabs->currentIndex() == 4 || tabs->currentIndex() == 0)) alerts_page_->refresh(); else if (alerts_page_) alerts_page_->invalidate(); };
    connect(go_alerts, &QPushButton::clicked, this, [tabs] { tabs->setCurrentIndex(4); });
    connect(tabs, &QTabWidget::currentChanged, this, [this, tabs](int) { if (alerts_page_ && (tabs->currentIndex() == 4 || tabs->currentIndex() == 0)) alerts_page_->refresh(); if (events_page_ && tabs->currentIndex() == 3) events_page_->apply_share(); if (playbooks_page_ && tabs->currentIndex() == 6) playbooks_page_->refresh(); if (reports_page_ && tabs->currentIndex() == 7) reports_page_->refresh(); });
    open_saved_traffic_ = [this, tabs](Ip address) { tabs->setCurrentIndex(2); traffic_page_->select_address(address); };
    storage_.completed_capture = [this](const QString& path) { save_capture_segment(path); traffic_page_->schedule(path); };
    setCentralWidget(tabs);
    // Global UI mode toggle in the status bar, permanently visible on every page.
    // Added BEFORE NoticeCenter so it is the leftmost permanent widget;
    // Notifications (added by NoticeCenter) stays rightmost.
    mode_button_=new QPushButton(statusBar());
    mode_button_->setObjectName(QStringLiteral("uiModeToggleButton"));
    mode_button_->setAccessibleName(QStringLiteral("Interface mode toggle"));
    statusBar()->addPermanentWidget(mode_button_);
    connect(mode_button_,&QPushButton::clicked,this,[this,layout_apply]{
        storage_.ui_mode=storage_.ui_mode==UiMode::simple?UiMode::advanced:UiMode::simple;
        storage_.persist();
        if(storage_.settings_status.isEmpty())storage_.audit_event(audit::Kind::settings_changed);
        update_mode_button();
        layout_apply();
        update_dashboard();
        refresh_soc(true);
    });
    update_mode_button();
    notice_center_=new NoticeCenter(this,storage_,temporary);
    storage_.notice=[this](notices::Kind kind,std::int64_t count){notice_center_->publish(kind,count);};
    tabs->setAccessibleName(QStringLiteral("Main navigation"));intel->setAccessibleName(QStringLiteral("Intelligence catalogs"));
    interfaces_->setAccessibleName(QStringLiteral("Network interface"));repeat_minutes->setAccessibleName(QStringLiteral("Discovery repeat interval in minutes"));
    map_layout_->setAccessibleName(QStringLiteral("Network map arrangement"));
    name_input_fields(this);
    for(int i=0;i<9;++i)keyboard_shortcut(this,QKeySequence(QStringLiteral("Ctrl+%1").arg(i+1)),Qt::WindowShortcut,[tabs,i]{tabs->setCurrentIndex(i);tabs->tabBar()->setFocus(Qt::ShortcutFocusReason);});
    for(int i=0;i<4;++i)keyboard_shortcut(this,QKeySequence(QStringLiteral("Ctrl+Shift+%1").arg(i+1)),Qt::WindowShortcut,[tabs,intel,i]{tabs->setCurrentIndex(5);intel->setCurrentIndex(i);intel->tabBar()->setFocus(Qt::ShortcutFocusReason);});
    keyboard_shortcut(this,QKeySequence(QStringLiteral("F6")),Qt::WindowShortcut,[tabs,intel]{
        auto* page=tabs->currentIndex()==5?intel->currentWidget():tabs->currentWidget();
        if(!page)return;
        for(auto* child:page->findChildren<QWidget*>())if(child->isEnabled()&&child->isVisibleTo(page)&&!qobject_cast<QScrollArea*>(child)&&!qobject_cast<QScrollBar*>(child)&&(child->focusPolicy()&Qt::TabFocus)){
            child->setFocus(Qt::ShortcutFocusReason);return;
        }
    });
    keyboard_shortcut(this,QKeySequence(QStringLiteral("Shift+F6")),Qt::WindowShortcut,[tabs]{tabs->tabBar()->setFocus(Qt::ShortcutFocusReason);});
    const auto menu_for_selection=[this](const QPoint& global){
        if(!selected_||!devices_.contains(*selected_))return;
        QMenu menu(this);device_menu(menu,*selected_);if(!menu.isEmpty())menu.exec(global);
    };
    keyboard_context_menu(list_,[this,menu_for_selection](const QPoint& pos){menu_for_selection(list_->viewport()->mapToGlobal(pos));},true);
    for(const auto& binding:{QStringLiteral("Shift+F10"),QStringLiteral("Menu")})keyboard_shortcut(view_,QKeySequence(binding),Qt::WidgetWithChildrenShortcut,[this,menu_for_selection]{
        if(selected_&&nodes_.contains(*selected_))view_->ensureVisible(nodes_.at(*selected_));
        menu_for_selection(view_->viewport()->mapToGlobal(view_->viewport()->rect().center()));
    });
    for(auto* widget:{static_cast<QWidget*>(view_),static_cast<QWidget*>(list_)}){
        const auto zoom=[this](qreal factor){const auto next=view_->transform().m11()*factor;if(next>=0.15&&next<=3.0)view_->scale(factor,factor);};
        for(const auto& binding:{QStringLiteral("Ctrl++"),QStringLiteral("Ctrl+=")})keyboard_shortcut(widget,QKeySequence(binding),Qt::WidgetWithChildrenShortcut,[zoom]{zoom(1.15);});
        keyboard_shortcut(widget,QKeySequence(QStringLiteral("Ctrl+-")),Qt::WidgetWithChildrenShortcut,[zoom]{zoom(1.0/1.15);});
        keyboard_shortcut(widget,QKeySequence(QStringLiteral("Ctrl+0")),Qt::WidgetWithChildrenShortcut,[this]{layout_map(true);});
        keyboard_shortcut(widget,QKeySequence(QStringLiteral("Ctrl+Shift+F")),Qt::WidgetWithChildrenShortcut,[fit]{fit->click();});
        const auto adjust=[split](int delta){auto sizes=split->sizes();if(sizes.size()!=2)return;
            const auto total=sizes[0]+sizes[1];if(total<200)return;
            sizes[0]=std::clamp(sizes[0]+delta,100,total-100);sizes[1]=total-sizes[0];split->setSizes(sizes);};
        keyboard_shortcut(widget,QKeySequence(QStringLiteral("Alt+Left")),Qt::WidgetWithChildrenShortcut,[adjust]{adjust(-40);});
        keyboard_shortcut(widget,QKeySequence(QStringLiteral("Alt+Right")),Qt::WidgetWithChildrenShortcut,[adjust]{adjust(40);});
    }
    for(const auto& entry:{std::pair{QStringLiteral("Shift+Left"),QPointF(-16,0)},std::pair{QStringLiteral("Shift+Right"),QPointF(16,0)},
                          std::pair{QStringLiteral("Shift+Up"),QPointF(0,-16)},std::pair{QStringLiteral("Shift+Down"),QPointF(0,16)}}){
        keyboard_shortcut(view_,QKeySequence(entry.first),Qt::WidgetWithChildrenShortcut,[this,delta=entry.second]{
            if(!selected_||!nodes_.contains(*selected_))return;
            auto* node=nodes_.at(*selected_);node->setPos(node->pos()+delta);
            scene_->setSceneRect(scene_->sceneRect().united(node->sceneBoundingRect().adjusted(-12,-12,12,12)));view_->ensureVisible(node);
        });
    }
    connect(go, &QPushButton::clicked, tabs, [tabs] { tabs->setCurrentIndex(1); });
    save_tick_.setInterval(60000); connect(&save_tick_, &QTimer::timeout, this, [this] { flush_assets(); save_inventory(); storage_.maintain(); update_dashboard(); });
    if (!temporary) {
        storage_.audit_event(audit::Kind::launch);
        save_tick_.start();
        audit_tick_.setInterval(500);
        connect(&audit_tick_,&QTimer::timeout,this,[this]{storage_.poll_evidence();dashboard_audit_->setText(storage_.audit_status());});
        audit_tick_.start();
    }
    connect(reload, &QPushButton::clicked, this, [this] {
        reload_lans();
        if (displayed_lan_) {
            const auto it = std::find(lans_.begin(), lans_.end(), *displayed_lan_);
            if (it != lans_.end()) {
                const QSignalBlocker blocker(interfaces_);
                interfaces_->setCurrentIndex(static_cast<int>(std::distance(lans_.begin(), it)));
                interfaces_->setToolTip(interfaces_->currentText());
                update_alert_scope(); return;
            }
        }
        cancel(); reset_map(); restore_inventory(); update_alert_scope();
        if (lans_.empty()) status_message(status_,StatusTone::warning,QStringLiteral("No supported private IPv4 interface found."));
    });
    connect(interfaces_, &QComboBox::currentIndexChanged, this, [this](int) { storage_.audit_event(audit::Kind::scope_changed); cancel(); reset_map(); restore_inventory(); update_alert_scope(); });
    connect(scan_, &QPushButton::clicked, this, [this] { approve(); });
    connect(stop_, &QPushButton::clicked, this, [this] { cancel(); });
    connect(auto_scan_, &QCheckBox::toggled, this, [this](bool checked) {
        storage_.repeat_discovery=checked; storage_.persist();
        if (!checked) repeat_.stop();
        else if (approved_ && !scanner_.running()) repeat_.start();
    });
    connect(fit, &QPushButton::clicked, this, [this] {
        if (!nodes_.empty()) view_->fitInView(scene_->itemsBoundingRect().adjusted(-20, -20, 20, 20), Qt::KeepAspectRatio);
    });
    connect(scene_, &QGraphicsScene::selectionChanged, this, [this] {
        if (changing_selection_) return;
        const auto items = scene_->selectedItems();
        if (!items.empty()) if (auto* node = dynamic_cast<DeviceNode*>(items.front())) select(node->address());
    });
    connect(list_, &QListWidget::currentItemChanged, this, [this](QListWidgetItem* item, QListWidgetItem*) {
        if (item && !changing_selection_) {
            const auto address=item->data(Qt::UserRole).toUInt();select(address);
            if(list_->hasFocus()&&nodes_.contains(address))view_->ensureVisible(nodes_.at(address));
        }
    });
    repeat_.setSingleShot(true); repeat_.setInterval(storage_.discovery_minutes*60000);
    connect(repeat_minutes,&QSpinBox::valueChanged,this,[this](int minutes){
        storage_.discovery_minutes=minutes; storage_.persist();
        repeat_.setInterval(minutes*60000);
    });
    connect(&repeat_, &QTimer::timeout, this, [this] { if (approved_) start_scan(); });
    scanner_.observed = [this](Target target, Outcome outcome) {
        if (outcome == Outcome::unknown) return;
        observe_asset(target.address,assets::Kind::tcp_response);
        auto& d = ensure(target.address); d.historical = false; d.responded = true; d.ever_tcp = true; d.last_response = QDateTime::currentDateTime();
        d.ports[target.port] = outcome;
        if (d.mark == RefreshMark::missing) d.mark = RefreshMark::normal;
        update_device(target.address); queue_hostname(target.address);
    };
    scanner_.neighbors = [this](const std::vector<Neighbor>& neighbors) {
        std::set<Ip> changed;
        for (auto& [address, d] : devices_) {
            if (d.cached) changed.insert(address);
            d.cached = false;
        }
        for (const auto& neighbor : neighbors) {
            auto& d = ensure(neighbor.address); d.historical = false; d.cached = true;
            observe_asset(neighbor.address,assets::Kind::neighbor,QString::fromStdString(neighbor.mac));
            set_mac(neighbor.address, QString::fromStdString(neighbor.mac));
            changed.insert(neighbor.address); queue_hostname(neighbor.address);
        }
        for (auto address : changed) sync_device(address);
        update_summary(); update_inspector();
    };
    scanner_.progress = [this](std::size_t done, std::size_t total) {
        progress_->setRange(0, static_cast<int>(total)); progress_->setValue(static_cast<int>(done));
    };
    scanner_.finished = [this](bool complete, const QString& reason) {
        flush_assets();
        scan_->setEnabled(interfaces_->count() > 0); status_message(status_,complete?StatusTone::success:StatusTone::warning,reason);
        if (complete) {
            complete_refresh();
            status_message(status_,StatusTone::success,QStringLiteral("Sweep finished. Map arranged by selected layout; addresses sorted by IP. Grey addresses were not confirmed; names may still be resolving."));
        }
        if (complete && approved_ && auto_scan_->isChecked()) repeat_.start();
        else if (!complete) {
            if (approved_ && !still_available(*approved_)) stop_capture(QStringLiteral("Capture stopped · interface changed"),StatusTone::warning);
            if (approved_) scope_label_->setText(QStringLiteral("Snapshot: ") + scope_text(approved_->scope));
            if(approved_)storage_.audit_event(audit::Kind::discovery_stopped);
            approved_.reset(); stop_hostnames(); resolve_names_->setEnabled(true);
        }
        stop_->setEnabled(approved_.has_value() || capture_.active()); update_dashboard();
    };
    if (storage_.theme != Theme::system) apply_theme();
    reload_lans(); update_alert_scope(); if (!temporary) restore_inventory(); update_summary(); update_inspector(); update_dashboard();
    refresh_soc(true);
    soc_tick_.setInterval(1000);connect(&soc_tick_,&QTimer::timeout,this,[this]{refresh_soc();});soc_tick_.start();
    for (const auto& path : {QStringLiteral("/usr/share/ieee-data/oui.txt"), QStringLiteral("/usr/share/misc/oui.txt")}) {
        if (QFileInfo(path).isFile()) { load_manufacturers(path); if (manufacturers_.size()) break; }
    }
    // Size after the central widget, scrollable enlarged pages and theme are set.
    resize(startup_size);
}
void Window::apply_theme() {
    if (storage_.theme == Theme::system) {
        // An empty resolve mask removes our overrides and lets Qt resolve the platform palette.
        QApplication::setStyle(system_style_);
        QPalette system;
        system.setResolveMask(0);
        QApplication::setPalette(system);
    } else {
        // Some native styles ignore palette roles. Fusion makes explicit themes consistent.
        QApplication::setStyle(QStringLiteral("Fusion"));
        const bool dark = storage_.theme == Theme::dark;
        QPalette pal;
        const QColor window = dark ? QColor(38, 41, 47) : QColor(244, 246, 248);
        const QColor base = dark ? QColor(25, 28, 33) : QColor(255, 255, 255);
        const QColor alternate = dark ? QColor(44, 48, 55) : QColor(237, 241, 246);
        const QColor text = dark ? QColor(237, 240, 244) : QColor(27, 32, 39);
        const QColor button = dark ? QColor(54, 59, 67) : QColor(232, 236, 241);
        const QColor highlight = dark ? QColor(110, 180, 255) : QColor(0, 85, 170);
        pal.setColor(QPalette::Window, window); pal.setColor(QPalette::WindowText, text);
        pal.setColor(QPalette::Base, base); pal.setColor(QPalette::AlternateBase, alternate);
        pal.setColor(QPalette::Text, text); pal.setColor(QPalette::Button, button); pal.setColor(QPalette::ButtonText, text);
        pal.setColor(QPalette::ToolTipBase, alternate); pal.setColor(QPalette::ToolTipText, text);
        pal.setColor(QPalette::Highlight, highlight); pal.setColor(QPalette::HighlightedText, dark ? Qt::black : Qt::white);
        pal.setColor(QPalette::Link, highlight); pal.setColor(QPalette::LinkVisited, dark ? QColor(208, 168, 255) : QColor(100, 50, 150));
        pal.setColor(QPalette::BrightText, dark ? Qt::white : Qt::black);
        pal.setColor(QPalette::Light, button.lighter(125)); pal.setColor(QPalette::Midlight, button.lighter(110));
        pal.setColor(QPalette::Mid, dark ? QColor(103, 110, 120) : QColor(156, 167, 181));
        pal.setColor(QPalette::Dark, button.darker(140)); pal.setColor(QPalette::Shadow, button.darker(180));
        const QColor muted = dark ? QColor(157, 164, 174) : QColor(99, 108, 120);
        pal.setColor(QPalette::PlaceholderText, muted);
        for (auto role : {QPalette::WindowText, QPalette::Text, QPalette::ButtonText, QPalette::ToolTipText})
            pal.setColor(QPalette::Disabled, role, muted);
        pal.setColor(QPalette::Disabled, QPalette::Highlight, button);
        pal.setColor(QPalette::Disabled, QPalette::HighlightedText, muted);
        QApplication::setPalette(pal);
    }
    refresh_map_palette();
}
void Window::refresh_map_palette() {
    if (!view_ || !scene_) return;
    const auto pal = QApplication::palette();
    view_->setBackgroundBrush(pal.brush(QPalette::Base));
    for (const auto& entry : links_) {
        auto* item = entry.second; auto pen = item->pen(); pen.setColor(pal.color(QPalette::Highlight)); item->setPen(pen);
    }
    scene_->update(); view_->viewport()->update();
}
void Window::changeEvent(QEvent* event) {
    QMainWindow::changeEvent(event);
    if (event->type() == QEvent::ApplicationPaletteChange || event->type() == QEvent::PaletteChange || event->type() == QEvent::StyleChange)
        refresh_map_palette();
}
void Window::closeEvent(QCloseEvent* event) {
    // With history enabled, join and drain before deciding whether to discard
    // pending summaries. Cancelling close leaves capture stopped for review.
    if (alerts_page_ && (alerts_page_->detection()->counters().history_enabled || alerts_page_->detection()->history_stats().pending)) {
        if (capture_.active()) stop_capture(QStringLiteral("Application closed"));
        else alerts_page_->flush_history(true);
        const auto pending=alerts_page_->detection()->history_stats().pending;
        if (pending && QMessageBox::question(this,QStringLiteral("Unsaved alert history"),QStringLiteral("%1 queued alert summaries could not be saved. Closing may discard them. Keep the application open to resolve the storage problem?").arg(static_cast<qulonglong>(pending)),QMessageBox::Yes|QMessageBox::No,QMessageBox::Yes)==QMessageBox::Yes) {event->ignore();return;}
    }
    QMainWindow::closeEvent(event);
}
Window::~Window() {
    soc_tick_.stop();if(soc_job_.valid())soc_job_.wait();
    capture_tick_.stop(); audit_tick_.stop();
    storage_.completed_capture = [this](const QString& path) { save_capture_segment(path); };
    QString worker_error; const bool worker_ok=capture_.quiesce(worker_error);
    traffic_page_->index_changed = {};
    flush_assets(); save_inventory(); storage_.stop_recording();
    // Final provenance reads the collectors owned by the pages. Keep them alive
    // until the joined capture and finalized recording have been checkpointed.
    alerts_page_->flush_history(true);
    if (capture_.active()) {
        checkpoint_capture(worker_ok?QStringLiteral("stopped"):QStringLiteral("error"),worker_ok?QStringLiteral("Application closed"):worker_error);
        storage_.audit_event(worker_ok?audit::Kind::capture_stopped:audit::Kind::capture_failed);
    }
    storage_.finish_evidence();storage_.audit_event(audit::Kind::shutdown);
    auto* alerts = alerts_page_; alerts_page_ = nullptr; delete alerts; delete traffic_page_; traffic_page_ = nullptr;
    storage_.notice = {}; storage_.completed_capture = {}; capture_.recorded = {}; capture_.stop(); clear_links(); stop_hostnames(); scanner_.finished = {}; scanner_.stop();
}
bool Window::empty_on_start() const { return devices_.empty() && nodes_.empty() && !approved_ && !scanner_.running() && !capture_.active() && links_.empty(); }
void Window::update_alert_scope() {
    const int index = interfaces_->currentIndex();
    if (alerts_page_) alerts_page_->use_lan(index >= 0 && static_cast<std::size_t>(index) < lans_.size() ? std::optional<Scope>(lans_[static_cast<std::size_t>(index)].scope) : std::nullopt, index >= 0 && static_cast<std::size_t>(index) < lans_.size() ? lans_[static_cast<std::size_t>(index)].ipv6_scopes : std::vector<Scope6>{});
    if (alerts_page_ && capture_.active()) {
        const auto extra=parse_monitor_prefixes(capture_session_metadata_.value(QStringLiteral("additional_monitor_prefixes")).toString().toStdString());
        if (extra) alerts_page_->use_monitor_prefixes(*extra);
    }
}
void Window::reload_lans() {
    const QSignalBlocker blocker(interfaces_);
    lans_ = available_lans(); interfaces_->clear();
    for (const auto& lan : lans_) {
        const auto label = lan.label + QStringLiteral(" — ") + ip_text(lan.scope.local) + QStringLiteral("  (") + scope_text(lan.scope) + ')';
        interfaces_->addItem(label);
        interfaces_->setItemData(interfaces_->count() - 1, label, Qt::ToolTipRole);
    }
    interfaces_->setToolTip(interfaces_->currentText());
    scan_->setEnabled(!lans_.empty() && !scanner_.running());
    capture_start_->setEnabled(!lans_.empty() && !capture_.active());
    if (lans_.empty()) status_message(status_,StatusTone::warning,QStringLiteral("No supported private IPv4 /22–/30 interface found. Check your network connection."));
}
void Window::approve() {
    if (!storage_.configuration_ok()) { status_box(this,StatusTone::error,QStringLiteral("Portable configuration refused"),storage_.settings_status); return; }
    const int index = interfaces_->currentIndex();
    if (index < 0 || static_cast<std::size_t>(index) >= lans_.size()) return;
    const auto lan = lans_[static_cast<std::size_t>(index)];
    const auto text = QStringLiteral("Discover devices on %1 using %2?\n\nKnetSentry will attempt TCP connections to eleven common ports on usable addresses in this private subnet, and read available local ARP cache hints. No application data is sent to the checked TCP ports. If hostname resolution is checked, the system resolver may send reverse DNS queries outside your LAN; unresolved addresses may receive direct and link-local multicast mDNS PTR (UDP 5353) and NetBIOS name-status (UDP 137) queries on this LAN. Only approve a network you own or are authorized to assess.\n\nIf repeat is enabled, discovery runs again at the selected interval after each completed sweep, until Stop or application exit.")
        .arg(scope_text(lan.scope), lan.label);
    if (QMessageBox::question(this, QStringLiteral("Approve LAN discovery"), text + (storage_.asset_history_requested?QStringLiteral("\nScoped asset history requested: retain minimal address, interface and cache MAC claims on disk for 30 days / 4096 observations."):QStringLiteral("\nAdditional asset history disabled.")), QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) return;
    cancel(!displayed_lan_ || *displayed_lan_ != lan);
    if (!displayed_lan_ || *displayed_lan_ != lan) reset_map();
    displayed_lan_ = lan; approved_ = lan; asset_discovery_=storage_.asset_history_requested; storage_.audit_event(audit::Kind::discovery_approved);
    approved_names_ = resolve_names_->isChecked(); resolve_names_->setEnabled(false);
    start_scan();
}
void Window::start_scan() {
    if (!approved_) return;
    flush_assets();asset_seen_.clear();asset_sweep_=QUuid::createUuid().toString(QUuid::WithoutBraces);
    begin_refresh();
    if (!scanner_.start(*approved_)) { cancel(); status_message(status_,StatusTone::warning,QStringLiteral("Selected interface is no longer available. Refresh interfaces and approve again.")); return; }
    refresh_gateway();
    observe_asset(approved_->scope.local,assets::Kind::local_os,approved_->mac);
    auto& self = ensure(approved_->scope.local); self.local = true; set_mac(approved_->scope.local, approved_->mac);
    self.hostname = QHostInfo::localHostName().left(253); self.hostname_source=QStringLiteral("Local OS"); update_device(approved_->scope.local);
    scope_label_->setText(scope_text(approved_->scope));
    scan_->setEnabled(false); stop_->setEnabled(true);
    status_message(status_,StatusTone::notice,QStringLiteral("Discovering authorized LAN… devices appear as evidence arrives.")); update_dashboard();
}
void Window::cancel(bool stop_traffic) {
    flush_assets();asset_discovery_=false;asset_seen_.clear();
    save_inventory();
    if (stop_traffic) stop_capture(QStringLiteral("Capture stopped · links cleared"));
    repeat_.stop();
    if (approved_ && !capture_.active()) scope_label_->setText(QStringLiteral("Snapshot: ") + scope_text(approved_->scope));
    if(approved_)storage_.audit_event(audit::Kind::discovery_stopped);
    approved_.reset(); stop_hostnames(); scanner_.stop(); resolve_names_->setEnabled(true);
    stop_->setEnabled(capture_.active());
    scan_->setEnabled(interfaces_->count() > 0);
    status_message(status_,StatusTone::notice,QStringLiteral("Discovery stopped. Previously observed addresses are a snapshot, not live status.")); update_dashboard();
}
std::optional<QString> Window::additional_monitor_scope_dialog(QWidget* parent) {
    QDialog dialog(parent);
    dialog.setWindowTitle(QStringLiteral("Additional passive monitoring scopes"));
    dialog.setObjectName(QStringLiteral("additionalMonitorScopeDialog"));
    auto* layout=new QVBoxLayout(&dialog);
    auto* label=new QLabel(QStringLiteral("Optional: enter explicitly authorized VLAN@network/prefix entries separated by semicolons. 0 means observed untagged, 1–4094 are visible single 802.1Q tags. Example: 0@10.20.0.0/24;30@10.30.0.0/24;30@fd30::/64. Blank preserves ordinary selected LAN scope. No active discovery is added. Authorization applies only to this capture session. Tags must be visible in captured frames; do not use an input known to strip VLAN identity."),&dialog);
    label->setTextFormat(Qt::PlainText); label->setWordWrap(true);
    label->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred); layout->addWidget(label);
    auto* field=new QLineEdit(&dialog); field->setObjectName(QStringLiteral("additionalMonitorScopeInput"));
    // Do not truncate pasted scope strings; the parser rejects over-limit input.
    layout->addWidget(field);
    auto* buttons=new QDialogButtonBox(QDialogButtonBox::Ok|QDialogButtonBox::Cancel,&dialog); layout->addWidget(buttons);
    connect(buttons,&QDialogButtonBox::accepted,&dialog,&QDialog::accept);
    connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    const int width=std::clamp(parent->width()-40,320,680);
    dialog.resize(width,std::max(180, label->heightForWidth(width-32)+field->sizeHint().height()+buttons->sizeHint().height()+48));
    dialog.move(parent->frameGeometry().center()-QPoint(dialog.width()/2,dialog.height()/2));
    field->setFocus();
    if (dialog.exec()!=QDialog::Accepted) return {};
    return field->text();
}
void Window::start_capture() {
    if (!storage_.configuration_ok()) { status_box(this,StatusTone::error,QStringLiteral("Portable configuration refused"),storage_.settings_status); return; }
    if (capture_.active()) return;
    const int index = interfaces_->currentIndex();
    if (index < 0 || static_cast<std::size_t>(index) >= lans_.size()) return;
    const auto lan = lans_[static_cast<std::size_t>(index)];
    std::optional<MonitorInterface> source;
    const auto candidates = monitor_interfaces(lan);
    const auto bridges = inline_bridge_choices(lan);
    std::optional<InlineBridge> bridge;
    if (!candidates.empty() || !bridges.empty()) {
        QStringList choices{QStringLiteral("Selected LAN interface (ordinary host visibility)")};
        for (const auto& candidate : candidates)
            choices.append(QStringLiteral("Dedicated TAP/mirror input: %1 (index %2)").arg(candidate.name).arg(candidate.index));
        for (const auto& topology : bridges)
            choices.append(QStringLiteral("Inline bridge: gateway-facing %1 / LAN-facing %2").arg(topology.gateway.name, topology.downstream.name));
        bool accepted = false;
        const auto choice = QInputDialog::getItem(this, QStringLiteral("Capture input"),
            QStringLiteral("Choose an authorized capture input. For inline mode select the actual gateway-facing port of the existing Linux bridge. Dedicated mirror inputs remain optional. Coverage is not verified."), choices, 0, false, &accepted);
        if (!accepted) return;
        const auto selected = choices.indexOf(choice);
        if (selected < 0) return;
        if (selected > 0) {
            const auto offset = static_cast<std::size_t>(selected - 1);
            if (offset < candidates.size()) source = candidates.at(offset);
            else bridge = bridges.at(offset - candidates.size());
        }
    }
    const auto extra_text = additional_monitor_scope_dialog(this);
    if (!extra_text) return;
    const auto extra=parse_monitor_prefixes(extra_text->trimmed().toStdString());
    if (!extra) { QMessageBox::warning(this,QStringLiteral("Invalid monitoring scope"),QStringLiteral("Use up to 16 distinct numeric VLAN@canonical-network/prefix entries; IPv4 must be private /8–/30, IPv6 supported unicast /48–/128.")); return; }
    const bool promisc = bridge.has_value() || source.has_value() || promiscuous_->isChecked();
    const auto input = bridge ? QStringLiteral("Inline bridge %1 · gateway-facing %2 (both directions) · LAN-facing %3 · coverage unverified").arg(lan.name,bridge->gateway.name,bridge->downstream.name)
                       : source ? QStringLiteral("Dedicated input %1 (ingress only; TAP/mirror coverage unverified)").arg(source->name)
                              : QStringLiteral("LAN interface %1 (ordinary host visibility; coverage unverified)").arg(lan.name);
    const auto message = QStringLiteral("Capture visible scoped IP traffic for %1 (%2)?\n\n%3. Only approve traffic you are authorized to monitor. Promiscuous mode cannot establish full visibility. Inline mode observes one operator-identified gateway-facing bridge port in both directions. Forwarding is provided by the existing OS bridge and continues independently of capture. Dedicated mirror inputs require external configuration. Capture does not change network configuration or inject packets. %4\n%5 Short header buffers may contain payload bytes; only metadata is analyzed. Bounded flow summaries and continuous defensive alerts are retained in memory for this capture session, even with recording and live Traffic disabled; aggregate counts are saved in session provenance. DNS response rules run only with separately consented protocol metadata. Stop capture, change interface or close the app to end observation.")
        .arg(lan.label, scope_text(lan.scope)+QStringLiteral("; IPv6: ")+(lan.ipv6_scopes.empty()?QStringLiteral("none supported; IPv4 only"):QString::fromStdString(scopes6_text(lan.ipv6_scopes))), input, promisc ? QStringLiteral("Promiscuous mode requested.") : QStringLiteral("Promiscuous mode disabled."), storage_.record ? (storage_.full_packets ? QStringLiteral("Raw PCAP recording enabled: full captured frames up to 65,535 bytes, including sensitive payloads, will be saved.") : QStringLiteral("Raw PCAP recording enabled: accepted snapshots up to 96 bytes will be saved to configured locations.")) : QStringLiteral("Raw PCAP recording disabled."));
    QMessageBox approval(QMessageBox::Question, QStringLiteral("Approve passive capture"), message + (traffic_page_->metadata()->enabled()?QStringLiteral("\nPassive protocol metadata is enabled: reported DNS names and bounded HTTP/TLS hints are retained in memory; aggregate counts only are saved."):QStringLiteral("\nPassive protocol metadata is disabled; enable separately in Traffic if authorized.")) + (alerts_page_->history_requested()?QStringLiteral("\nTransport alert history ENABLED: endpoints, rule summaries and session evidence will be retained on local disk; DNS alerts excluded."):QStringLiteral("\nTransport alert history disabled.")) + (storage_.asset_history_requested?QStringLiteral("\nAsset history requested: bounded sampled flow endpoints, direction and session-derived times retained on local disk; no endpoint MAC, payload or DNS names."):QStringLiteral("\nAdditional asset history disabled.")) + QStringLiteral("\nAdditional passive scopes: ") + (extra->empty()?QStringLiteral("none"):QString::fromStdString(monitor_prefixes_text(*extra))), QMessageBox::Yes | QMessageBox::No, this);
    approval.setTextFormat(Qt::PlainText); approval.setDefaultButton(QMessageBox::No);
    if (approval.exec() != QMessageBox::Yes) return;
    storage_.audit_event(audit::Kind::capture_approved);
    if (interfaces_->currentIndex() != index || static_cast<std::size_t>(index) >= lans_.size() || lans_[static_cast<std::size_t>(index)] != lan) return;
    if (!displayed_lan_ || *displayed_lan_ != lan) { cancel(); reset_map(); displayed_lan_ = lan; }
    QString error;
    capture_.recorded = {};
    if (storage_.record) capture_.recorded = [this](const QByteArray& data, quint32 wire, quint32 sec, quint32 usec) { storage_.packet(data, wire, sec, usec); };
    const auto asset_started=QDateTime::currentMSecsSinceEpoch();
    const auto new_session_id=QUuid::createUuid().toString(QUuid::WithoutBraces);
    alerts_page_->prepare_history_session(new_session_id,QDateTime::currentMSecsSinceEpoch());
    if (!capture_.start(lan, promisc, error, storage_.record && storage_.full_packets, source, bridge,*extra, storage_.record, traffic_page_->live_index(), traffic_page_->flows(), traffic_page_->metadata(), alerts_page_->detection())) {
        stop_capture(QStringLiteral("Capture unavailable: ") + error + QStringLiteral(" Discovery remains available."),StatusTone::error); return;
    }
    capture_source_text_ = input + (extra->empty()?QString{}:QStringLiteral(" · Additional passive prefixes: %1").arg(QString::fromStdString(monitor_prefixes_text(*extra))));
    if (alerts_page_) { alerts_page_->use_lan(lan.scope,lan.ipv6_scopes); alerts_page_->use_monitor_prefixes(*extra); }
    capture_session_id_=new_session_id;
    asset_capture_=storage_.asset_history_requested;asset_capture_start_=asset_started;
    asset_capture_scope_=QStringLiteral("C:")+QString::fromUtf8(QJsonDocument(QJsonArray{QStringLiteral("capture"),asset_lan_scope(lan),bridge?QStringLiteral("inline_bridge"):source?QStringLiteral("dedicated_receive"):QStringLiteral("ordinary_host"),bridge?bridge->gateway.name:source?source->name:lan.name,bridge?bridge->gateway.index:source?source->index:lan.index,bridge?bridge->gateway.mac:source?source->mac:lan.mac,bridge?bridge->downstream.name:QString{},bridge?bridge->downstream.index:0,bridge?bridge->downstream.mac:QString{},QString::fromStdString(scopes6_text(lan.ipv6_scopes)),QString::fromStdString(monitor_prefixes_text(*extra))}).toJson(QJsonDocument::Compact));
    alerts_page_->set_capture_session_id(capture_session_id_);
    traffic_page_->set_capture_session_id(capture_session_id_);
    capture_checkpoint_ms_=0; capture_provenance_gap_=false;
    capture_session_metadata_=QJsonObject{
        {QStringLiteral("session_id"),capture_session_id_},
        {QStringLiteral("started_utc"),QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)},
        {QStringLiteral("scope"),scope_text(lan.scope)}, {QStringLiteral("local_ip"),ip_text(lan.scope.local)},
        {QStringLiteral("management_interface"),lan.name}, {QStringLiteral("management_index"),lan.index},
        {QStringLiteral("management_mac"),lan.mac}, {QStringLiteral("capture_interface"),bridge?bridge->gateway.name:source?source->name:lan.name},
        {QStringLiteral("capture_index"),bridge?bridge->gateway.index:source?source->index:lan.index}, {QStringLiteral("capture_mac"),bridge?bridge->gateway.mac:source?source->mac:lan.mac},
        {QStringLiteral("mode"),bridge?QStringLiteral("inline_bridge"):source?QStringLiteral("dedicated_receive"):QStringLiteral("ordinary_host")},
        {QStringLiteral("direction"),bridge?QStringLiteral("both_on_gateway_port"):source?QStringLiteral("ingress_only"):QStringLiteral("default")},
        {QStringLiteral("promiscuous_requested"),promisc}, {QStringLiteral("recording_requested"),storage_.record},
        {QStringLiteral("snaplen"),storage_.record&&storage_.full_packets?65535:96},
        {QStringLiteral("application_metadata_requested_at_start"),traffic_page_->metadata()->enabled()},
        {QStringLiteral("coverage"),QStringLiteral("unverified; scoped unicast; visible single 802.1Q tags only when explicitly approved")},
        {QStringLiteral("ipv6_scopes"),QString::fromStdString(scopes6_text(lan.ipv6_scopes))},
        {QStringLiteral("additional_monitor_prefixes"),QString::fromStdString(monitor_prefixes_text(*extra))},
        {QStringLiteral("filter"),QString::fromStdString(capture_filter(lan.scope,lan.ipv6_scopes,*extra))}
    };
    capture_session_metadata_.insert(QStringLiteral("asset_history_requested_at_start"),asset_capture_);
    if(asset_capture_) {
        capture_session_metadata_.insert(QStringLiteral("asset_scope"),asset_capture_scope_);
        capture_session_metadata_.insert(QStringLiteral("asset_time_anchor_ms"),QString::number(static_cast<qlonglong>(asset_capture_start_)));
    }
    if (bridge) {
        capture_session_metadata_.insert(QStringLiteral("bridge_interface"),lan.name);
        capture_session_metadata_.insert(QStringLiteral("gateway_facing_port"),bridge->gateway.name);
        capture_session_metadata_.insert(QStringLiteral("lan_facing_port"),bridge->downstream.name);
        capture_session_metadata_.insert(QStringLiteral("lan_facing_index"),bridge->downstream.index);
        capture_session_metadata_.insert(QStringLiteral("lan_facing_mac"),bridge->downstream.mac);
        capture_session_metadata_.insert(QStringLiteral("port_role_source"),QStringLiteral("operator-selected; physical placement unverified"));
    }
    storage_.start_recording(); recording_fault_reported_=false; storage_.audit_event(audit::Kind::capture_started); checkpoint_capture(QStringLiteral("active"));
    scope_label_->setText(scope_text(lan.scope));
    auto& self = ensure(lan.scope.local); self.local = true; set_mac(lan.scope.local, lan.mac); self.hostname = QHostInfo::localHostName().left(253); self.hostname_source=QStringLiteral("Local OS"); update_device(lan.scope.local);
    capture_start_->setEnabled(false); capture_stop_->setEnabled(true); promiscuous_->setEnabled(false); stop_->setEnabled(true);
    soc_series_.reset();soc_sample_clock_.invalidate();
    last_render_ms_ = 0; set_capture_status(strongest_status(storage_.raw_tone()>=StatusTone::warning?storage_.raw_tone():StatusTone::success,capture_provenance_gap_?StatusTone::warning:StatusTone::neutral),QStringLiteral("Capture active · waiting for first measurement\n") + capture_source_text_ + QStringLiteral("\nRaw: ") + storage_.recording_summary() + capture_provenance_status()); capture_tick_.start(100); update_dashboard();
}
QString Window::capture_queue_status() const {
    const auto& q=capture_.queue_stats();
    return QStringLiteral(" · Recording queue: %1/%2 frames, %3/%4 bytes · Peak %5 frames / %6 B · Queue drops %7 frames / %8 B · Invalid recording metadata %9")
        .arg(static_cast<qulonglong>(q.items)).arg(static_cast<qulonglong>(CaptureWorker::max_queue_items))
        .arg(static_cast<qulonglong>(q.bytes)).arg(static_cast<qulonglong>(CaptureWorker::max_queue_bytes))
        .arg(static_cast<qulonglong>(q.peak_items)).arg(static_cast<qulonglong>(q.peak_bytes))
        .arg(static_cast<qulonglong>(q.dropped)).arg(static_cast<qulonglong>(q.dropped_bytes))
        .arg(static_cast<qulonglong>(capture_.stats().invalid_recording_metadata));
}
QString Window::capture_provenance_status() const {
    if (capture_session_id_.isEmpty()) return {};
    return QStringLiteral("\nSession %1 · provenance %2 · coverage unverified").arg(capture_session_id_,capture_provenance_gap_?QStringLiteral("incomplete / write failure"):QStringLiteral("checkpoint saved"));
}
void Window::save_capture_segment(const QString& path) {
    if (capture_session_id_.isEmpty()) return;
    const auto name=QFileInfo(path).fileName();
    const QJsonObject link{{QStringLiteral("session_id"),capture_session_id_},{QStringLiteral("completed_pcap"),name},
        {QStringLiteral("finalized_utc"),QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)}};
    if (!storage_.save_capture_provenance(QStringLiteral("segment:")+name,QJsonDocument(link).toJson(QJsonDocument::Compact))) capture_provenance_gap_=true;
}
void Window::checkpoint_capture(const QString& state,const QString& reason) {
    if (capture_session_id_.isEmpty()) return;
    checkpoint_assets();
    auto row=capture_session_metadata_; const auto& t=capture_.traffic(); const auto& s=capture_.stats();
    const auto count=[&row](const char* key,quint64 n){row.insert(QString::fromLatin1(key),QString::number(n));};
    row.insert(QStringLiteral("state"),state); row.insert(QStringLiteral("reason"),reason.left(512));
    row.insert(QStringLiteral("checkpoint_utc"),QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
    row.insert(QStringLiteral("provenance_gap"),capture_provenance_gap_);
    row.insert(QStringLiteral("asset_history_collecting"),asset_capture_&&storage_.asset_history_requested);
    count("asset_history_gaps_since_launch",storage_.asset_gaps());
    count("elapsed_ms",capture_.elapsed_ms()); count("inbound_packets",t.inbound.packets); count("outbound_packets",t.outbound.packets); count("lan_packets",t.local.packets);
    count("inbound_bytes",t.inbound.bytes); count("outbound_bytes",t.outbound.bytes); count("lan_bytes",t.local.bytes);
    count("tagged_packets",t.tagged_total.packets); count("tagged_bytes",t.tagged_total.bytes);
    count("ipv6_packets",t.ipv6_total.packets); count("ipv6_bytes",t.ipv6_total.bytes);
    count("non_host_packets",t.non_host_packets); count("non_host_inbound",t.non_host_inbound); count("non_host_outbound",t.non_host_outbound);
    const auto& q=capture_.queue_stats();
    count("record_queue_items",q.items); count("record_queue_bytes",q.bytes);
    count("record_queue_peak_items",q.peak_items); count("record_queue_peak_bytes",q.peak_bytes);
    count("record_queue_admitted",q.admitted); count("record_queue_delivered",q.removed);
    count("record_queue_dropped",q.dropped); count("record_queue_dropped_bytes",q.dropped_bytes);
    count("invalid_recording_metadata",s.invalid_recording_metadata);
    const auto f=traffic_page_->flows()->counters();
    count("flows_created",f.created); count("flows_idle_expired",f.expired); count("flows_capacity_evicted",f.evicted);
    count("flows_retained",f.retained); count("flows_peak",f.peak); count("flow_classified_packets",f.observed); count("flow_unclassified_packets",f.unclassified);
    const auto metadata_counts=traffic_page_->metadata()->counters();
    row.insert(QStringLiteral("application_metadata_enabled"),metadata_counts.enabled);
    count("application_candidates",metadata_counts.candidates); count("application_observed",metadata_counts.observed);
    count("application_unavailable",metadata_counts.unavailable); count("application_evicted",metadata_counts.evicted);
    count("application_cleared",metadata_counts.cleared); count("application_retained",metadata_counts.retained);
    const auto detection_counts=alerts_page_->detection()->counters();
    count("detection_accepted",detection_counts.accepted); count("detection_evaluated",detection_counts.evaluated);
    count("detection_dns_evaluated",detection_counts.dns_evaluated); count("detection_emitted",detection_counts.emitted);
    count("detection_evicted",detection_counts.evicted); count("detection_cleared",detection_counts.cleared);
    count("detection_retained",detection_counts.retained); count("detection_group_refused",detection_counts.group_refused);
    count("detection_correlation_refused",detection_counts.correlation_refused);
    row.insert(QStringLiteral("alert_history_enabled"),detection_counts.history_enabled);
    count("alert_history_admitted",detection_counts.history_admitted); count("alert_history_refused",detection_counts.history_refused); count("alert_history_committed",detection_counts.history_committed);
    count("alert_history_pending_at_checkpoint",detection_counts.history_admitted-detection_counts.history_committed);
    count("rejected",s.rejected); count("poll_budget_hits",s.full_batches); count("omitted_link_packets",t.omitted_link_packets);
    row.insert(QStringLiteral("kernel_drops"),s.kernel_drops?QJsonValue(QString::number(*s.kernel_drops)):QJsonValue(QJsonValue::Null));
    row.insert(QStringLiteral("pcap_received"),s.kernel_received?QJsonValue(QString::number(*s.kernel_received)):QJsonValue(QJsonValue::Null));
    row.insert(QStringLiteral("pcap_interface_drops"),s.interface_drops?QJsonValue(QString::number(*s.interface_drops)):QJsonValue(QJsonValue::Null));
    count("counter_sample_elapsed_ms",s.counter_sample_ms); count("flushed_packets",storage_.written_packets); count("unsaved_packets",storage_.missed);
    count("completed_segments",storage_.completed_segments); count("partial_segments",storage_.interrupted);
    row.insert(QStringLiteral("raw_status"),storage_.raw_status.left(1024));
    if (!storage_.save_capture_provenance(QStringLiteral("session:")+capture_session_id_,QJsonDocument(row).toJson(QJsonDocument::Indented))) capture_provenance_gap_=true;
    capture_checkpoint_ms_=capture_.elapsed_ms();
}
void Window::set_capture_status(StatusTone tone, const QString& text, bool detailed) {
    // Preserve the original grouped report for Dashboard and the full-text tooltip.
    capture_status_text_ = text;
    auto compact = text;
    compact.replace(QLatin1Char('\n'), QStringLiteral(" · "));
    status_message(capture_status_, tone, compact);
    capture_status_->setToolTip(QStringLiteral("<qt>") + text.toHtmlEscaped().replace(QLatin1Char('\n'), QStringLiteral("<br>")) + QStringLiteral("</qt>"));
    if (!detailed) {
        status_message(capture_idle_status_, tone, text.section(QLatin1Char('\n'), 0, 0));
        capture_idle_status_->setToolTip(capture_status_->toolTip());
    }
    capture_idle_status_->setVisible(!detailed);
    capture_status_->setVisible(detailed);
}
void Window::stop_capture(const QString& requested_reason,StatusTone tone) {
    auto reason=requested_reason;
    const bool had_report = capture_.active() || !capture_status_->isHidden();
    capture_tick_.stop();
    const bool had_capture=capture_.active();
    QString worker_error;
    if (!capture_.quiesce(worker_error)) { tone=StatusTone::error; reason=QStringLiteral("Capture stopped: ")+worker_error; }
    if (had_capture) { dirty_ = true; save_inventory(); }
    storage_.stop_recording();
    alerts_page_->flush_history(true);
    if (had_capture) checkpoint_capture(tone==StatusTone::error?QStringLiteral("error"):QStringLiteral("stopped"),reason);
    if(had_capture||tone==StatusTone::error)storage_.audit_event(tone==StatusTone::error?audit::Kind::capture_failed:audit::Kind::capture_stopped);
    if(storage_.raw_tone()>=StatusTone::warning&&!recording_fault_reported_){storage_.audit_event(audit::Kind::recording_fault);recording_fault_reported_=true;}
    const auto queue_report=had_capture ? capture_queue_status() : QString{};
    if (capture_.queue_stats().dropped || capture_.stats().invalid_recording_metadata) tone=strongest_status(tone,StatusTone::warning);
    asset_capture_=false;capture_.recorded = {}; capture_.stop(); clear_links();
    for (auto& [address, device] : devices_) if (device.passive) { device.passive = device.passive_source = false; sync_device(address); }
    capture_start_->setEnabled(interfaces_->count() > 0); capture_stop_->setEnabled(false); promiscuous_->setEnabled(true);
    const auto result_tone = strongest_status(strongest_status(tone,storage_.raw_tone()),capture_provenance_gap_?StatusTone::warning:StatusTone::neutral);
    set_capture_status(result_tone, reason + (capture_source_text_.isEmpty() ? QString{} : QStringLiteral("\nLast input: ") + capture_source_text_) + QStringLiteral("\nRaw: ") + storage_.recording_summary() + queue_report + capture_provenance_status(), had_report || result_tone >= StatusTone::warning);
    capture_source_text_.clear(); capture_session_id_.clear(); capture_provenance_gap_=false;
    update_dashboard(); stop_->setEnabled(approved_.has_value());
    if (!approved_ && displayed_lan_) scope_label_->setText(QStringLiteral("Snapshot: ") + scope_text(displayed_lan_->scope));
    update_summary(); update_inspector();
}
void Window::poll_capture() {
    QString error;
    if (!capture_.poll(error)) { stop_capture(QStringLiteral("Capture stopped: ") + error,StatusTone::error); return; }
    const int interval = capture_.queue_stats().items ? 10 : 100;
    if (capture_tick_.interval() != interval) capture_tick_.setInterval(interval);
    const auto now = capture_.elapsed_ms();
    if (now - last_render_ms_ < 1000) return;
    last_render_ms_ = now; storage_.flush_monitoring(now); if (now>=capture_checkpoint_ms_ && now-capture_checkpoint_ms_>=60000) checkpoint_capture(QStringLiteral("active")); dirty_ = true;
    const bool fault=storage_.raw_tone()>=StatusTone::warning;
    if(fault&&!recording_fault_reported_)storage_.audit_event(audit::Kind::recording_fault);
    recording_fault_reported_=fault;
    const auto& traffic = capture_.traffic(); const auto& stats = capture_.stats();
    soc_series_.observe(now,{{traffic.inbound.bytes,traffic.outbound.bytes,traffic.local.bytes},{traffic.inbound.packets,traffic.outbound.packets,traffic.local.packets},alerts_page_->detection()->counters().emitted});soc_sample_clock_.start();
    render_traffic(traffic, now);
    const auto rate = stats.rate_available ? QString::number(stats.bits_per_second / 1000.0, 'f', 1) + QStringLiteral(" kbit/s") : QStringLiteral("measuring");
    set_capture_status(strongest_status((capture_provenance_gap_||!stats.kernel_drops.has_value()||stats.kernel_drops.value_or(0)||stats.rejected||traffic.omitted_link_packets||stats.full_batches||capture_.queue_stats().dropped||stats.invalid_recording_metadata)?StatusTone::warning:StatusTone::success,storage_.raw_tone()>=StatusTone::warning?storage_.raw_tone():StatusTone::neutral),QStringLiteral("Capture active · %1 observed · In %2 B | Out %3 B | LAN %4 B · Kernel drops: %5 · Rejected: %6 · Omitted link packets: %7\nTCP %8 | UDP %9 | ICMP/ICMPv6 %10 | Other %11 packets · Poll budget hits %12 · up to 128 recent local pairs")
        .arg(rate).arg(static_cast<qulonglong>(traffic.inbound.bytes)).arg(static_cast<qulonglong>(traffic.outbound.bytes)).arg(static_cast<qulonglong>(traffic.local.bytes))
        .arg(stats.kernel_drops ? QString::number(*stats.kernel_drops) : QStringLiteral("unknown"))
        .arg(static_cast<qulonglong>(stats.rejected)).arg(static_cast<qulonglong>(traffic.omitted_link_packets))
        .arg(static_cast<qulonglong>(traffic.protocols[0].packets)).arg(static_cast<qulonglong>(traffic.protocols[1].packets))
        .arg(static_cast<qulonglong>(traffic.protocols[2].packets)).arg(static_cast<qulonglong>(traffic.protocols[3].packets))
        .arg(static_cast<qulonglong>(stats.full_batches)) + QStringLiteral("\n") + capture_source_text_ + QStringLiteral("\nRaw: ") + storage_.recording_summary() + capture_provenance_status() + QStringLiteral(" · Non-host observations: %1 (not coverage proof) · IPv6: %2 packets / %3 B").arg(static_cast<qulonglong>(traffic.non_host_packets)).arg(static_cast<qulonglong>(traffic.ipv6_total.packets)).arg(static_cast<qulonglong>(traffic.ipv6_total.bytes)) + QStringLiteral(" · Tagged: %1 packets / %2 B").arg(static_cast<qulonglong>(traffic.tagged_total.packets)).arg(static_cast<qulonglong>(traffic.tagged_total.bytes)) + capture_queue_status());
    update_dashboard();
}
void Window::clear_links() {
    for (const auto& [key, item] : links_) { (void)key; delete item; }
    links_.clear();
}
void Window::update_links() {
    for (const auto& [key, item] : links_) {
        item->setLine(QLineF(nodes_.at(key.first)->sceneBoundingRect().center(), nodes_.at(key.second)->sceneBoundingRect().center()));
    }
}
void Window::render_traffic(const Traffic& traffic, std::uint64_t now) {
    bool added = false;
    for (const auto& [address, counts] : traffic.addresses()) {
        const bool new_address = !devices_.contains(address);
        auto& d = ensure(address); d.historical = false;
        if (!d.passive || d.passive_source != (counts.sent.packets != 0)) { d.passive = true; d.passive_source = counts.sent.packets != 0; sync_device(address); }
        added = added || new_address;
    }
    if (added && !scanner_.running()) layout_map(false);
    // Draw up to 128 most recently active pairs, never gateway guesses or outside-LAN nodes.
    std::vector<std::pair<Link, LinkTraffic>> recent;
    for (const auto& entry : traffic.links()) {
        if (now >= entry.second.last_ms && now - entry.second.last_ms <= 10000) recent.emplace_back(entry.first, entry.second);
    }
    std::sort(recent.begin(), recent.end(), [](const auto& a, const auto& b) { return a.second.last_ms > b.second.last_ms; });
    if (recent.size() > 128) recent.resize(128);
    clear_links();
    for (const auto& [key, counts] : recent) {
        auto* line = scene_->addLine(QLineF{}, QPen(QApplication::palette().color(QPalette::Highlight), 2));
        line->setZValue(-1); line->setAcceptedMouseButtons(Qt::NoButton);
        line->setToolTip(QStringLiteral("Observed pair %1 ↔ %2 · %3 packets / %4 IP bytes since link entry created")
            .arg(ip_text(key.first), ip_text(key.second)).arg(static_cast<qulonglong>(counts.count.packets)).arg(static_cast<qulonglong>(counts.count.bytes)));
        links_.emplace(key, line);
    }
    update_links(); update_summary(); update_inspector();
}
void Window::reset_map() {
    stop_capture(QStringLiteral("Capture stopped · no traffic measured"));
    stop_hostnames(); clear_dhcp(); displayed_lan_.reset(); dirty_ = false; last_traffic_ = QJsonArray{}; completed_sweep_ = false; before_sweep_.clear();
    changing_selection_ = true; selected_.reset(); nodes_.clear(); rows_.clear(); devices_.clear(); scene_->clear(); list_->clear();
    scene_->setSceneRect(0, 0, 710, 420); view_->reset_camera(); changing_selection_ = false;
    scope_label_->setText(QStringLiteral("No network approved"));
    status_message(gateway_status_,StatusTone::warning,QStringLiteral("Gateway: unknown"));
    gateway_status_->setToolTip(gateway_status_->text());
    scan_->setText(QStringLiteral("Discover LAN"));
    update_summary(); update_inspector();
}
Device& Window::ensure(Ip address) {
    auto [it, created] = devices_.try_emplace(address);
    if (created) {
        if (completed_sweep_ && !before_sweep_.contains(address)) it->second.mark = RefreshMark::added;
        auto* node = new DeviceNode(address);
        const auto index = nodes_.size();
        node->setPos(margin + static_cast<qreal>(index % columns) * step_x, margin + static_cast<qreal>(index / columns) * step_y);
        // Append below an already grouped or manually moved map rather than overlap a card.
        if (!nodes_.empty() && !scene_->items(node->sceneBoundingRect()).empty())
            node->setPos(margin, scene_->itemsBoundingRect().bottom() + margin);
        scene_->addItem(node); nodes_.emplace(address, node);
        node->moved = [this] { update_links(); };
        scene_->setSceneRect(scene_->sceneRect().united(scene_->itemsBoundingRect().adjusted(-12, -12, 12, 12)));
        auto* row = new QListWidgetItem(ip_text(address)); row->setData(Qt::UserRole, address);
        list_->insertItem(static_cast<int>(std::distance(devices_.begin(), it)), row); rows_.emplace(address, row);
        if (!selected_) select(address);
    }
    return it->second;
}
void Window::sync_device(Ip address, bool mark_dirty) {
    if (mark_dirty && !restoring_ && (approved_ || capture_.active())) dirty_ = true;
    auto& d = devices_.at(address);
    d.alias=storage_.device_alias(alias_key_for(d));
    d.dhcp_name.clear();
    if (dhcp_lan_ && displayed_lan_ == dhcp_lan_) {
        const auto* lease = dhcp::match(dhcp_, address, d.mac.toStdString(), static_cast<std::uint64_t>(QDateTime::currentSecsSinceEpoch()));
        if (lease) d.dhcp_name = QString::fromStdString(lease->hostname);
    }
    nodes_.at(address)->update_device(d);
    auto label = ip_text(address);
    if (kind_of(d) != DeviceKind::unknown) label += QStringLiteral(" — ") + kind_text(kind_of(d));
    if (!d.alias.isEmpty()) label += QStringLiteral(" — [alias] ")+d.alias;
    else if (!d.hostname.isEmpty()) label += QStringLiteral(" — ") + d.hostname;
    else if (!d.dhcp_name.isEmpty()) label += QStringLiteral(" — [DHCP] ") + d.dhcp_name;
    if (d.passive) label += QStringLiteral(" [traffic]");
    if (d.mark == RefreshMark::added) label += QStringLiteral(" [new]");
    else if (d.mark == RefreshMark::missing) label += QStringLiteral(" [not confirmed]");
    rows_.at(address)->setText(label);
    const auto tooltip = kind_text(kind_of(d)) + QStringLiteral("\n") + ip_text(address) + QStringLiteral("\n") + d.hostname + (d.alias.isEmpty()?QString{}:QStringLiteral("\nOperator alias: ")+d.alias);
    const auto evidence = d.dhcp_name.isEmpty() ? tooltip : tooltip + QStringLiteral("\nDHCP claim (last MAC match): ") + d.dhcp_name;
    rows_.at(address)->setToolTip(evidence); nodes_.at(address)->setToolTip(evidence);
}
void Window::update_device(Ip address) {
    sync_device(address);
    update_summary();
    if (selected_ == address) update_inspector();
}
void Window::select(Ip address) {
    if (!nodes_.contains(address)) return;
    changing_selection_ = true; selected_ = address; scene_->clearSelection(); nodes_.at(address)->setSelected(true);
    for (int i = 0; i < list_->count(); ++i) if (list_->item(i)->data(Qt::UserRole).toUInt() == address) { list_->setCurrentRow(i); break; }
    changing_selection_ = false; update_inspector();
}
void Window::update_summary() {
    std::size_t responsive = 0, cached = 0, missing = 0, route_only = 0, local = 0, passive = 0;
    for (const auto& [address, d] : devices_) {
        (void)address;
        if (d.passive) ++passive;
        if (d.local) ++local;
        else if (d.mark == RefreshMark::missing) ++missing;
        else if (d.responded) ++responsive;
        else if (d.cached) ++cached;
        else if (d.gateway) ++route_only;
    }
    summary_->setText(QStringLiteral("%1 known addresses  |  %2 TCP responses  |  %3 cache-only hints  |  %4 not confirmed  |  %5 local  |  %6 route-only  |  %7 traffic-observed")
        .arg(static_cast<qulonglong>(devices_.size())).arg(static_cast<qulonglong>(responsive)).arg(static_cast<qulonglong>(cached))
        .arg(static_cast<qulonglong>(missing)).arg(static_cast<qulonglong>(local)).arg(static_cast<qulonglong>(route_only)).arg(static_cast<qulonglong>(passive)));
    update_dashboard();
}
QString Window::alias_key_for(const Device& device) const {
    if(!displayed_lan_) return {};
    const auto key=identity::alias_key(displayed_lan_->scope,displayed_lan_->mac.toStdString(),device.mac.toStdString());
    return key?QString::fromStdString(*key):QString{};
}
void Window::device_menu(QMenu& menu, Ip address) {
    if (!devices_.contains(address)) return;
    select(address);
    const auto key = alias_key_for(devices_.at(address));
    auto* action = menu.addAction(QStringLiteral("Edit device alias…"));
    action->setObjectName(QStringLiteral("editDeviceAlias"));
    action->setEnabled(!key.isEmpty());
    connect(action, &QAction::triggered, this, [this, address, key] { edit_alias(address, key); });
    const auto lan = displayed_lan_;
    const auto mac = devices_.at(address).mac;
    // Menu actions must not follow a later selection or a reassigned address.
    const auto current = [this, address, lan, mac] {
        if (displayed_lan_ == lan && devices_.contains(address) && devices_.at(address).mac == mac) return true;
        status_box(this,StatusTone::warning,QStringLiteral("Device changed"),QStringLiteral("The device association changed. Select it again."));
        return false;
    };
    auto* inspect = menu.addAction(QStringLiteral("Inspect services and CVEs…"));
    inspect->setObjectName(QStringLiteral("inspectDeviceServices"));
    inspect->setEnabled(lan && lan->scope.contains(address));
    connect(inspect, &QAction::triggered, this, [this, address, current] {
        if (!current()) return;
        const auto id = inspect_services(address);
        if (!id.isEmpty() && open_cve_) open_cve_(id);
    });
    auto* traffic = menu.addAction(QStringLiteral("Show saved traffic"));
    traffic->setObjectName(QStringLiteral("showDeviceSavedTraffic"));
    connect(traffic, &QAction::triggered, this, [this, address, current] {
        if (current() && open_saved_traffic_) open_saved_traffic_(address);
    });
    auto* asset_history = menu.addAction(QStringLiteral("View scoped asset history..."));
    asset_history->setObjectName(QStringLiteral("showScopedAssetHistory"));
    asset_history->setEnabled(lan.has_value());
    connect(asset_history, &QAction::triggered, this, [this, lan, address, current] {
        if (lan && current()) show_asset_history(this, storage_, asset_lan_scope(*lan), ip_text(address));
    });
    auto* normalized = menu.addAction(QStringLiteral("Preview normalized saved asset..."));
    normalized->setObjectName(QStringLiteral("normalizeSavedAsset"));
    normalized->setEnabled(lan.has_value());
    connect(normalized, &QAction::triggered, this, [this, address, lan, current] {
        if (!lan || !current()) {
            return;
        }
        const auto scope = inventory_key(*lan);
        const auto snapshot = storage_.load(scope);
        if (!snapshot) {
            show_normalized(this, {});
            return;
        }
        QJsonParseError parse_error;
        const auto doc = QJsonDocument::fromJson(QByteArray::fromStdString(snapshot->data), &parse_error);
        if (parse_error.error != QJsonParseError::NoError || !doc.isObject()) {
            show_normalized(this, {});
            return;
        }
        const auto rows = doc.object().value(QStringLiteral("devices")).toArray();
        if (rows.size() > 1024) {
            show_normalized(this, {});
            return;
        }
        for (const auto& row : rows) {
            const auto obj = row.toObject();
            const auto ip = parse_ipv4(obj.value(QStringLiteral("ip")).toString().toStdString());
            if (!ip || *ip != address) {
                continue;
            }
            const auto last = QDateTime::fromString(obj.value(QStringLiteral("last")).toString(), Qt::ISODateWithMs);
            std::optional<std::int64_t> last_ms;
            if (last.isValid()) {
                last_ms = last.toMSecsSinceEpoch();
            }
            show_normalized(this, events::asset({Address{address},
                obj.value(QStringLiteral("mac")).toString().toStdString(),
                obj.value(QStringLiteral("name")).toString().toStdString(),
                obj.value(QStringLiteral("nameSource")).toString().toStdString(),
                obj.value(QStringLiteral("vendor")).toString().toStdString(),
                last_ms, obj.value(QStringLiteral("ever")).toBool()},
                scope.toUtf8().toStdString(), snapshot->time));
            return;
        }
        show_normalized(this, {});
    });
}
void Window::edit_alias(Ip address, const QString& key) {
    if(key.isEmpty()) return;
    // Revalidate the association captured when the context menu opened, not the current selection.
    if(!devices_.contains(address)||alias_key_for(devices_.at(address))!=key) {status_box(this,StatusTone::warning,QStringLiteral("Device changed"),QStringLiteral("The device association changed. Select it again.")); return;}
    bool ok=false;
    const auto name=QInputDialog::getText(this,QStringLiteral("Operator device alias"),QStringLiteral("Name for %1 (last observed MAC %2). Empty removes the alias. This is not verified identity.").arg(ip_text(address),devices_.at(address).mac),QLineEdit::Normal,devices_.at(address).alias,&ok);
    if(!ok) return;
    if(!devices_.contains(address)||alias_key_for(devices_.at(address))!=key) {status_box(this,StatusTone::warning,QStringLiteral("Device changed"),QStringLiteral("The device association changed. Select it again.")); return;}
    if(!storage_.set_device_alias(key,name)) {status_box(this,StatusTone::warning,QStringLiteral("Alias not saved"),QStringLiteral("Use at most 80 printable characters without markup or line breaks. Check portable settings permissions and the 1,024 alias limit.")); return;}
    for(const auto& [ip,d]:devices_) if(alias_key_for(d)==key) sync_device(ip);
    update_inspector();
}
void Window::update_inspector() {
    if (dhcp_import_) dhcp_import_->setEnabled(displayed_lan_.has_value());
    if (dhcp_view_) dhcp_view_->setEnabled(dhcp_lan_.has_value());
    if (dhcp_clear_) dhcp_clear_->setEnabled(dhcp_lan_.has_value());
    if (!selected_) { inspector_->setPlainText(QStringLiteral("Select a discovered address to inspect its evidence.")); return; }
    const auto& d = devices_.at(*selected_);
    QString text = QStringLiteral("Address: %1\nLast resolved hostname: %2\nEvidence: %3\nLast observed MAC: %4\nMAC registrant: %5\nLast TCP response: %6\n\n")
        .arg(ip_text(*selected_), d.hostname.isEmpty() ? QStringLiteral("Unknown") : d.hostname,
             d.local ? QStringLiteral("Local interface") : d.mark == RefreshMark::missing ? QStringLiteral("Not confirmed on latest completed sweep") : d.responded ? QStringLiteral("TCP response observed") : d.cached ? QStringLiteral("Cached ARP hint (may be stale)") : d.historical ? QStringLiteral("Saved snapshot: not live") : d.gateway ? QStringLiteral("Configured route only; not confirmed") : QStringLiteral("Awaiting observation"),
             d.mac.isEmpty() ? QStringLiteral("Unknown") : d.mac, d.manufacturer.isEmpty() ? QStringLiteral("Unknown / not assigned") : d.manufacturer,
             d.last_response.isValid() ? d.last_response.toString(Qt::ISODate) : QStringLiteral("None"));
    text += QStringLiteral("Operator alias: %1 (manual label associated with last observed MAC and LAN; not verified identity)\n\n").arg(d.alias.isEmpty()?QStringLiteral("None"):d.alias);
    if (!d.hostname.isEmpty()) text += QStringLiteral("Hostname source: %1 (not authenticated)\n\n").arg(d.hostname_source.isEmpty()?QStringLiteral("Prior snapshot / unknown"):d.hostname_source);
    if (dhcp_lan_ && displayed_lan_ == dhcp_lan_) {
        const auto it = dhcp_.leases.find(*selected_);
        if (it != dhcp_.leases.end() && it->second.active(static_cast<std::uint64_t>(QDateTime::currentSecsSinceEpoch()))) {
            const auto& lease = it->second;
            const auto* matched = dhcp::match(dhcp_, *selected_, d.mac.toStdString(), static_cast<std::uint64_t>(QDateTime::currentSecsSinceEpoch()));
            text += QStringLiteral("DHCP export claim: %1 · MAC %2 · %3\n%4 · imported UTC %5; not live presence or authenticated identity.\n\n")
                .arg(lease.hostname.empty() ? QStringLiteral("No hostname supplied") : QString::fromStdString(lease.hostname), QString::fromStdString(lease.mac),
                     lease.expiry ? QDateTime::fromSecsSinceEpoch(static_cast<qint64>(lease.expiry), QTimeZone::utc()).toString(Qt::ISODate) : QStringLiteral("No expiry claimed"),
                     matched ? QStringLiteral("Matches last observed MAC") : QStringLiteral("Unassociated: absent or conflicting observed MAC"), dhcp_at_.toString(Qt::ISODate));
        }
    }
    if (d.passive) text += d.passive_source ? QStringLiteral("IPv4 source observed in this capture session (not authenticated identity).\n\n") : QStringLiteral("IPv4 destination mentioned in this capture session; not a response.\n\n");
    text += QStringLiteral("Role: %1\n%2\n\n").arg(kind_text(kind_of(d)), d.gateway ?
        QStringLiteral("From selected-interface default IPv4 route; not proof of physical topology or reachability.") :
        d.local ? QStringLiteral("From the local interface.") : QStringLiteral("Role inferred from hostname and observed open-port hints; not a verified device type."));
    QStringList open, refused;
    for (const auto& [port, outcome] : d.ports) {
        if (outcome == Outcome::open) {
            const auto hint = port_hint(port);
            open << QString::number(port) + QStringLiteral(" (") + QString::fromUtf8(hint.data(), static_cast<qsizetype>(hint.size())) + ')';
        }
        else if (outcome == Outcome::refused) refused << QString::number(port);
    }
    text += QStringLiteral("Open TCP ports (last available observation): %1\nRefused TCP ports (last available observation): %2\n\nPort names are conventional hints, not verified services. MAC registrants and hostnames are not authenticated device identities. No response does not establish that a device is offline.")
        .arg(open.isEmpty() ? QStringLiteral("None observed") : open.join(QStringLiteral(", ")), refused.isEmpty() ? QStringLiteral("None observed") : refused.join(QStringLiteral(", ")));
    if (d.services_at.isValid()) {
        text += QStringLiteral("\n\nSelected-device inspection (session only; UTC %1):\n").arg(d.services_at.toString(Qt::ISODate));
        for (const auto& [port,obs]:d.services) if (obs.outcome==Outcome::open) {
            text+=QString::number(port)+QStringLiteral(" open: ")+ (obs.service.protocol.empty()?QStringLiteral("Unknown service"):QString::fromStdString(obs.service.protocol));
            if(obs.service.product) text+=QStringLiteral(" · ")+QString::fromStdString(obs.service.product->name+" "+obs.service.product->version)+QStringLiteral(" (reported)");
            text+=QLatin1Char('\n');
        }
    }
    if (capture_.active()) {
        const auto it = capture_.traffic().addresses().find(*selected_);
        if (it != capture_.traffic().addresses().end()) {
            const auto& counts = it->second;
            text += QStringLiteral("\n\nCurrent capture session (observed IPv4 only):\nSent: %1 packets / %2 bytes\nReceived: %3 packets / %4 bytes")
                .arg(static_cast<qulonglong>(counts.sent.packets)).arg(static_cast<qulonglong>(counts.sent.bytes))
                .arg(static_cast<qulonglong>(counts.received.packets)).arg(static_cast<qulonglong>(counts.received.bytes));
        } else text += QStringLiteral("\n\nNo traffic for this address observed in the current capture session.");
    }
    inspector_->setPlainText(text);
}
QString Window::inspect_services(Ip address) {
    if(!devices_.contains(address)||!displayed_lan_||!displayed_lan_->scope.contains(address)||!still_available(*displayed_lan_)) {
        status_box(this,StatusTone::warning,QStringLiteral("Inspect services"),QStringLiteral("Select an address on the currently available LAN.")); return {};
    }
    const auto lan=*displayed_lan_; const auto mac=devices_.at(address).mac;
    const auto current=[this,lan,address,mac]{return displayed_lan_&&*displayed_lan_==lan&&devices_.contains(address)&&devices_.at(address).mac==mac&&still_available(lan);};
    ServiceDialog dialog(lan,address,storage_.intelligence_path(),devices_.at(address).services,devices_.at(address).services_at,this,current,storage_.cpe_path(),&storage_,alias_key_for(devices_.at(address)),storage_.asset_history_requested?asset_lan_scope(lan):QString{});
    prepare_accessible_dialog(&dialog);dialog.exec();
    if(current()) {
        devices_.at(address).services=dialog.observations(); devices_.at(address).services_at=dialog.observed_at(); update_inspector();
        return dialog.research_id();
    }
    return {};
}
void Window::begin_refresh() {
    stop_hostnames();
    for (auto& [address, d] : devices_) {
        d.responded = d.cached = false; d.ports.clear();
        if (d.mark == RefreshMark::added) d.mark = RefreshMark::normal;
        // Keep the last completed comparison baseline even when a sweep is stopped.
        sync_device(address);
    }
    update_summary(); update_inspector();
}
void Window::complete_refresh() {
    for (auto& [address, d] : devices_) {
        d.mark = refresh_mark(completed_sweep_, before_sweep_.contains(address), d.local,
                              d.responded, d.cached, d.ever_tcp);
        if (d.gateway && !d.responded && !d.cached && !before_sweep_.contains(address) && !d.ever_tcp) d.mark = RefreshMark::normal;
        sync_device(address);
    }
    before_sweep_.clear();
    for (const auto& [address, d] : devices_) {
        if (d.local || d.responded || d.cached || d.mark == RefreshMark::missing) before_sweep_.insert(address);
    }
    completed_sweep_ = true; scan_->setText(QStringLiteral("Refresh LAN"));
    layout_map(false); update_summary(); update_inspector(); save_inventory();
}
void Window::layout_map(bool reset_camera) {
    std::size_t index = 0;
    qreal top = margin;
    std::optional<Ip> first;
    if (map_layout_->currentIndex() == 1) {
        for (const auto& [address, device] : devices_) if (device.gateway) { first = address; break; }
        if (first) {
            nodes_.at(*first)->setPos(margin + static_cast<qreal>(columns - 1) * step_x / 2, margin);
            top += step_y + 12;
        }
    }
    for (const auto& [address, node] : nodes_) {
        if (first == address) continue;
        node->setPos(margin + static_cast<qreal>(index % columns) * step_x, top + static_cast<qreal>(index / columns) * step_y);
        ++index;
    }
    scene_->setSceneRect(nodes_.empty() ? QRectF(0, 0, 710, 420) :
        QRectF(0, 0, 710, 420).united(scene_->itemsBoundingRect().adjusted(-margin, -margin, margin, margin)));
    if (reset_camera) view_->reset_camera();
}
void Window::refresh_gateway() {
    const auto gateway = approved_ ? default_gateway(*approved_) : std::nullopt;
    for (auto& [address, d] : devices_) {
        if (d.gateway && gateway != address) { d.gateway = false; sync_device(address); }
    }
    if (gateway) {
        ensure(*gateway).gateway = true; update_device(*gateway);
        status_message(gateway_status_,StatusTone::success,QStringLiteral("Gateway at sweep start: %1 (selected-interface route; no traffic links inferred)").arg(ip_text(*gateway)));
    } else {
        status_message(gateway_status_,StatusTone::warning,QStringLiteral("Gateway: unknown or unavailable"));
    }
    // Keep the full single-line status available even when a narrow splitter clips it.
    gateway_status_->setToolTip(gateway_status_->text());
}
void Window::set_mac(Ip address, const QString& mac) {
    const auto normalized = normalize_mac(mac.toStdString());
    if (!normalized) return;
    auto& d = devices_.at(address);
    const auto value = QString::fromStdString(*normalized);
    if (!d.mac.isEmpty() && d.mac != value) { d.hostname.clear(); d.hostname_source.clear(); d.services.clear(); d.services_at={}; }
    d.mac = value;
    d.manufacturer = QString::fromStdString(manufacturers_.lookup(*normalized));
}
bool Window::apply_dhcp(std::string_view bytes) {
    if (!displayed_lan_) return false;
    const auto parsed = dhcp::parse(bytes, displayed_lan_->scope, static_cast<std::uint64_t>(QDateTime::currentSecsSinceEpoch()));
    if (!parsed) return false;
    dhcp_ = *parsed; dhcp_lan_ = displayed_lan_; dhcp_at_ = QDateTime::currentDateTimeUtc();
    dhcp_tick_.start(); refresh_dhcp(); return true;
}
void Window::import_dhcp() {
    if (!displayed_lan_ || !still_available(*displayed_lan_)) return;
    const auto lan = *displayed_lan_;
    if (QMessageBox::question(this, QStringLiteral("Authorize DHCP lease import"),
        QStringLiteral("Import a local dnsmasq IPv4 lease export (absolute Unix expiry timestamps, not lease durations) from a DHCP server you are authorized to administer, for %1? No server contact or credentials. Names and live association are session-only; claims may be stale. Only IP and last observed MAC matches can label an existing card. If scoped asset history was requested, minimal IP/MAC/expiry claims are also retained locally at import time.").arg(scope_text(lan.scope)),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) return;
    storage_.audit_event(audit::Kind::dhcp_approved);
    const auto path = QFileDialog::getOpenFileName(this, QStringLiteral("Choose authorized IPv4 lease export"));
    if (path.isEmpty()) return;
    if (!displayed_lan_ || *displayed_lan_ != lan || !still_available(lan)) return;
    const QFileInfo info(path);
    QFile file(path);
    if (!info.isFile() || info.size() > static_cast<qint64>(dhcp::max_bytes) || !file.open(QIODevice::ReadOnly)) {
        storage_.audit_event(audit::Kind::dhcp_fault);status_box(this,StatusTone::warning, QStringLiteral("Lease import refused"), QStringLiteral("Choose a readable regular file of at most 256 KiB. Previous snapshot retained.")); return;
    }
    const auto data = file.read(static_cast<qint64>(dhcp::max_bytes) + 1);
    if (file.error() != QFileDevice::NoError || !file.atEnd() || !apply_dhcp(std::string_view(data.constData(), static_cast<std::size_t>(data.size())))) {
        storage_.audit_event(audit::Kind::dhcp_fault);
        status_box(this,StatusTone::warning, QStringLiteral("Lease import refused"), QStringLiteral("Invalid, conflicting or unsupported IPv4 dnsmasq lease export. Previous snapshot retained."));
    } else {
        storage_.audit_event(audit::Kind::dhcp_completed);
        if(storage_.asset_history_requested&&dhcp_lan_) {
            std::vector<assets::Observation> rows;const auto at=dhcp_at_.toMSecsSinceEpoch();const auto ref=QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
            for(const auto& [ip,lease]:dhcp_.leases)rows.push_back({asset_lan_scope(*dhcp_lan_).toStdString(),ipv4(ip),lease.mac,{},ref,assets::Kind::dhcp,0,0,0,at,at,static_cast<std::int64_t>(lease.expiry)*1000,0});
            storage_.save_assets(rows);update_dashboard();
        }
    }
}
void Window::clear_dhcp() {
    dhcp_tick_.stop(); dhcp_ = {}; dhcp_lan_.reset(); dhcp_at_ = {};
    refresh_dhcp();
}
void Window::refresh_dhcp() {
    const auto now = static_cast<std::uint64_t>(QDateTime::currentSecsSinceEpoch());
    if (dhcp_lan_) {
        const auto count = std::count_if(dhcp_.leases.begin(), dhcp_.leases.end(), [now](const auto& entry){return entry.second.active(now);});
        status_message(dhcp_status_,dhcp_.ignored?StatusTone::warning:StatusTone::success,QStringLiteral("%1 unexpired DHCP claims · %2 skipped at import · session only").arg(static_cast<qulonglong>(count)).arg(static_cast<qulonglong>(dhcp_.ignored)));
    } else status_message(dhcp_status_,StatusTone::notice,QStringLiteral("No DHCP lease snapshot"));
    for (const auto& [ip, device] : devices_) { (void)device; sync_device(ip, false); }
    update_inspector();
}
void Window::show_dhcp() {
    if (!dhcp_lan_ || displayed_lan_ != dhcp_lan_) return;
    if (!still_available(*dhcp_lan_)) { clear_dhcp(); return; }
    QDialog dialog(this); dialog.setWindowTitle(QStringLiteral("Imported DHCP claims: snapshot")); dialog.resize(800, 520);
    auto* layout = new QVBoxLayout(&dialog);
    auto* text = new QPlainTextEdit(&dialog); text->setReadOnly(true); layout->addWidget(text);
    QString output = QStringLiteral("Scope: %1 · imported UTC %2\nSnapshot view; not live presence. Close and reopen for current expiry/association.\n\n").arg(scope_text(dhcp_lan_->scope), dhcp_at_.toString(Qt::ISODate));
    const auto now = static_cast<std::uint64_t>(QDateTime::currentSecsSinceEpoch());
    for (const auto& [ip, lease] : dhcp_.leases) {
        const auto device = devices_.find(ip);
        const bool matched = device != devices_.end() && dhcp::match(dhcp_, ip, device->second.mac.toStdString(), now);
        output += QStringLiteral("%1 · %2 · %3 · %4 · %5\n").arg(ip_text(ip), QString::fromStdString(lease.mac),
            QString::fromStdString(lease.hostname), lease.expiry ? QDateTime::fromSecsSinceEpoch(static_cast<qint64>(lease.expiry), QTimeZone::utc()).toString(Qt::ISODate) : QStringLiteral("No expiry claimed"),
            !lease.active(now) ? QStringLiteral("Expired") : matched ? QStringLiteral("Last MAC match") : QStringLiteral("Unassociated"));
    }
    text->setPlainText(output);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog); layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject); prepare_accessible_dialog(&dialog);dialog.exec();
}
void Window::load_manufacturers(const QString& path) {
    const QFileInfo info(path);
    if (!info.isFile() || info.size() > 32 * 1024 * 1024) {
        status_message(vendor_status_,StatusTone::warning,QStringLiteral("Invalid manufacturer file (max 32 MiB)")); return;
    }
    std::ifstream input(std::filesystem::path(path.toStdU16String()), std::ios::binary);
    if (!input || !manufacturers_.load(input)) {
        status_message(vendor_status_,StatusTone::error,QStringLiteral("Manufacturer import failed; previous list retained")); return;
    }
    status_message(vendor_status_,StatusTone::success,QStringLiteral("%1 IEEE MAC prefixes loaded").arg(static_cast<qulonglong>(manufacturers_.size())));
    for (auto& [address, d] : devices_) {
        d.manufacturer = QString::fromStdString(manufacturers_.lookup(d.mac.toStdString()));
        nodes_.at(address)->update_device(d);
    }
    update_inspector();
}
void Window::queue_hostname(Ip address) {
    if (!approved_ || !approved_names_ || address == approved_->scope.local || !approved_->scope.contains(address) ||
        !requested_names_.insert(address).second) return;
    name_queue_.push_back(address); pump_hostnames();
}
void Window::pump_hostnames() {
    if (!approved_ || !approved_names_ || !still_available(*approved_)) { stop_hostnames(); return; }
    while (name_lookups_.size()+name_probes_.size() < 4 && !name_queue_.empty()) {
        const auto address=name_queue_.front(); name_queue_.pop_front();
        const auto epoch=name_epoch_; const auto mac=devices_.at(address).mac;
        const auto id=QHostInfo::lookupHost(ip_text(address),this,[this,address,epoch,mac](const QHostInfo& info) {
            if(epoch!=name_epoch_) return;
            name_lookups_.erase(address);
            const auto allowed=[this,address,epoch,mac]{return epoch==name_epoch_&&approved_&&approved_names_&&approved_->scope.contains(address)&&still_available(*approved_)&&devices_.contains(address)&&(mac.isEmpty()||devices_.at(address).mac==mac);};
            if(allowed()) {
                auto name=info.error()==QHostInfo::NoError?info.hostName():QString{};
                if(name.endsWith(QLatin1Char('.'))) name.chop(1);
                if(identity::valid_hostname(name.toStdString())) {auto& d=devices_.at(address); d.hostname=name; d.hostname_source=QStringLiteral("System resolver"); update_device(address);}
                else {
                    auto* probe=new LocalNameProbe(this); name_probes_[address]=probe;
                    probe->start(QHostAddress(approved_->scope.local),address,approved_->index,[this,address,epoch,allowed,probe](NameEvidence evidence){
                        if(epoch!=name_epoch_) return;
                        name_probes_.erase(address); probe->deleteLater();
                        if(allowed()) {auto& d=devices_.at(address); d.hostname=evidence.name; d.hostname_source=evidence.source; update_device(address);}
                        QTimer::singleShot(0,this,[this]{pump_hostnames();});
                    },allowed);
                }
            }
            QTimer::singleShot(0,this,[this]{pump_hostnames();});
        });
        name_lookups_.emplace(address,id);
    }
}
void Window::stop_hostnames() {
    ++name_epoch_;
    for (const auto& [address,id]:name_lookups_) { (void)address; QHostInfo::abortHostLookup(id); }
    for (const auto& [address,probe]:name_probes_) { (void)address; probe->cancel(); probe->deleteLater(); }
    name_probes_.clear(); name_lookups_.clear(); name_queue_.clear(); requested_names_.clear();
}
namespace {
QString inventory_key(const Lan& lan) {
    return lan.name + QLatin1Char('|') + lan.mac + QLatin1Char('|') + ip_text(lan.scope.local) + QLatin1Char('/') + QString::number(lan.scope.prefix);
}
}
void Window::update_mode_button() {
    if(!mode_button_)return;
    mode_button_->setText(storage_.ui_mode==UiMode::simple
        ?QStringLiteral("Simplified")
        :QStringLiteral("Advanced"));
    mode_button_->setToolTip(storage_.ui_mode==UiMode::simple
        ?QStringLiteral("Simplified mode is active. Click to switch to Advanced mode (full technical interface). Same security approvals in both modes.")
        :QStringLiteral("Advanced mode is active. Click to switch to Simplified mode (guided, plain-language screens). Same security approvals in both modes."));
}
void Window::update_simple_dashboard(const dashboard::Snapshot& s) {
    if(!simple_dashboard_)return;
    // Slow-changing cards fed by the retained-store snapshot.
    if(s.stored.history_available){
        const auto open=s.stored.incidents[1],investigating=s.stored.incidents[2];
        simple_problems_status_->setText(open||investigating
            ?QStringLiteral("%1 open · %2 being investigated in retained history").arg(open).arg(investigating)
            :QStringLiteral("No open incidents in retained alert history"));
    }else simple_problems_status_->setText(s.stored.history_state);
    simple_investigate_status_->setText(s.saved_available
        ?QStringLiteral("%1 saved findings to review").arg(dashboard::number(s.saved_rules.total))
        :QStringLiteral("No saved traffic analyzed yet"));
}
void Window::update_dashboard() {
    if (!dashboard_summary_) return;
    if(dashboard_audit_)dashboard_audit_->setText(storage_.audit_status());
    if(asset_status_)asset_status_->setText(storage_.asset_status()+QStringLiteral(" · discovery %1 · capture %2").arg(asset_discovery_&&approved_?QStringLiteral("approved"):QStringLiteral("off"),asset_capture_&&capture_.active()?QStringLiteral("approved"):QStringLiteral("off")));
    dashboard_summary_->setText(summary_->text()); status_message(dashboard_capture_,status_tone(capture_status_),capture_status_text_);
    status_message(dashboard_discovery_,status_tone(status_),status_plain_text(status_));
    status_message(dashboard_storage_,storage_.combined_tone(),QStringLiteral("Raw: %1\nSQLite: %2").arg(storage_.recording_summary(), storage_.index_status.isEmpty() ? QStringLiteral("No saved inventory yet") : storage_.index_status));
    if (!storage_.settings_status.isEmpty()) status_message(dashboard_storage_,storage_.combined_tone(),status_plain_text(dashboard_storage_) + QStringLiteral("\n") + storage_.settings_status);
    if (!capture_.active() && last_traffic_.size() == 4) status_message(dashboard_capture_,status_tone(capture_status_),status_plain_text(dashboard_capture_) + QStringLiteral("\nLast saved capture totals (not live): In %1 B | Out %2 B | LAN %3 B · %4").arg(last_traffic_[0].toString(), last_traffic_[1].toString(), last_traffic_[2].toString(), last_traffic_[3].toString()));
    if(simple_dashboard_&&!simple_dashboard_->isHidden()){
        QStringList now;
        now<< (capture_.active()?QStringLiteral("Currently capturing network traffic"):QStringLiteral("Not capturing network traffic right now"));
        now<< (storage_.recording()?QStringLiteral("Saving captured traffic to this computer"):QStringLiteral("Not saving captured traffic"));
        const auto tone=storage_.combined_tone();
        if(tone>=StatusTone::warning)now<<QStringLiteral("Storage needs attention — open Settings to review");
        status_message(simple_now_,tone>=StatusTone::warning?StatusTone::warning:StatusTone::neutral,now.join(QStringLiteral(" · ")));
        simple_devices_status_->setText(QStringLiteral("%1 known addresses on your network").arg(dashboard::number(devices_.size())));
        simple_storage_status_->setText(QStringLiteral("Recording %1 · %2 completed capture files").arg(
            storage_.recording()?QStringLiteral("on"):QStringLiteral("off"),
            dashboard::number(storage_.completed_segments)));
    }
}
void Window::show_soc_wallboard() {
    if(soc_wallboard_){soc_wallboard_->raise();soc_wallboard_->activateWindow();return;}
    auto* dialog=new QDialog(this);dialog->setAttribute(Qt::WA_DeleteOnClose);dialog->setObjectName(QStringLiteral("socWallboardDialog"));dialog->setWindowTitle(QStringLiteral("KnetSentry local wallboard"));
    auto* layout=new QVBoxLayout(dialog);soc_wall_panel_=new dashboard::Panel(dialog,true);auto* scroll=new QScrollArea(dialog);scroll->setWidgetResizable(true);scroll->setWidget(soc_wall_panel_);layout->addWidget(scroll);soc_wallboard_=dialog;name_input_fields(dialog);
    dialog->showFullScreen();refresh_soc();
}
void Window::refresh_soc(bool force) {
    if(!soc_panel_||!traffic_page_||!alerts_page_||!notice_center_)return;
    const bool simple_visible=simple_dashboard_&&!simple_dashboard_->isHidden();
    const bool visible=soc_panel_->isVisible()||soc_wall_panel_||simple_visible;
    if(!visible&&!force)return;
    const bool presenting=simple_visible||((force||soc_panel_->isVisible())&&!soc_panel_->paused())||(soc_wall_panel_&&!soc_wall_panel_->paused());
    if(!presenting)return;
    // At most one aggregate read in flight, at 15-second intervals or explicit
    // refresh. No read while neither view is visible; acquisition is independent.
    bool due=force||!soc_store_clock_.isValid()||soc_store_clock_.elapsed()>=15000;
    if(due||soc_job_.valid()){
        const auto safe=[](const QString& path){return QFileInfo(path).isFile()&&!QFileInfo(path).isSymLink()?path:QString{};};
        const SocKey key{safe(storage_.alert_history_path()),traffic_page_->dashboard_index_path(),safe(storage_.audit_path()),storage_.index_days};
        if(key!=soc_key_){soc_stored_={};soc_key_=key;soc_store_clock_.invalidate();due=true;}
        if(force&&soc_job_.valid())soc_store_clock_.invalidate();
        if(soc_job_.valid()&&soc_job_.wait_for(std::chrono::seconds(0))==std::future_status::ready){
            try{auto result=soc_job_.get();if(soc_job_key_==key)soc_stored_=std::move(result);}catch(const std::exception&){soc_stored_={};soc_stored_.history_state=soc_stored_.packet_state=soc_stored_.catalog_state=QStringLiteral("Aggregate read failed");}
        }
        if(due&&!soc_job_.valid()){
            soc_store_clock_.start();soc_job_key_=key;
            std::size_t checked=0,unready=0;
            for(const auto* pool:{&storage_.raw,&storage_.indexed})for(std::size_t i=0;i<std::min<std::size_t>(8,pool->size());++i){++checked;if(storage_.volume_tone((*pool)[i],pool==&storage_.raw)>=StatusTone::warning)++unready;}
            soc_volume_warning_=unready!=0;
            soc_volume_health_=QStringLiteral("%1/%2 sampled locations ready at %3 MiB reserve%4").arg(checked-unready).arg(checked).arg(storage_.reserve_mib).arg(storage_.raw.size()>8||storage_.indexed.size()>8?QStringLiteral(" · partial (8 per role)"):QString{});

            const auto [history,packets,audit_store,days]=key;
            const auto cutoff=days>0?std::max<qint64>(0,QDateTime::currentMSecsSinceEpoch()-static_cast<qint64>(days)*86400000)*1000:0;
            if(history.isEmpty()&&packets.isEmpty()&&audit_store.isEmpty())soc_stored_=dashboard::read_stored({},{},{},cutoff);
            else try{soc_job_=std::async(std::launch::async,[history,packets,audit_store,cutoff]{return dashboard::read_stored(history.toUtf8().toStdString(),packets.toUtf8().toStdString(),audit_store.toUtf8().toStdString(),cutoff);});}
            catch(const std::exception&){soc_stored_={};soc_stored_.history_state=soc_stored_.packet_state=soc_stored_.catalog_state=QStringLiteral("Aggregate worker unavailable");}
        }
    }
    dashboard::Snapshot s;s.at=QDateTime::currentMSecsSinceEpoch();s.active=capture_.active();s.measured=s.active&&soc_sample_clock_.isValid()&&soc_sample_clock_.elapsed()<=3000;
    s.source=s.active?capture_source_text_:QStringLiteral("No active source");
    const auto mode=capture_session_metadata_.value(QStringLiteral("mode")).toString();
    s.mode=!s.active?QStringLiteral("No active input"):mode==QStringLiteral("inline_bridge")?QStringLiteral("Inline bridge"):mode==QStringLiteral("dedicated_receive")?QStringLiteral("Dedicated receive input"):mode==QStringLiteral("ordinary_host")?QStringLiteral("Ordinary host input"):QStringLiteral("Input mode unknown");
    s.measurement=s.measured?QStringLiteral("Last live sample %1 ms ago").arg(soc_sample_clock_.elapsed()):QStringLiteral("Live measurement unavailable");
    s.scope=s.active?QStringLiteral("IPv4: %1 · IPv6: %2").arg(capture_session_metadata_.value(QStringLiteral("scope")).toString(),capture_session_metadata_.value(QStringLiteral("ipv6_scopes")).toString().isEmpty()?QStringLiteral("none supported"):capture_session_metadata_.value(QStringLiteral("ipv6_scopes")).toString()):QStringLiteral("Discovery and retained history are separate");
    std::size_t responded=0,missing=0,cache=0,passive=0,historical=0;
    for(const auto& [address,device]:devices_){(void)address;if(device.responded)++responded;if(device.mark==RefreshMark::missing)++missing;if(device.cached&&!device.responded)++cache;if(device.passive)++passive;if(device.historical)++historical;}
    s.inventory=QStringLiteral("%1 known addresses (not verified assets)\n%2 TCP response · %3 cache hint · %4 not confirmed\n%5 traffic-observed · %6 historical flags (may overlap)").arg(dashboard::number(devices_.size()),dashboard::number(responded),dashboard::number(cache),dashboard::number(missing),dashboard::number(passive),dashboard::number(historical));
    const auto detector=alerts_page_->detection()->snapshot();const auto flows=traffic_page_->flows()->counters();
    s.flow=QStringLiteral("%1 retained flow tuples · %2 created · %3 evicted (%4)").arg(dashboard::number(flows.retained),dashboard::number(flows.created),dashboard::number(flows.evicted),s.active?QStringLiteral("session"):QStringLiteral("last session / not live"));
    s.alerts=QStringLiteral("%1 emitted · %2 retained review alerts · %3 evicted (%4)").arg(dashboard::number(detector.counters.emitted),dashboard::number(detector.counters.retained),dashboard::number(detector.counters.evicted),s.active?QStringLiteral("session"):QStringLiteral("last session / not live"));
    if(s.measured)for(const auto& row:detector.rows){const auto id=rule_id(row.rule);if(known_rule(id))s.live_rules.add(definition(id).key,{});}
    if(alerts_page_->dashboard_findings_available()){
        s.saved_available=true;
        for(const auto& event:alerts_page_->explorer_findings())if(const auto* f=std::get_if<events::FindingData>(&event.payload))s.saved_rules.add(f->rule_key,event.time.epoch_ms);
        s.findings=QStringLiteral("%1 displayed saved findings · current bounded report").arg(s.saved_rules.total);
    }else s.findings=QStringLiteral("Saved findings: report unavailable / not analyzed");
    const auto& stats=capture_.stats();const auto& queue=capture_.queue_stats();
    s.health=s.measured?QStringLiteral("Kernel drops: %1 · rejected: %2\nQueue: %3 frames · dropped: %4 · poll budget hits: %5 · invalid metadata: %6 · provenance: %7").arg(stats.kernel_drops?QString::number(*stats.kernel_drops):QStringLiteral("unknown"),dashboard::number(stats.rejected),dashboard::number(queue.items),dashboard::number(queue.dropped),dashboard::number(stats.full_batches),dashboard::number(stats.invalid_recording_metadata),capture_provenance_gap_?QStringLiteral("gap"):QStringLiteral("no gap reported")):QStringLiteral("Live health counters: unavailable / stale");
    s.health_tone=storage_.combined_tone()>=StatusTone::warning?storage_.combined_tone():(soc_volume_warning_||(s.measured&&(!stats.kernel_drops||*stats.kernel_drops||queue.dropped||stats.rejected||stats.full_batches||stats.invalid_recording_metadata||capture_provenance_gap_))?StatusTone::warning:StatusTone::neutral);
    s.recording=QStringLiteral("Recording: %1 · written %2 · missed %3 · completed segments %4").arg(storage_.recording()?QStringLiteral("active"):QStringLiteral("off"),dashboard::number(storage_.written_packets),dashboard::number(storage_.missed),dashboard::number(storage_.completed_segments));
    s.storage=QStringLiteral("Configured locations: %1 raw / %2 indexed · %3").arg(storage_.raw.size()).arg(storage_.indexed.size()).arg(!storage_.configuration_ok()?QStringLiteral("configuration refused"):storage_.combined_tone()>=StatusTone::warning?QStringLiteral("review storage status"):QStringLiteral("see Settings for availability"));
    if(s.measured){const auto& traffic=capture_.traffic();for(std::size_t i=0;i<4;++i){s.packet_protocols[i]=traffic.protocols[i].packets;s.packet_bytes[i]=traffic.protocols[i].bytes;}s.series=soc_series_;}
    s.storage+=QStringLiteral("\n")+soc_volume_health_;
    s.stored=soc_stored_;s.packet_scope=std::get<1>(soc_key_);s.notices=notice_center_->dashboard_summary();
    if(force||soc_panel_->isVisible())soc_panel_->present(s);
    if(soc_wall_panel_){s.source.clear();s.scope.clear();s.packet_scope.clear();soc_wall_panel_->present(s);}
    if(simple_visible)update_simple_dashboard(s);
}
void Window::observe_asset(Ip address,assets::Kind kind,const QString& mac) {
    if(!asset_discovery_||!storage_.asset_history_requested||!approved_||!approved_->scope.contains(address))return;
    const auto key=std::make_tuple(address,kind,mac.toStdString());
    if(asset_seen_.contains(key))return;
    if(asset_seen_.size()>=4096){storage_.asset_gap();return;}
    const auto at=QDateTime::currentMSecsSinceEpoch();
    assets::Observation row{asset_lan_scope(*approved_).toStdString(),ipv4(address),mac.toStdString(),{},asset_sweep_.toStdString(),kind,0,0,0,at,at,0,0};
    if(!assets::valid(row)){storage_.asset_gap();return;}
    asset_seen_.insert(key);asset_pending_.push_back(std::move(row));
    if(asset_pending_.size()==assets::batch_limit)flush_assets();
}
void Window::flush_assets() {
    if(asset_pending_.empty())return;
    storage_.save_assets(asset_pending_);asset_pending_.clear();
}
void Window::checkpoint_assets() {
    if(!asset_capture_||!storage_.asset_history_requested||asset_capture_scope_.isEmpty())return;
    const auto snapshot=traffic_page_->flows()->snapshot();if(!snapshot)return;
    if(snapshot->counters.retained>snapshot->rows.size()||snapshot->counters.evicted||snapshot->counters.expired||snapshot->counters.unclassified)storage_.asset_gap();
    std::vector<assets::Observation> rows;const auto now=QDateTime::currentMSecsSinceEpoch();
    for(const auto& flow:snapshot->rows){
        auto row=assets::sampled_flow(asset_capture_scope_.toStdString(),capture_session_id_.toStdString(),flow,asset_capture_start_,now);
        if(row)rows.push_back(std::move(*row));else storage_.asset_gap();
    }
    storage_.save_assets(rows);
}
void Window::save_inventory() {
    if (!dirty_ || !displayed_lan_ || restoring_ || devices_.empty()) return;
    QJsonArray rows;
    for (const auto& [ip, d] : devices_) {
        QJsonArray ports_json;
        for (const auto& [port, result] : d.ports) ports_json.append(QJsonArray{static_cast<int>(port), static_cast<int>(result)});
        rows.append(QJsonObject{{QStringLiteral("ip"), ip_text(ip)}, {QStringLiteral("name"), d.hostname}, {QStringLiteral("nameSource"), d.hostname_source}, {QStringLiteral("mac"), d.mac}, {QStringLiteral("vendor"), d.manufacturer}, {QStringLiteral("last"), d.last_response.toString(Qt::ISODateWithMs)}, {QStringLiteral("ever"), d.ever_tcp}, {QStringLiteral("ports"), ports_json}});
    }
    QJsonObject snapshot{{QStringLiteral("devices"), rows}};
    if (capture_.active()) { const auto& t = capture_.traffic(); last_traffic_ = QJsonArray{QString::number(static_cast<qulonglong>(t.inbound.bytes)), QString::number(static_cast<qulonglong>(t.outbound.bytes)), QString::number(static_cast<qulonglong>(t.local.bytes)), QDateTime::currentDateTimeUtc().toString(Qt::ISODate)}; }
    snapshot.insert(QStringLiteral("observedBytes"), last_traffic_);
    if (storage_.save(inventory_key(*displayed_lan_), QJsonDocument(snapshot).toJson(QJsonDocument::Compact))) dirty_ = false;
    update_dashboard();
}
void Window::restore_inventory() {
    const int index = interfaces_->currentIndex();
    if (index < 0 || static_cast<std::size_t>(index) >= lans_.size()) return;
    const auto& lan = lans_[static_cast<std::size_t>(index)]; const auto snapshot = storage_.load(inventory_key(lan));
    if (!snapshot) return;
    const auto object = QJsonDocument::fromJson(QByteArray::fromStdString(snapshot->data)).object();
    const auto rows = object.value(QStringLiteral("devices")).toArray();
    if (rows.isEmpty() || rows.size() > 1024) return;
    restoring_ = true; displayed_lan_ = lan; last_traffic_ = object.value(QStringLiteral("observedBytes")).toArray();
    for (const auto& row : rows) {
        const auto d = row.toObject(); const auto ip = parse_ipv4(d.value(QStringLiteral("ip")).toString().toStdString());
        if (!ip || !lan.scope.contains(*ip) || devices_.contains(*ip)) continue;
        auto& device = ensure(*ip); device.historical = true; device.ever_tcp = d.value(QStringLiteral("ever")).toBool();
        device.hostname = d.value(QStringLiteral("name")).toString().left(253);
        device.hostname_source = d.value(QStringLiteral("nameSource")).toString().left(80);
        const auto mac = normalize_mac(d.value(QStringLiteral("mac")).toString().toStdString()); if (mac) device.mac = QString::fromStdString(*mac);
        device.manufacturer = d.value(QStringLiteral("vendor")).toString().left(256);
        device.last_response = QDateTime::fromString(d.value(QStringLiteral("last")).toString(), Qt::ISODateWithMs);
        const auto ports_json = d.value(QStringLiteral("ports")).toArray();
        if (ports_json.size() <= 64) for (const auto& entry : ports_json) { const auto pair = entry.toArray(); if (pair.size() != 2) continue; const auto port = pair[0].toInt(), outcome = pair[1].toInt(); if (port > 0 && port <= 65535 && (outcome == static_cast<int>(Outcome::open) || outcome == static_cast<int>(Outcome::refused))) device.ports[static_cast<quint16>(port)] = static_cast<Outcome>(outcome); }
        before_sweep_.insert(*ip); sync_device(*ip);
    }
    completed_sweep_ = !devices_.empty(); restoring_ = false; dirty_ = false;
    if (completed_sweep_) { scan_->setText(QStringLiteral("Refresh LAN")); layout_map(true); scope_label_->setText(QStringLiteral("Saved snapshot: ") + scope_text(lan.scope)); status_message(status_,StatusTone::notice,QStringLiteral("Saved addresses restored; not live. Approve discovery or capture to refresh.")); storage_.index_status = QStringLiteral("Restored saved inventory"); storage_.index_tone=StatusTone::notice; }
    update_summary(); update_inspector();
}

}
