// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "window.hpp"
#include <QApplication>
#include <QGraphicsScene>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QMessageBox>
#include <QPainter>
#include <QSplitter>
#include <QWheelEvent>
#include <QSignalBlocker>
#include <QStyle>
#include <QFont>
#include <QStringList>
#include <QVariant>
#include <QPalette>
#include <algorithm>

namespace ks {
static QString ip_text(Ip address) { return QString::fromStdString(ipv4(address)); }
static QString scope_text(const Scope& scope) {
    return ip_text(scope.network) + '/' + QString::number(scope.prefix);
}
MapView::MapView(QGraphicsScene* scene, QWidget* parent) : QGraphicsView(scene, parent) {
    setDragMode(QGraphicsView::ScrollHandDrag);
    setTransformationAnchor(QGraphicsView::AnchorUnderMouse);
    setRenderHint(QPainter::Antialiasing);
    setViewportUpdateMode(QGraphicsView::MinimalViewportUpdate);
    setBackgroundBrush(palette().brush(QPalette::Base));
}
void MapView::wheelEvent(QWheelEvent* event) {
    const qreal factor = event->angleDelta().y() > 0 ? 1.15 : 1.0 / 1.15;
    const qreal next = transform().m11() * factor;
    if (next >= 0.15 && next <= 3.0) scale(factor, factor);
    event->accept();
}
DeviceNode::DeviceNode(Ip address) : address_(address) {
    setFlags(ItemIsMovable | ItemIsSelectable);
    setCursor(Qt::OpenHandCursor);
}
QRectF DeviceNode::boundingRect() const { return {-2, -2, 170, 90}; }
void DeviceNode::update_device(const Device& device) {
    confirmed_ = device.local || device.responded;
    state_ = device.local ? QStringLiteral("This computer") :
        device.responded ? QStringLiteral("TCP response observed") : QStringLiteral("Cached ARP neighbor");
    update();
}
void DeviceNode::paint(QPainter* p, const QStyleOptionGraphicsItem*, QWidget*) {
    const auto pal = QApplication::palette();
    const auto fg = pal.color(QPalette::Text);
    const auto accent = pal.color(QPalette::Highlight);
    p->setPen(QPen(isSelected() ? accent : pal.color(QPalette::Mid), isSelected() ? 2 : 1));
    p->setBrush(pal.color(QPalette::AlternateBase));
    p->drawRoundedRect(QRectF(0, 0, 166, 86), 8, 8);
    p->setPen(QPen(confirmed_ ? accent : fg, 2));
    p->setBrush(Qt::NoBrush);
    p->drawRoundedRect(QRectF(12, 12, 30, 22), 3, 3);
    p->drawLine(QPointF(27, 34), QPointF(27, 41));
    p->drawLine(QPointF(19, 41), QPointF(35, 41));
    p->setPen(fg);
    auto font = p->font(); font.setBold(true); p->setFont(font);
    p->drawText(QRectF(50, 8, 110, 32), Qt::AlignVCenter | Qt::AlignLeft, ip_text(address_));
    font.setBold(false); p->setFont(font);
    p->drawText(QRectF(10, 47, 146, 30), static_cast<int>(Qt::AlignCenter) | static_cast<int>(Qt::TextWordWrap), state_);
}
Window::Window() {
    setWindowTitle(QStringLiteral("KnetSentry — Network map"));
    resize(1100, 680);
    auto* root = new QWidget(this);
    auto* layout = new QVBoxLayout(root);
    auto* title = new QLabel(QStringLiteral("Network map"), root);
    auto title_font = title->font(); title_font.setPointSize(std::max(10, title_font.pointSize()) + 6); title_font.setBold(true); title->setFont(title_font);
    layout->addWidget(title);
    auto* controls = new QHBoxLayout;
    interfaces_ = new QComboBox(root);
    auto* reload = new QPushButton(QStringLiteral("Refresh interfaces"), root);
    scan_ = new QPushButton(QStringLiteral("Discover LAN"), root);
    stop_ = new QPushButton(QStringLiteral("Stop"), root);
    stop_->setEnabled(false);
    controls->addWidget(interfaces_, 1); controls->addWidget(reload); controls->addWidget(scan_); controls->addWidget(stop_);
    layout->addLayout(controls);
    auto* options = new QHBoxLayout;
    auto_scan_ = new QCheckBox(QStringLiteral("Repeat every 2 minutes"), root);
    auto_scan_->setChecked(true);
    scope_label_ = new QLabel(QStringLiteral("No network approved"), root);
    options->addWidget(auto_scan_); options->addStretch(); options->addWidget(scope_label_);
    layout->addLayout(options);
    summary_ = new QLabel(root); layout->addWidget(summary_);
    status_ = new QLabel(QStringLiteral("Choose your LAN and select Discover LAN. No network traffic is generated until you approve."), root);
    status_->setWordWrap(true); layout->addWidget(status_);
    progress_ = new QProgressBar(root); progress_->setRange(0, 1); progress_->setValue(0); layout->addWidget(progress_);
    auto* split = new QSplitter(root);
    auto* map_panel = new QWidget(split);
    auto* map_layout = new QVBoxLayout(map_panel); map_layout->setContentsMargins(0, 0, 0, 0);
    auto* map_toolbar = new QHBoxLayout;
    map_toolbar->addWidget(new QLabel(QStringLiteral("Observed addresses · no inferred links"), map_panel));
    map_toolbar->addStretch();
    auto* fit = new QPushButton(QStringLiteral("Fit map"), map_panel); map_toolbar->addWidget(fit); map_layout->addLayout(map_toolbar);
    scene_ = new QGraphicsScene(this); scene_->setSceneRect(0, 0, 720, 420);
    view_ = new MapView(scene_, map_panel); map_layout->addWidget(view_, 1);
    auto* right = new QWidget(split);
    auto* right_layout = new QVBoxLayout(right); right_layout->setContentsMargins(0, 0, 0, 0);
    right_layout->addWidget(new QLabel(QStringLiteral("Addresses"), right));
    list_ = new QListWidget(right); right_layout->addWidget(list_, 1);
    right_layout->addWidget(new QLabel(QStringLiteral("Selected device"), right));
    inspector_ = new QPlainTextEdit(right); inspector_->setReadOnly(true); right_layout->addWidget(inspector_, 1);
    split->addWidget(map_panel); split->addWidget(right); split->setStretchFactor(0, 3); split->setStretchFactor(1, 1);
    split->setSizes({750, 280}); layout->addWidget(split, 1);
    auto* footer = new QLabel(QStringLiteral("IPv4 discovery only · TCP responses and Linux ARP cache hints · Passive traffic capture is not yet enabled."), root);
    footer->setWordWrap(true); layout->addWidget(footer);
    setCentralWidget(root);
    connect(reload, &QPushButton::clicked, this, [this] { cancel(); reset_map(); reload_lans(); });
    connect(interfaces_, &QComboBox::currentIndexChanged, this, [this](int) { cancel(); reset_map(); });
    connect(scan_, &QPushButton::clicked, this, [this] { approve(); });
    connect(stop_, &QPushButton::clicked, this, [this] { cancel(); });
    connect(auto_scan_, &QCheckBox::toggled, this, [this](bool checked) {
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
        if (item && !changing_selection_) select(item->data(Qt::UserRole).toUInt());
    });
    repeat_.setSingleShot(true); repeat_.setInterval(120000);
    connect(&repeat_, &QTimer::timeout, this, [this] { if (approved_) start_scan(); });
    scanner_.observed = [this](Target target, Outcome outcome) {
        if (outcome == Outcome::unknown) return;
        auto& d = ensure(target.address); d.responded = true; d.last_response = QDateTime::currentDateTime();
        d.ports[target.port] = outcome; update_device(target.address);
    };
    scanner_.neighbor = [this](const Neighbor& neighbor) {
        auto& d = ensure(neighbor.address); d.cached = true; d.mac = QString::fromStdString(neighbor.mac); update_device(neighbor.address);
    };
    scanner_.progress = [this](std::size_t done, std::size_t total) {
        progress_->setRange(0, static_cast<int>(total)); progress_->setValue(static_cast<int>(done));
    };
    scanner_.finished = [this](bool complete, const QString& reason) {
        scan_->setEnabled(interfaces_->count() > 0); status_->setText(reason);
        if (complete && approved_ && auto_scan_->isChecked()) repeat_.start();
        else if (!complete) {
            if (approved_) scope_label_->setText(QStringLiteral("Snapshot: ") + scope_text(approved_->scope));
            approved_.reset();
        }
        stop_->setEnabled(approved_.has_value());
    };
    reload_lans(); update_summary(); update_inspector();
}
Window::~Window() { scanner_.finished = {}; scanner_.stop(); }
bool Window::empty_on_start() const { return devices_.empty() && nodes_.empty() && !approved_ && !scanner_.running(); }
void Window::reload_lans() {
    const QSignalBlocker blocker(interfaces_);
    lans_ = available_lans(); interfaces_->clear();
    for (const auto& lan : lans_) interfaces_->addItem(lan.label + QStringLiteral(" — ") + ip_text(lan.scope.local) + QStringLiteral("  (") + scope_text(lan.scope) + ')');
    scan_->setEnabled(!lans_.empty());
    if (lans_.empty()) status_->setText(QStringLiteral("No supported private IPv4 /22–/30 interface found. Check your network connection."));
}
void Window::approve() {
    const int index = interfaces_->currentIndex();
    if (index < 0 || static_cast<std::size_t>(index) >= lans_.size()) return;
    const auto lan = lans_[static_cast<std::size_t>(index)];
    const auto text = QStringLiteral("Discover devices on %1 using %2?\n\nKnetSentry will attempt TCP connections to six common ports on usable addresses in this private subnet, and read available local ARP cache hints. No application payloads are sent. Only approve a network you own or are authorized to assess.\n\nIf repeat is enabled, discovery runs again two minutes after each completed sweep, until Stop or application exit.")
        .arg(scope_text(lan.scope), lan.label);
    if (QMessageBox::question(this, QStringLiteral("Approve LAN discovery"), text, QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) return;
    cancel(); reset_map(); approved_ = lan; start_scan();
}
void Window::start_scan() {
    if (!approved_) return;
    if (!scanner_.start(*approved_)) { cancel(); status_->setText(QStringLiteral("Selected interface is no longer available. Refresh interfaces and approve again.")); return; }
    auto& self = ensure(approved_->scope.local); self.local = true; self.mac = approved_->mac; update_device(approved_->scope.local);
    scope_label_->setText(scope_text(approved_->scope));
    scan_->setEnabled(false); stop_->setEnabled(true);
    status_->setText(QStringLiteral("Discovering authorized LAN… devices appear as evidence arrives."));
}
void Window::cancel() {
    repeat_.stop();
    if (approved_) scope_label_->setText(QStringLiteral("Snapshot: ") + scope_text(approved_->scope));
    approved_.reset(); scanner_.stop();
    stop_->setEnabled(false);
    scan_->setEnabled(interfaces_->count() > 0);
    status_->setText(QStringLiteral("Discovery stopped. Previously observed addresses are a snapshot, not live status."));
}
void Window::reset_map() {
    changing_selection_ = true; selected_.reset(); nodes_.clear(); devices_.clear(); scene_->clear(); list_->clear();
    scene_->setSceneRect(0, 0, 720, 420); view_->resetTransform(); changing_selection_ = false;
    scope_label_->setText(QStringLiteral("No network approved"));
    update_summary(); update_inspector();
}
Device& Window::ensure(Ip address) {
    auto [it, created] = devices_.try_emplace(address);
    if (created) {
        auto* node = new DeviceNode(address);
        const auto index = nodes_.size();
        node->setPos(14 + static_cast<qreal>(index % 4) * 180, 14 + static_cast<qreal>(index / 4) * 100);
        scene_->addItem(node); nodes_.emplace(address, node);
        scene_->setSceneRect(scene_->sceneRect().united(scene_->itemsBoundingRect().adjusted(-12, -12, 12, 12)));
        auto* row = new QListWidgetItem(ip_text(address), list_); row->setData(Qt::UserRole, address);
        if (!selected_) select(address);
    }
    return it->second;
}
void Window::update_device(Ip address) {
    nodes_.at(address)->update_device(devices_.at(address)); update_summary();
    if (selected_ == address) update_inspector();
}
void Window::select(Ip address) {
    if (!nodes_.contains(address)) return;
    changing_selection_ = true; selected_ = address; scene_->clearSelection(); nodes_.at(address)->setSelected(true);
    for (int i = 0; i < list_->count(); ++i) if (list_->item(i)->data(Qt::UserRole).toUInt() == address) { list_->setCurrentRow(i); break; }
    changing_selection_ = false; update_inspector();
}
void Window::update_summary() {
    std::size_t responsive = 0, cached = 0;
    for (const auto& [address, d] : devices_) { (void)address; if (d.responded) ++responsive; else if (d.cached) ++cached; }
    summary_->setText(QStringLiteral("%1 observed addresses  |  %2 addresses with TCP responses  |  %3 cache-only hints").arg(static_cast<qulonglong>(devices_.size())).arg(static_cast<qulonglong>(responsive)).arg(static_cast<qulonglong>(cached)));
}
void Window::update_inspector() {
    if (!selected_) { inspector_->setPlainText(QStringLiteral("Select a discovered address to inspect its evidence.")); return; }
    const auto& d = devices_.at(*selected_);
    QString text = QStringLiteral("Address: %1\nEvidence: %2\nMAC: %3\nLast TCP response: %4\n\n")
        .arg(ip_text(*selected_), d.local ? QStringLiteral("Local interface") : d.responded ? QStringLiteral("TCP response observed") : QStringLiteral("Cached ARP hint (may be stale)"),
             d.mac.isEmpty() ? QStringLiteral("Unknown") : d.mac, d.last_response.isValid() ? d.last_response.toString(Qt::ISODate) : QStringLiteral("None"));
    QStringList open, refused;
    for (const auto& [port, outcome] : d.ports) {
        if (outcome == Outcome::open) open << QString::number(port);
        else if (outcome == Outcome::refused) refused << QString::number(port);
    }
    text += QStringLiteral("Last observed open TCP ports: %1\nLast observed refused TCP ports: %2\n\nPort state is not a verified service identity. No response does not establish that a device is offline.")
        .arg(open.isEmpty() ? QStringLiteral("None observed") : open.join(QStringLiteral(", ")), refused.isEmpty() ? QStringLiteral("None observed") : refused.join(QStringLiteral(", ")));
    inspector_->setPlainText(text);
}
}
