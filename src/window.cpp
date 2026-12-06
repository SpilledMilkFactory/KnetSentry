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
#include <QContextMenuEvent>
#include <QMenu>
#include <QScrollBar>
#include <QFileDialog>
#include <QFileInfo>
#include <QHostInfo>
#include <QFontMetrics>
#include <QColor>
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
    const qreal factor = event->angleDelta().y() > 0 ? 1.15 : 1.0 / 1.15;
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
    if (itemAt(event->pos())) { QGraphicsView::contextMenuEvent(event); return; }
    QMenu menu(this);
    auto* reset = menu.addAction(QStringLiteral("Reset map layout and view"));
    if (menu.exec(event->globalPos()) == reset && reset_layout) reset_layout();
    event->accept();
}
DeviceNode::DeviceNode(Ip address) : address_(address) {
    setFlags(ItemIsMovable | ItemIsSelectable);
    setCursor(Qt::OpenHandCursor);
}
QRectF DeviceNode::boundingRect() const { return {-3, -3, 172, 118}; }
void DeviceNode::update_device(const Device& device) {
    confirmed_ = device.local || device.responded;
    mark_ = device.mark;
    hostname_ = device.hostname;
    manufacturer_ = device.manufacturer;
    state_ = device.local ? QStringLiteral("This computer") :
        mark_ == RefreshMark::missing ? QStringLiteral("Not confirmed this sweep") :
        device.responded ? QStringLiteral("TCP response observed") :
        device.cached ? QStringLiteral("Cached ARP hint") : QStringLiteral("Awaiting observation");
    update();
}
void DeviceNode::paint(QPainter* p, const QStyleOptionGraphicsItem*, QWidget*) {
    const auto pal = QApplication::palette();
    const auto fg = pal.color(QPalette::Text);
    const auto accent = pal.color(QPalette::Highlight);
    const auto border = mark_ == RefreshMark::added ? QColor(235, 191, 25) :
        mark_ == RefreshMark::missing ? QColor(128, 128, 128) :
        isSelected() ? accent : pal.color(QPalette::Mid);
    p->setPen(QPen(border, mark_ != RefreshMark::normal ? 3 : isSelected() ? 2 : 1));
    p->setBrush(pal.color(QPalette::AlternateBase));
    p->drawRoundedRect(QRectF(0, 0, 166, 112), 8, 8);
    if (isSelected() && mark_ != RefreshMark::normal) {
        p->setPen(QPen(accent, 1)); p->setBrush(Qt::NoBrush);
        p->drawRoundedRect(QRectF(4, 4, 158, 104), 6, 6);
    }
    p->setPen(QPen(confirmed_ ? accent : fg, 2));
    p->setBrush(Qt::NoBrush);
    p->drawRoundedRect(QRectF(12, 12, 30, 22), 3, 3);
    p->drawLine(QPointF(27, 34), QPointF(27, 41));
    p->drawLine(QPointF(19, 41), QPointF(35, 41));
    p->setPen(fg);
    auto font = p->font(); font.setBold(true); p->setFont(font);
    p->drawText(QRectF(50, 8, 110, 32), Qt::AlignVCenter | Qt::AlignLeft, ip_text(address_));
    font.setBold(false); p->setFont(font);
    const QFontMetrics metrics(font);
    p->drawText(QRectF(10, 46, 146, 22), Qt::AlignCenter,
                metrics.elidedText(!hostname_.isEmpty() ? hostname_ : !manufacturer_.isEmpty() ? manufacturer_ : QStringLiteral("Unknown hostname"), Qt::ElideRight, 146));
    p->drawText(QRectF(10, 70, 146, 36), static_cast<int>(Qt::AlignCenter) | static_cast<int>(Qt::TextWordWrap), state_);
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
    resolve_names_ = new QCheckBox(QStringLiteral("Resolve hostnames"), root);
    resolve_names_->setChecked(true);
    resolve_names_->setToolTip(QStringLiteral("Uses your system resolver; queries can leave the LAN."));
    options->addWidget(auto_scan_); options->addWidget(resolve_names_); options->addStretch(); options->addWidget(scope_label_);
    layout->addLayout(options);
    summary_ = new QLabel(root); layout->addWidget(summary_);
    status_ = new QLabel(QStringLiteral("Choose your LAN and select Discover LAN. No network traffic is generated until you approve."), root);
    status_->setWordWrap(true); layout->addWidget(status_);
    progress_ = new QProgressBar(root); progress_->setRange(0, 1); progress_->setValue(0); layout->addWidget(progress_);
    auto* split = new QSplitter(root);
    auto* map_panel = new QWidget(split);
    auto* map_layout = new QVBoxLayout(map_panel); map_layout->setContentsMargins(0, 0, 0, 0);
    auto* map_toolbar = new QHBoxLayout;
    auto* legend = new QLabel(QStringLiteral("Yellow: new · Grey: not confirmed"), map_panel);
    legend->setToolTip(QStringLiteral("Grey does not prove a device is offline. Right-click blank map space to reset."));
    map_toolbar->addWidget(legend);
    map_toolbar->addStretch();
    auto* fit = new QPushButton(QStringLiteral("Fit map"), map_panel); map_toolbar->addWidget(fit); map_layout->addLayout(map_toolbar);
    scene_ = new QGraphicsScene(this); scene_->setSceneRect(0, 0, 720, 420);
    view_ = new MapView(scene_, map_panel); view_->reset_layout = [this] { layout_map(true); }; map_layout->addWidget(view_, 1);
    auto* right = new QWidget(split);
    auto* right_layout = new QVBoxLayout(right); right_layout->setContentsMargins(0, 0, 0, 0);
    right_layout->addWidget(new QLabel(QStringLiteral("Addresses"), right));
    list_ = new QListWidget(right); right_layout->addWidget(list_, 1);
    auto* vendor_button = new QPushButton(QStringLiteral("Load manufacturer list…"), right);
    vendor_status_ = new QLabel(QStringLiteral("No manufacturer list loaded"), right);
    vendor_status_->setWordWrap(true);
    right_layout->addWidget(vendor_button); right_layout->addWidget(vendor_status_);
    connect(vendor_button, &QPushButton::clicked, this, [this] {
        const auto path = QFileDialog::getOpenFileName(this, QStringLiteral("Load local IEEE OUI text list"), {}, QStringLiteral("Text files (*.txt);;All files (*)"));
        if (!path.isEmpty()) load_manufacturers(path);
    });
    right_layout->addWidget(new QLabel(QStringLiteral("Selected device"), right));
    inspector_ = new QPlainTextEdit(right); inspector_->setReadOnly(true); right_layout->addWidget(inspector_, 1);
    split->addWidget(map_panel); split->addWidget(right); split->setStretchFactor(0, 3); split->setStretchFactor(1, 1);
    split->setSizes({750, 280}); layout->addWidget(split, 1);
    auto* footer = new QLabel(QStringLiteral("IPv4 discovery · TCP responses, Linux ARP hints and optional hostnames · No passive capture yet."), root);
    footer->setWordWrap(true); layout->addWidget(footer);
    setCentralWidget(root);
    connect(reload, &QPushButton::clicked, this, [this] {
        reload_lans();
        if (displayed_lan_) {
            const auto it = std::find(lans_.begin(), lans_.end(), *displayed_lan_);
            if (it != lans_.end()) {
                const QSignalBlocker blocker(interfaces_);
                interfaces_->setCurrentIndex(static_cast<int>(std::distance(lans_.begin(), it)));
                return;
            }
        }
        cancel(); reset_map();
        if (lans_.empty()) status_->setText(QStringLiteral("No supported private IPv4 interface found."));
    });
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
        auto& d = ensure(target.address); d.responded = true; d.ever_tcp = true; d.last_response = QDateTime::currentDateTime();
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
            auto& d = ensure(neighbor.address); d.cached = true;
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
        scan_->setEnabled(interfaces_->count() > 0); status_->setText(reason);
        if (complete) {
            complete_refresh();
            status_->setText(QStringLiteral("Sweep finished. Map sorted by IP. Grey addresses were not confirmed; names may still be resolving."));
        }
        if (complete && approved_ && auto_scan_->isChecked()) repeat_.start();
        else if (!complete) {
            if (approved_) scope_label_->setText(QStringLiteral("Snapshot: ") + scope_text(approved_->scope));
            approved_.reset(); stop_hostnames(); resolve_names_->setEnabled(true);
        }
        stop_->setEnabled(approved_.has_value());
    };
    reload_lans(); update_summary(); update_inspector();
    for (const auto& path : {QStringLiteral("/usr/share/ieee-data/oui.txt"), QStringLiteral("/usr/share/misc/oui.txt")}) {
        if (QFileInfo(path).isFile()) { load_manufacturers(path); if (manufacturers_.size()) break; }
    }
}
Window::~Window() { stop_hostnames(); scanner_.finished = {}; scanner_.stop(); }
bool Window::empty_on_start() const { return devices_.empty() && nodes_.empty() && !approved_ && !scanner_.running(); }
void Window::reload_lans() {
    const QSignalBlocker blocker(interfaces_);
    lans_ = available_lans(); interfaces_->clear();
    for (const auto& lan : lans_) interfaces_->addItem(lan.label + QStringLiteral(" — ") + ip_text(lan.scope.local) + QStringLiteral("  (") + scope_text(lan.scope) + ')');
    scan_->setEnabled(!lans_.empty() && !scanner_.running());
    if (lans_.empty()) status_->setText(QStringLiteral("No supported private IPv4 /22–/30 interface found. Check your network connection."));
}
void Window::approve() {
    const int index = interfaces_->currentIndex();
    if (index < 0 || static_cast<std::size_t>(index) >= lans_.size()) return;
    const auto lan = lans_[static_cast<std::size_t>(index)];
    const auto text = QStringLiteral("Discover devices on %1 using %2?\n\nKnetSentry will attempt TCP connections to eleven common ports on usable addresses in this private subnet, and read available local ARP cache hints. No application data is sent to the checked TCP ports. If hostname resolution is checked, the system resolver may send reverse DNS queries outside your LAN. Only approve a network you own or are authorized to assess.\n\nIf repeat is enabled, discovery runs again two minutes after each completed sweep, until Stop or application exit.")
        .arg(scope_text(lan.scope), lan.label);
    if (QMessageBox::question(this, QStringLiteral("Approve LAN discovery"), text, QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) return;
    cancel();
    if (!displayed_lan_ || *displayed_lan_ != lan) reset_map();
    displayed_lan_ = lan; approved_ = lan;
    approved_names_ = resolve_names_->isChecked(); resolve_names_->setEnabled(false);
    start_scan();
}
void Window::start_scan() {
    if (!approved_) return;
    begin_refresh();
    if (!scanner_.start(*approved_)) { cancel(); status_->setText(QStringLiteral("Selected interface is no longer available. Refresh interfaces and approve again.")); return; }
    auto& self = ensure(approved_->scope.local); self.local = true; set_mac(approved_->scope.local, approved_->mac);
    self.hostname = QHostInfo::localHostName().left(253); update_device(approved_->scope.local);
    scope_label_->setText(scope_text(approved_->scope));
    scan_->setEnabled(false); stop_->setEnabled(true);
    status_->setText(QStringLiteral("Discovering authorized LAN… devices appear as evidence arrives."));
}
void Window::cancel() {
    repeat_.stop();
    if (approved_) scope_label_->setText(QStringLiteral("Snapshot: ") + scope_text(approved_->scope));
    approved_.reset(); stop_hostnames(); scanner_.stop(); resolve_names_->setEnabled(true);
    stop_->setEnabled(false);
    scan_->setEnabled(interfaces_->count() > 0);
    status_->setText(QStringLiteral("Discovery stopped. Previously observed addresses are a snapshot, not live status."));
}
void Window::reset_map() {
    stop_hostnames(); displayed_lan_.reset(); completed_sweep_ = false; before_sweep_.clear();
    changing_selection_ = true; selected_.reset(); nodes_.clear(); rows_.clear(); devices_.clear(); scene_->clear(); list_->clear();
    scene_->setSceneRect(0, 0, 720, 420); view_->reset_camera(); changing_selection_ = false;
    scope_label_->setText(QStringLiteral("No network approved"));
    scan_->setText(QStringLiteral("Discover LAN"));
    update_summary(); update_inspector();
}
Device& Window::ensure(Ip address) {
    auto [it, created] = devices_.try_emplace(address);
    if (created) {
        if (completed_sweep_ && !before_sweep_.contains(address)) it->second.mark = RefreshMark::added;
        auto* node = new DeviceNode(address);
        const auto index = nodes_.size();
        node->setPos(14 + static_cast<qreal>(index % 4) * 180, 14 + static_cast<qreal>(index / 4) * 124);
        scene_->addItem(node); nodes_.emplace(address, node);
        scene_->setSceneRect(scene_->sceneRect().united(scene_->itemsBoundingRect().adjusted(-12, -12, 12, 12)));
        auto* row = new QListWidgetItem(ip_text(address)); row->setData(Qt::UserRole, address);
        list_->insertItem(static_cast<int>(std::distance(devices_.begin(), it)), row); rows_.emplace(address, row);
        if (!selected_) select(address);
    }
    return it->second;
}
void Window::sync_device(Ip address) {
    const auto& d = devices_.at(address);
    nodes_.at(address)->update_device(d);
    auto label = ip_text(address);
    if (!d.hostname.isEmpty()) label += QStringLiteral(" — ") + d.hostname;
    if (d.mark == RefreshMark::added) label += QStringLiteral(" [new]");
    else if (d.mark == RefreshMark::missing) label += QStringLiteral(" [not confirmed]");
    rows_.at(address)->setText(label);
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
    std::size_t responsive = 0, cached = 0, missing = 0;
    for (const auto& [address, d] : devices_) { (void)address; if (d.mark == RefreshMark::missing) ++missing; else if (d.responded) ++responsive; else if (d.cached) ++cached; }
    summary_->setText(QStringLiteral("%1 known addresses  |  %2 TCP responses  |  %3 cache-only hints  |  %4 not confirmed").arg(static_cast<qulonglong>(devices_.size())).arg(static_cast<qulonglong>(responsive)).arg(static_cast<qulonglong>(cached)).arg(static_cast<qulonglong>(missing)));
}
void Window::update_inspector() {
    if (!selected_) { inspector_->setPlainText(QStringLiteral("Select a discovered address to inspect its evidence.")); return; }
    const auto& d = devices_.at(*selected_);
    QString text = QStringLiteral("Address: %1\nLast resolved hostname: %2\nEvidence: %3\nLast observed MAC: %4\nMAC registrant: %5\nLast TCP response: %6\n\n")
        .arg(ip_text(*selected_), d.hostname.isEmpty() ? QStringLiteral("Unknown") : d.hostname,
             d.local ? QStringLiteral("Local interface") : d.mark == RefreshMark::missing ? QStringLiteral("Not confirmed on latest completed sweep") : d.responded ? QStringLiteral("TCP response observed") : d.cached ? QStringLiteral("Cached ARP hint (may be stale)") : QStringLiteral("Awaiting observation"),
             d.mac.isEmpty() ? QStringLiteral("Unknown") : d.mac, d.manufacturer.isEmpty() ? QStringLiteral("Unknown / not assigned") : d.manufacturer,
             d.last_response.isValid() ? d.last_response.toString(Qt::ISODate) : QStringLiteral("None"));
    QStringList open, refused;
    for (const auto& [port, outcome] : d.ports) {
        if (outcome == Outcome::open) {
            const auto hint = port_hint(port);
            open << QString::number(port) + QStringLiteral(" (") + QString::fromUtf8(hint.data(), static_cast<qsizetype>(hint.size())) + ')';
        }
        else if (outcome == Outcome::refused) refused << QString::number(port);
    }
    text += QStringLiteral("Open TCP ports observed this sweep: %1\nRefused TCP ports observed this sweep: %2\n\nPort names are conventional hints, not verified services. MAC registrants and hostnames are not authenticated device identities. No response does not establish that a device is offline.")
        .arg(open.isEmpty() ? QStringLiteral("None observed") : open.join(QStringLiteral(", ")), refused.isEmpty() ? QStringLiteral("None observed") : refused.join(QStringLiteral(", ")));
    inspector_->setPlainText(text);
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
        sync_device(address);
    }
    before_sweep_.clear();
    for (const auto& [address, d] : devices_) {
        if (d.local || d.responded || d.cached || d.mark == RefreshMark::missing) before_sweep_.insert(address);
    }
    completed_sweep_ = true; scan_->setText(QStringLiteral("Refresh LAN"));
    layout_map(false); update_summary(); update_inspector();
}
void Window::layout_map(bool reset_camera) {
    std::size_t index = 0;
    for (const auto& [address, node] : nodes_) {
        (void)address;
        node->setPos(14 + static_cast<qreal>(index % 4) * 180, 14 + static_cast<qreal>(index / 4) * 124);
        ++index;
    }
    const auto rows = (index + 3) / 4;
    scene_->setSceneRect(0, 0, 720, std::max(420.0, 28.0 + static_cast<qreal>(rows) * 124));
    if (reset_camera) view_->reset_camera();
}
void Window::set_mac(Ip address, const QString& mac) {
    const auto normalized = normalize_mac(mac.toStdString());
    if (!normalized) return;
    auto& d = devices_.at(address);
    const auto value = QString::fromStdString(*normalized);
    if (!d.mac.isEmpty() && d.mac != value) d.hostname.clear();
    d.mac = value;
    d.manufacturer = QString::fromStdString(manufacturers_.lookup(*normalized));
}
void Window::load_manufacturers(const QString& path) {
    const QFileInfo info(path);
    if (!info.isFile() || info.size() > 32 * 1024 * 1024) {
        vendor_status_->setText(QStringLiteral("Invalid manufacturer file (max 32 MiB)")); return;
    }
    std::ifstream input(std::filesystem::path(path.toStdU16String()), std::ios::binary);
    if (!input || !manufacturers_.load(input)) {
        vendor_status_->setText(QStringLiteral("Manufacturer import failed; previous list retained")); return;
    }
    vendor_status_->setText(QStringLiteral("%1 IEEE MAC prefixes loaded").arg(static_cast<qulonglong>(manufacturers_.size())));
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
    while (name_lookups_.size() < 4 && !name_queue_.empty()) {
        const auto address = name_queue_.front(); name_queue_.pop_front();
        const auto epoch = name_epoch_;
        const auto id = QHostInfo::lookupHost(ip_text(address), this, [this, address, epoch](const QHostInfo& info) {
            if (epoch != name_epoch_) return;
            name_lookups_.erase(address);
            if (approved_ && still_available(*approved_) && devices_.contains(address)) {
                auto name = info.error() == QHostInfo::NoError ? info.hostName() : QString{};
                bool valid = !name.isEmpty() && name.size() <= 253 && QHostAddress(name).isNull();
                for (const auto ch : name) {
                    const auto c = ch.unicode();
                    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_')) valid = false;
                }
                devices_.at(address).hostname = valid ? name : QString{};
                update_device(address);
            }
            pump_hostnames();
        });
        name_lookups_.emplace(address, id);
    }
}
void Window::stop_hostnames() {
    ++name_epoch_;
    for (const auto& [address, id] : name_lookups_) { (void)address; QHostInfo::abortHostLookup(id); }
    name_lookups_.clear(); name_queue_.clear(); requested_names_.clear();
}
}
