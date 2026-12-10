// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "status_message.hpp"
#include "table_copy_menu.hpp"
#include "traffic_page.hpp"
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QTimeZone>
#include <QDir>
#include <QDirIterator>
#include <QFileInfo>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSaveFile>
#include <QStorageInfo>
#include <QStringList>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QUuid>
#include <chrono>
#include <algorithm>
#include <exception>
namespace ks {
namespace {
struct Location { Volume volume; QString dir; };
QString marker_path(const QFileInfo& file) { return QDir(file.absolutePath()).filePath(QStringLiteral(".") + file.fileName() + QStringLiteral(".indexed")); }
bool indexed_hint(const QFileInfo& file) {
    QFile hint(marker_path(file)); const QFileInfo info(hint.fileName());
    return info.isFile() && !info.isSymLink() && info.size() == 16 && hint.open(QIODevice::ReadOnly) && hint.read(17) == QByteArray("KS-indexed-v1\nok", 16);
}
bool mark_indexed(const QFileInfo& file) {
    const auto path = marker_path(file);
    if (QFileInfo(path).isSymLink()) return false;
    if (indexed_hint(file)) return true;
    QSaveFile hint(path); hint.setDirectWriteFallback(false);
    const QByteArray bytes("KS-indexed-v1\nok", 16);
    return hint.open(QIODevice::WriteOnly) && hint.write(bytes) == bytes.size() && hint.commit();
}
QString database(const Location& loc) { return QDir(loc.dir).filePath(QStringLiteral("traffic.sqlite")); }
bool available(const Location& loc, qint64 needed = 0) {
    const QFileInfo folder(loc.dir), root(loc.volume.path);
    if (!folder.isDir() || folder.isSymLink() || folder.canonicalFilePath() != loc.dir || !root.isDir() || root.canonicalFilePath() != loc.volume.path) return false;
    QStorageInfo v(loc.dir); v.refresh();
    return v.isValid() && v.isReady() && !v.isReadOnly() && v.device() == loc.volume.device && v.rootPath() == loc.volume.root && v.bytesAvailable() >= needed;
}
std::vector<Location> locations(Storage& storage, bool raw) {
    std::vector<Location> result;
    for (const auto& v : raw ? storage.raw : storage.indexed) {
        const auto dir = storage.output_path(v, raw);
        // Keep missing locations in the snapshot so the status can report them.
        result.push_back({v, dir});
    }
    return result;
}
std::int64_t cutoff(int days) {
    return days > 0 ? std::max<qint64>(0, QDateTime::currentMSecsSinceEpoch() - static_cast<qint64>(days)*86400000) * 1000 : 0;
}
QString protocol_name(unsigned n) {
    if (n == 6) return QStringLiteral("TCP");
    if (n == 17) return QStringLiteral("UDP");
    if (n == 1) return QStringLiteral("ICMP");
    if (n == 58) return QStringLiteral("ICMPv6");
    return QStringLiteral("IP %1").arg(n);
}
QString port(std::optional<unsigned> n) { return n ? QString::number(*n) : QStringLiteral("—"); }
QString number_text(std::uint64_t n) { return QString::number(static_cast<qulonglong>(n)); }
QString run_job(const std::vector<Location>& raw, const std::vector<Location>& indexed, int reserve,
                std::int64_t cutoff_us, const std::atomic_bool& stop, bool full, const QStringList& pending, std::atomic_uint64_t& progress, StatusTone& tone) {
    std::uint64_t imported = 0, existing = 0, rows = 0, skipped = 0, failed = 0, unavailable = 0, deferred = 0;
    QString last_error;
    for (const auto& loc : indexed) if (!available(loc)) ++unavailable;
    if (indexed.empty() && (full || !pending.isEmpty())) last_error = QStringLiteral("No indexed storage configured");
    if (full || !pending.isEmpty()) for (const auto& source : raw) {
        if (stop.load()) break;
        if (!available(source)) { ++unavailable; continue; }
        auto process = [&](const QString& path) {
            if (stop.load()) return;
            ++progress;
            const QFileInfo file(path);
            if (!available(source) || file.canonicalPath() != source.dir || file.isSymLink()) { ++failed; last_error = QStringLiteral("Raw location changed or capture missing"); return; }
            const auto name = file.fileName();
            if (QUuid(file.completeBaseName().mid(8)).isNull() || !name.endsWith(QStringLiteral(".pcap"))) return;
            const auto id = name.toStdString();
            std::string error;
            bool seen = false, check_failed = false, offline_index = false;
            // Look for an existing completed import on every currently available shard.
            for (const auto& dest : indexed) {
                if (!available(dest)) { offline_index = true; continue; }
                const auto db = database(dest); const QFileInfo info(db);
                if (info.isSymLink()) { check_failed = true; last_error = QStringLiteral("Refused symlink index"); continue; }
                if (!info.exists()) continue;
                const auto state = segment_status(db.toUtf8().toStdString(), id, error);
                if (state == SegmentStatus::present) { seen = true; break; }
                if (state == SegmentStatus::unavailable) { check_failed = true; last_error = QString::fromStdString(error); }
            }
            const auto remember = [&] {
                if (!available(source) || !QFileInfo::exists(file.absoluteFilePath()) || !mark_indexed(file)) { ++failed; last_error = QStringLiteral("Index committed but raw indexing hint could not be saved"); }
            };
            if (seen) { ++existing; remember(); return; }
            if (check_failed) { ++failed; return; }
            // A previously processed raw segment might be on a disconnected shard.
            // Do not duplicate it on a fallback while the hint exists and some
            // configured index locations cannot be checked.
            if (offline_index && indexed_hint(file)) { ++deferred; return; }
            bool done = false;
            // Reserve estimate includes index overhead and rollback journal. SQLite
            // errors still roll back; an uncertain commit is never blindly retried.
            if (file.size() < 24 || file.size() > 16*1024*1024) { ++failed; last_error = QStringLiteral("Capture exceeds segment bounds"); return; }
            const qint64 need = static_cast<qint64>(reserve)*1024*1024 + file.size()*8 + 8*1024*1024;
            for (const auto& dest : indexed) {
                if (stop.load()) break;
                if (!available(dest, need) || QFileInfo(database(dest)).isSymLink()) continue;
                const auto db = database(dest);
                ImportResult result;
                const auto state = import_capture(std::filesystem::path(path.toStdU16String()), id, db.toUtf8().toStdString(), cutoff_us, stop, result, error);
                if (QFileInfo(db).isFile() && !QFileInfo(db).isSymLink()) QFile::setPermissions(db, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
                if (state == ImportStatus::imported) { ++imported; rows += result.indexed; skipped += result.skipped; done = true; remember(); break; }
                if (state == ImportStatus::already) { ++existing; done = true; remember(); break; }
                if (state == ImportStatus::cancelled) break;
                last_error = QString::fromStdString(error);
                if (state == ImportStatus::invalid) break;
                // Retry a different destination only if the previous database can
                // confirm the segment was not committed (or was never created).
                if (!available(dest) || (QFileInfo::exists(db) && segment_status(db.toUtf8().toStdString(), id, error) != SegmentStatus::absent)) break;
            }
            if (!done && !stop.load()) { ++failed; if (last_error.isEmpty()) last_error = QStringLiteral("No indexed location above reserve"); }
        };
        if (full) {
            QDirIterator files(source.dir, {QStringLiteral("capture-*.pcap")}, QDir::Files | QDir::NoSymLinks);
            while (!stop.load() && files.hasNext()) process(files.next());
        } else for (const auto& path : pending) {
            if (stop.load()) break;
            if (QFileInfo(path).absolutePath() == source.dir) process(path);
        }
    }
    if (cutoff_us > 0) for (const auto& loc : indexed) {
        if (stop.load()) break;
        const auto db = database(loc);
        if (!available(loc) || !QFileInfo(db).isFile() || QFileInfo(db).isSymLink()) continue;
        std::string error;
        if (!prune_packets(db.toUtf8().toStdString(), cutoff_us, error, &stop)) { ++failed; last_error = QString::fromStdString(error); }
    }
    tone=failed||!last_error.isEmpty()?StatusTone::error:unavailable||deferred||skipped?StatusTone::warning:stop.load()?StatusTone::notice:StatusTone::success;
    return QStringLiteral("%1 · Imported %2 files / %3 rows · Already indexed %4 · Skipped records %5 · Failed files/operations %6 · Unavailable locations %7 · Previously indexed / offline %8%9")
        .arg(stop.load() ? QStringLiteral("Cancelled") : QStringLiteral("Index pass finished"), number_text(imported), number_text(rows), number_text(existing), number_text(skipped), number_text(failed), number_text(unavailable), number_text(deferred),
             last_error.isEmpty() ? QString{} : QStringLiteral("\nLast issue: ") + last_error);
}
}
TrafficPage::TrafficPage(Storage& storage, bool temporary, QWidget* parent) : QWidget(parent), storage_(storage), temporary_(temporary) {
    auto* layout = new QVBoxLayout(this);
    auto* heading = new QHBoxLayout;
    auto* title = new QLabel(QStringLiteral("Saved Network Traffic:"), this); title->setObjectName(QStringLiteral("trafficTitle")); auto font = title->font(); font.setPointSize(font.pointSize()+5); font.setBold(true); title->setFont(font); heading->addWidget(title, 0, Qt::AlignVCenter);
    auto* note = new QLabel(QStringLiteral("Process completed PCAP files from configured raw folders into SQLite metadata rows. Active partial files and packet payloads are not indexed. Choose a saved indexed location to inspect its records; no network activity is generated."), this); note->setObjectName(QStringLiteral("trafficDescription")); note->setWordWrap(true); heading->addWidget(note, 1); layout->addLayout(heading);
    auto* controls = new QHBoxLayout;
    start_ = new QPushButton(QStringLiteral("Index saved captures"), this); cancel_ = new QPushButton(QStringLiteral("Cancel indexing"), this); cancel_->setEnabled(false);
    automatic_ = new QCheckBox(QStringLiteral("Automatically index completed recordings"), this); automatic_->setChecked(storage_.auto_index);
    controls->addWidget(start_); controls->addWidget(cancel_); controls->addWidget(automatic_); controls->addStretch(); layout->addLayout(controls);
    status_ = new QLabel(QStringLiteral("No indexing pass yet"), this); status_->setTextFormat(Qt::PlainText); status_->setWordWrap(true); status_->setTextInteractionFlags(Qt::TextSelectableByMouse); layout->addWidget(status_); mark_status(status_,StatusTone::notice);
    auto* filters = new QHBoxLayout;
    locations_ = new QComboBox(this); locations_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon); locations_->setMinimumContentsLength(18);
    auto* reload = new QPushButton(QStringLiteral("Refresh locations"), this);
    address_ = new QLineEdit(this); address_->setObjectName(QStringLiteral("packetAddressFilter")); address_->setPlaceholderText(QStringLiteral("Exact IPv4/IPv6 (optional)")); address_->setMaxLength(39);
    protocol_ = new QComboBox(this); protocol_->addItem(QStringLiteral("All protocols"), -1); protocol_->addItem(QStringLiteral("TCP"), 6); protocol_->addItem(QStringLiteral("UDP"), 17); protocol_->addItem(QStringLiteral("ICMP"), 1); protocol_->addItem(QStringLiteral("ICMPv6"), 58);
    port_ = new QLineEdit(this); port_->setPlaceholderText(QStringLiteral("Port (optional)")); port_->setMaxLength(5); port_->setMaximumWidth(125);
    vlan_=new QLineEdit(this); vlan_->setObjectName(QStringLiteral("packetVlanFilter")); vlan_->setMaxLength(4); vlan_->setMaximumWidth(105);
    vlan_->setPlaceholderText(QStringLiteral("VLAN (optional)")); vlan_->setToolTip(QStringLiteral("Blank: all observed tags; 0: untagged; 1–4094: exact VLAN ID."));
    auto* search = new QPushButton(QStringLiteral("Search / newest"), this); older_ = new QPushButton(QStringLiteral("Older rows"), this); older_->setEnabled(false);
    filters->addWidget(locations_, 1); filters->addWidget(reload); filters->addWidget(address_); filters->addWidget(protocol_); filters->addWidget(port_); filters->addWidget(vlan_); filters->addWidget(search); filters->addWidget(older_); layout->addLayout(filters);
    query_status_ = new QLabel(this); query_status_->setTextFormat(Qt::PlainText); query_status_->setWordWrap(true); layout->addWidget(query_status_);
    table_ = new QTableWidget(0, 11, this); install_table_copy_menu(table_); table_->setObjectName(QStringLiteral("packetHistory")); table_->setHorizontalHeaderLabels({QStringLiteral("UTC capture time"), QStringLiteral("Source"), QStringLiteral("Destination"), QStringLiteral("Protocol"), QStringLiteral("Src port"), QStringLiteral("Dst port"), QStringLiteral("IP bytes"), QStringLiteral("Captured bytes"), QStringLiteral("Wire bytes"), QStringLiteral("PCAP / record"),QStringLiteral("Observed VLAN")});
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers); table_->setSelectionBehavior(QAbstractItemView::SelectRows); table_->setAlternatingRowColors(true); table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive); table_->horizontalHeader()->setStretchLastSection(true); table_->setColumnWidth(0, 210); table_->setColumnWidth(1, 125); table_->setColumnWidth(2, 125); layout->addWidget(table_, 1);
    start_->setObjectName(QStringLiteral("indexSavedCaptures")); status_->setObjectName(QStringLiteral("indexStatus")); locations_->setObjectName(QStringLiteral("packetIndexLocation"));
    connect(start_, &QPushButton::clicked, this, [this] { pending_full_ = true; delay_.stop(); begin(); });
    connect(cancel_, &QPushButton::clicked, this, [this] { pending_full_ = pending_maintenance_ = false; pending_files_.clear(); delay_.stop(); if (stop_) stop_->store(true); });
    connect(automatic_, &QCheckBox::toggled, this, [this](bool enabled) {
        storage_.auto_index = enabled; storage_.persist();
        if (enabled) schedule(); else { pending_full_ = false; pending_files_.clear(); if (!pending_maintenance_) delay_.stop(); }
    });
    connect(reload, &QPushButton::clicked, this, [this] { refresh_locations(); show_page(false); });
    connect(locations_, &QComboBox::currentIndexChanged, this, [this] { show_page(false); });
    connect(search, &QPushButton::clicked, this, [this] { show_page(false); });
    connect(older_, &QPushButton::clicked, this, [this] { show_page(true); });
    for (auto* filter : {static_cast<QWidget*>(address_), static_cast<QWidget*>(protocol_), static_cast<QWidget*>(port_)}) filter->setToolTip(QStringLiteral("Choose Search / newest to apply the filter."));
    delay_.setSingleShot(true); delay_.setInterval(15000); connect(&delay_, &QTimer::timeout, this, [this] { begin(); });
    poll_.setInterval(250); connect(&poll_, &QTimer::timeout, this, [this] { finished(); });
    retention_.setInterval(60000); connect(&retention_, &QTimer::timeout, this, [this] { if (storage_.index_days > 0) { pending_maintenance_ = true; arm(); } });
    refresh_locations(); show_page(false);
    if (!temporary_) { retention_.start(); schedule(); if (storage_.index_days > 0) { pending_maintenance_ = true; arm(); } }
}
TrafficPage::~TrafficPage() { delay_.stop(); poll_.stop(); retention_.stop(); if (stop_) stop_->store(true); if (job_.valid()) job_.wait(); }
void TrafficPage::arm() {
    if (!job_.valid() && !delay_.isActive() && (pending_full_ || pending_maintenance_ || !pending_files_.isEmpty())) delay_.start();
}
void TrafficPage::schedule(const QString& path) {
    if (temporary_ || !automatic_->isChecked()) return;
    if (path.isEmpty() || pending_files_.size() >= 128) { pending_full_ = true; pending_files_.clear(); }
    else if (!pending_full_ && !pending_files_.contains(path)) pending_files_.append(path);
    arm();
}
void TrafficPage::select_address(Ip address) {
    vlan_->setText(QStringLiteral("0"));
    address_->setText(QString::fromStdString(address_text(address))); protocol_->setCurrentIndex(0); port_->clear();
    refresh_locations(); show_page(false);
}
void TrafficPage::select_evidence(const QString& path, Address address, std::int64_t id, unsigned vlan) {
    refresh_locations();
    const int found = locations_->findData(path);
    if (found < 0) { table_->setRowCount(0); older_->setEnabled(false); status_message(query_status_,StatusTone::warning,QStringLiteral("Finding index is no longer available.")); return; }
    { const QSignalBlocker block(locations_); locations_->setCurrentIndex(found); }
    address_->setText(QString::fromStdString(address_text(address))); protocol_->setCurrentIndex(0); port_->clear();
    vlan_->setText(QString::number(vlan)); show_page(false, id);
}
void TrafficPage::locations_changed() {
    // A job uses a copied configuration. Stop it at the next packet boundary;
    // completed commits remain valid, then start a fresh pass if enabled.
    if (stop_) stop_->store(true);
    refresh_locations(); show_page(false); schedule();
    if (storage_.index_days > 0) { pending_maintenance_ = true; arm(); }
}
void TrafficPage::begin() {
    if (job_.valid()) return;
    const bool full = pending_full_; auto files = std::move(pending_files_); pending_files_.clear();
    pending_full_ = pending_maintenance_ = false;
    auto raw = locations(storage_, true), indexed = locations(storage_, false);
    stop_ = std::make_shared<std::atomic_bool>(false);
    progress_ = std::make_shared<std::atomic_uint64_t>(0);
    const auto reserve = storage_.reserve_mib; const auto age = cutoff(storage_.index_days);
    status_message(status_,StatusTone::notice,QStringLiteral("Indexing completed captures in background…")); start_->setEnabled(false); cancel_->setEnabled(true);
    try {
        job_ = std::async(std::launch::async, [raw = std::move(raw), indexed = std::move(indexed), reserve, age, stop = stop_, full, files = std::move(files), progress = progress_] {
            JobResult result; result.message=run_job(raw, indexed, reserve, age, *stop, full, files, *progress,result.tone); return result;
        });
        poll_.start();
    } catch (const std::exception& e) { status_message(status_,StatusTone::error,QStringLiteral("Cannot start indexing: ") + QString::fromUtf8(e.what())); start_->setEnabled(true); cancel_->setEnabled(false); }
}
void TrafficPage::finished() {
    if (!job_.valid()) return;
    if (job_.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
        status_message(status_,StatusTone::notice,QStringLiteral("%1 · %2 capture files examined").arg(stop_->load() ? QStringLiteral("Cancelling after current I/O") : QStringLiteral("Indexing in background"), number_text(progress_->load())));
        return;
    }
    poll_.stop();
    try { const auto result=job_.get(); status_message(status_,result.tone,result.message); }
    catch (const std::exception& e) { status_message(status_,StatusTone::error,QStringLiteral("Indexing failed: ") + QString::fromUtf8(e.what())); }
    stop_.reset(); start_->setEnabled(true); cancel_->setEnabled(false);
    const auto old_path = locations_->currentData().toString(); refresh_locations();
    if (!older_page_ || old_path != locations_->currentData().toString() || storage_.index_days > 0) show_page(false);
    if (index_changed) index_changed();
    arm();
}
void TrafficPage::refresh_locations() {
    const auto previous = locations_->currentData().toString(); const QSignalBlocker block(locations_); locations_->clear();
    for (const auto& loc : locations(storage_, false)) {
        if (!available(loc)) continue;
        const auto path = database(loc); if (!QFileInfo(path).isFile() || QFileInfo(path).isSymLink()) continue;
        locations_->addItem(loc.volume.path, path);
    }
    const int n = locations_->findData(previous); if (n >= 0) locations_->setCurrentIndex(n);
}
void TrafficPage::show_page(bool older, std::int64_t anchor) {
    older_page_ = older || anchor > 0; older_->setEnabled(false); table_->setRowCount(0);
    const auto path = locations_->currentData().toString();
    bool valid = false;
    for (const auto& loc : locations(storage_, false)) if (available(loc) && path == database(loc) && QFileInfo(path).isFile() && !QFileInfo(path).isSymLink()) valid = true;
    if (!valid) { status_message(query_status_,StatusTone::warning,QStringLiteral("No available packet index. Index saved captures first.")); return; }
    if (!older) {
        query_ = {}; query_.cutoff_us = cutoff(storage_.index_days); query_path_ = path;
        if (anchor > 0 && anchor < std::numeric_limits<std::int64_t>::max()) query_.before = anchor + 1;
        if (!address_->text().trimmed().isEmpty()) {
            query_.address = parse_address(address_->text().trimmed().toStdString());
            if (!query_.address) { status_message(query_status_,StatusTone::warning,QStringLiteral("Enter a numeric IPv4 or IPv6 address.")); return; }
        }
        if (!vlan_->text().trimmed().isEmpty()) { bool ok=false; const auto value=vlan_->text().trimmed().toUInt(&ok);
            if (!ok || value>4094) { status_message(query_status_,StatusTone::warning,QStringLiteral("Enter VLAN 0–4094, or leave blank.")); return; } query_.vlan=value; }
        const int proto = protocol_->currentData().toInt(); if (proto >= 0) query_.protocol = static_cast<unsigned>(proto);
        if (!port_->text().trimmed().isEmpty()) {
            bool ok = false; const auto n = port_->text().trimmed().toUInt(&ok);
            if (!ok || n > 65535) { status_message(query_status_,StatusTone::warning,QStringLiteral("Enter a port from 0 to 65535.")); return; }
            query_.port = n;
        }
    } else {
        if (query_path_ != path || next_before_ <= 0) return;
        query_.before = next_before_; query_.cutoff_us = cutoff(storage_.index_days);
    }
    std::string error; const auto rows = query_packets(path.toUtf8().toStdString(), query_, error);
    if (!rows) { status_message(query_status_,StatusTone::error,QStringLiteral("Query unavailable: ") + QString::fromStdString(error)); return; }
    table_->setRowCount(static_cast<int>(rows->size())); int row = 0;
    for (const auto& p : *rows) {
        const auto time = QDateTime::fromSecsSinceEpoch(p.time_us / 1000000, QTimeZone::utc())
                              .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")) +
                          QStringLiteral(".%1").arg(static_cast<qlonglong>(p.time_us % 1000000), 6, 10, QLatin1Char('0'));
        const QStringList fields{time, QString::fromStdString(address_text(p.source)), QString::fromStdString(address_text(p.destination)), protocol_name(p.protocol), port(p.source_port), port(p.destination_port), QString::number(p.ip_bytes), QString::number(p.captured_bytes), QString::number(p.wire_bytes), QString::fromStdString(p.segment) + QStringLiteral(" / ") + QString::number(static_cast<qlonglong>(p.ordinal)),p.vlan?QString::number(p.vlan):QStringLiteral("Untagged")};
        for (int col = 0; col < fields.size(); ++col) {
            auto* item = new QTableWidgetItem(fields[col]); item->setToolTip(fields[col] + QStringLiteral(" · Packet ID %1").arg(static_cast<qlonglong>(p.id))); table_->setItem(row, col, item);
        }
        ++row;
    }
    if (!rows->empty()) next_before_ = rows->back().id;
    older_->setEnabled(rows->size() == 200);
    status_message(query_status_,StatusTone::success,QStringLiteral("%1 rows · newest imported first (not capture-time order) · one indexed location · %2").arg(row).arg(path));
    if (anchor > 0) {
        if (!rows->empty() && rows->front().id == anchor) { table_->selectRow(0); status_message(query_status_,StatusTone::success,status_plain_text(query_status_) + QStringLiteral(" · Example packet ID %1 selected").arg(static_cast<qlonglong>(anchor))); }
        else status_message(query_status_,StatusTone::warning,status_plain_text(query_status_) + QStringLiteral(" · Example packet is no longer retained; showing older related rows if available."));
    }
}
}
