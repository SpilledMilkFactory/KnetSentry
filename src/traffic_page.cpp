// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "status_message.hpp"
#include "table_copy_menu.hpp"
#include "traffic_page.hpp"
#include "dns_findings.hpp"
#include "observation_research.hpp"
#include "normalized_dialog.hpp"
#include <QPlainTextEdit>
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QApplication>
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
#include <QScrollBar>
#include <QItemSelectionModel>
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
    title_ = new QLabel(QStringLiteral("Saved Network Traffic:"), this); title_->setObjectName(QStringLiteral("trafficTitle")); auto font = title_->font(); font.setPointSize(font.pointSize()+5); font.setBold(true); title_->setFont(font); heading->addWidget(title_, 0, Qt::AlignVCenter);
    description_ = new QLabel(QStringLiteral("Process completed PCAP files from configured raw folders into SQLite metadata rows. Active partial files and packet payloads are not indexed. Choose a saved indexed location to inspect its records; no network activity is generated."), this); description_->setObjectName(QStringLiteral("trafficDescription")); description_->setWordWrap(true); heading->addWidget(description_, 1); layout->addLayout(heading);
    auto* controls = new QHBoxLayout;
    start_ = new QPushButton(QStringLiteral("Index saved captures"), this); cancel_ = new QPushButton(QStringLiteral("Cancel indexing"), this); cancel_->setEnabled(false);
    automatic_ = new QCheckBox(QStringLiteral("Automatically index completed recordings"), this); automatic_->setChecked(storage_.auto_index);
    live_ = new QCheckBox(QStringLiteral("Index Live Traffic"), this); live_->setObjectName(QStringLiteral("indexLiveTraffic"));
    live_->setToolTip(QStringLiteral("Show recent authorized packet metadata as it arrives, in a bounded memory-only index. Does not start capture, record packets, or change saved SQLite indexing. Uncheck to clear live observations and return to saved traffic."));
    controls->addWidget(start_); controls->addWidget(cancel_); controls->addWidget(automatic_); controls->addWidget(live_);
    auto* flows_button = new QPushButton(QStringLiteral("View current flows..."), this);
    flows_button->setObjectName(QStringLiteral("viewCurrentFlows")); controls->addWidget(flows_button);
    connect(flows_button,&QPushButton::clicked,this,[this]{show_flows();});
    auto* metadata_button=new QPushButton(QStringLiteral("Protocol metadata..."),this);
    metadata_button->setObjectName(QStringLiteral("viewProtocolMetadata")); controls->addWidget(metadata_button);
    connect(metadata_button,&QPushButton::clicked,this,[this]{show_metadata();});
    controls->addStretch(); layout->addLayout(controls);
    status_ = new QLabel(QStringLiteral("No indexing pass yet"), this); status_->setTextFormat(Qt::PlainText); status_->setWordWrap(true); status_->setTextInteractionFlags(Qt::TextSelectableByMouse); layout->addWidget(status_); mark_status(status_,StatusTone::notice);
    auto* filters = new QHBoxLayout;
    locations_ = new QComboBox(this); locations_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon); locations_->setMinimumContentsLength(18);
    reload_ = new QPushButton(QStringLiteral("Refresh locations"), this);
    address_ = new QLineEdit(this); address_->setObjectName(QStringLiteral("packetAddressFilter")); address_->setPlaceholderText(QStringLiteral("Exact IPv4/IPv6 (optional)")); address_->setMaxLength(39);
    protocol_ = new QComboBox(this); protocol_->addItem(QStringLiteral("All protocols"), -1); protocol_->addItem(QStringLiteral("TCP"), 6); protocol_->addItem(QStringLiteral("UDP"), 17); protocol_->addItem(QStringLiteral("ICMP"), 1); protocol_->addItem(QStringLiteral("ICMPv6"), 58);
    port_ = new QLineEdit(this); port_->setPlaceholderText(QStringLiteral("Port (optional)")); port_->setMaxLength(5); port_->setMaximumWidth(125);
    vlan_=new QLineEdit(this); vlan_->setObjectName(QStringLiteral("packetVlanFilter")); vlan_->setMaxLength(4); vlan_->setMaximumWidth(105);
    vlan_->setPlaceholderText(QStringLiteral("VLAN (optional)")); vlan_->setToolTip(QStringLiteral("Blank: all observed tags; 0: untagged; 1–4094: exact VLAN ID."));
    auto* search = new QPushButton(QStringLiteral("Search / newest"), this); search->setObjectName(QStringLiteral("packetSearchNewest")); older_ = new QPushButton(QStringLiteral("Older rows"), this); older_->setEnabled(false);
    filters->addWidget(locations_, 1); filters->addWidget(reload_); filters->addWidget(address_); filters->addWidget(protocol_); filters->addWidget(port_); filters->addWidget(vlan_); filters->addWidget(search); filters->addWidget(older_); layout->addLayout(filters);
    query_status_ = new QLabel(this); query_status_->setObjectName(QStringLiteral("packetQueryStatus")); query_status_->setTextFormat(Qt::PlainText); query_status_->setWordWrap(true); layout->addWidget(query_status_);
    table_ = new QTableWidget(0, 11, this); install_table_copy_menu(table_); table_->setObjectName(QStringLiteral("packetHistory")); table_->setHorizontalHeaderLabels({QStringLiteral("UTC capture time"), QStringLiteral("Source"), QStringLiteral("Destination"), QStringLiteral("Protocol"), QStringLiteral("Src port"), QStringLiteral("Dst port"), QStringLiteral("IP bytes"), QStringLiteral("Captured bytes"), QStringLiteral("Wire bytes"), QStringLiteral("PCAP / record"),QStringLiteral("Observed VLAN")});
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers); table_->setSelectionBehavior(QAbstractItemView::SelectRows); table_->setAlternatingRowColors(true); table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive); table_->horizontalHeader()->setStretchLastSection(true); table_->setColumnWidth(0, 210); table_->setColumnWidth(1, 125); table_->setColumnWidth(2, 125); layout->addWidget(table_, 1);
    vulnerability_=new QPushButton(QStringLiteral("Research selected packet vulnerability context..."),this);vulnerability_->setObjectName(QStringLiteral("researchPacketVulnerability"));layout->addWidget(vulnerability_);vulnerability_->setEnabled(false);
    normalize_=new QPushButton(QStringLiteral("Preview normalized packet..."),this);normalize_->setObjectName(QStringLiteral("normalizePacket"));normalize_->setEnabled(false);layout->addWidget(normalize_);
    connect(normalize_,&QPushButton::clicked,this,[this]{
        update_vulnerability_control();if(!normalize_->isEnabled())return;
        const auto packet=displayed_packets_[static_cast<std::size_t>(table_->currentRow())];
        if(live_->isChecked()){
            const auto snapshot=live_index_->snapshot(live_query_);
            if(!snapshot||!live_epoch_||snapshot->epoch!=*live_epoch_||!live_index_->enabled()||normalization_session_.isEmpty()||std::none_of(snapshot->rows.begin(),snapshot->rows.end(),[&](const auto& p){return p.id==packet.id;})){show_live(true);return;}
            show_normalized(this,events::packet(packet,normalization_session_.toStdString()+":"+std::to_string(*live_epoch_),true));
        }else{
            bool valid=false;for(const auto& loc:locations(storage_,false))if(available(loc)&&query_path_==database(loc)&&QFileInfo(query_path_).isFile()&&!QFileInfo(query_path_).isSymLink())valid=true;
            if(!valid||query_path_!=locations_->currentData().toString()||packet.time_us<cutoff(storage_.index_days))return;
            // Re-read exact row before exporting a retained snapshot.
            PacketQuery selected_query;selected_query.before=packet.id==std::numeric_limits<std::int64_t>::max()?packet.id:packet.id+1;selected_query.cutoff_us=cutoff(storage_.index_days);
            std::string error;const auto retained=query_packets(query_path_.toUtf8().toStdString(),selected_query,error);
            if(!retained||retained->empty()||retained->front().id!=packet.id||retained->front().segment!=packet.segment||retained->front().ordinal!=packet.ordinal){show_normalized(this,{});return;}
            show_normalized(this,events::packet(retained->front(),query_path_.toUtf8().toStdString(),false));
        }
    });
    connect(table_,&QTableWidget::itemSelectionChanged,this,[this]{update_vulnerability_control();});
    connect(vulnerability_,&QPushButton::clicked,this,[this]{
        update_vulnerability_control();if(!vulnerability_->isEnabled())return;
        const auto packet=displayed_packets_[static_cast<std::size_t>(table_->currentRow())];
        const bool live=live_->isChecked();
        if(live){const auto snapshot=live_index_->snapshot(live_query_);if(!snapshot||!live_epoch_||snapshot->epoch!=*live_epoch_||!live_index_->enabled()){show_live(true);return;}}
        else {bool valid=false;for(const auto& loc:locations(storage_,false))if(available(loc)&&query_path_==database(loc)&&QFileInfo(query_path_).isFile()&&!QFileInfo(query_path_).isSymLink())valid=true;if(!valid||query_path_!=locations_->currentData().toString()||packet.time_us<cutoff(storage_.index_days))return;}
        const auto origin=live?QStringLiteral("Temporary live observation %1 (not a saved packet ID) · live generation %2").arg(number_text(static_cast<std::uint64_t>(packet.id)),number_text(*live_epoch_)):
            QStringLiteral("Saved packet ID %1 (selected index only) · %2 / record %3\nIndex: %4").arg(number_text(static_cast<std::uint64_t>(packet.id)),QString::fromStdString(packet.segment),QString::number(static_cast<qlonglong>(packet.ordinal)),query_path_);
        show_observation_research(this,storage_,{packet.source,packet.destination,packet.vlan,packet.time_us/1000},origin);
    });
    start_->setObjectName(QStringLiteral("indexSavedCaptures")); status_->setObjectName(QStringLiteral("indexStatus")); locations_->setObjectName(QStringLiteral("packetIndexLocation"));
    connect(start_, &QPushButton::clicked, this, [this] { pending_full_ = true; delay_.stop(); begin(); });
    connect(cancel_, &QPushButton::clicked, this, [this] { pending_full_ = pending_maintenance_ = false; pending_files_.clear(); delay_.stop(); if (stop_) stop_->store(true); });
    connect(automatic_, &QCheckBox::toggled, this, [this](bool enabled) {
        storage_.auto_index = enabled; storage_.persist();
        if (enabled) schedule(); else { pending_full_ = false; pending_files_.clear(); if (!pending_maintenance_) delay_.stop(); }
    });
    connect(reload_, &QPushButton::clicked, this, [this] { refresh_locations(); show_page(false); });
    connect(locations_, &QComboBox::currentIndexChanged, this, [this] { show_page(false); });
    connect(search, &QPushButton::clicked, this, [this] { show_page(false); });
    connect(older_, &QPushButton::clicked, this, [this] { show_page(true); });
    for (auto* filter : {static_cast<QWidget*>(address_), static_cast<QWidget*>(protocol_), static_cast<QWidget*>(port_)}) filter->setToolTip(QStringLiteral("Choose Search / newest to apply the filter."));
    delay_.setSingleShot(true); delay_.setInterval(15000); connect(&delay_, &QTimer::timeout, this, [this] { begin(); });
    poll_.setInterval(250); connect(&poll_, &QTimer::timeout, this, [this] { finished(); });
    retention_.setInterval(60000); connect(&retention_, &QTimer::timeout, this, [this] { if (storage_.index_days > 0) { pending_maintenance_ = true; arm(); } });
    live_tick_.setInterval(500);
    connect(&live_tick_, &QTimer::timeout, this, [this] { if (isVisible()) show_live(); });
    connect(live_, &QCheckBox::toggled, this, [this](bool enabled) { set_live_mode(enabled); });
    refresh_locations(); show_page(false);
    if (!temporary_) { retention_.start(); schedule(); if (storage_.index_days > 0) { pending_maintenance_ = true; arm(); } }
}
void TrafficPage::show_flows() {
    QDialog dialog(this); dialog.setWindowTitle(QStringLiteral("Observed network flows"));
    dialog.resize(1100,600);
    auto* layout = new QVBoxLayout(&dialog);
    auto* description = new QLabel(QStringLiteral("Session-local passive tuple summaries, not verified connections. A/B are canonical endpoints, not client/server. TCP flags are observed unions, not handshake or delivery proof. Missing TCP/UDP ports are excluded; other protocols use address pairs only. Idle entries expire after 60 seconds; capacity evicts least recently observed. No flow rows are saved to disk."),&dialog);
    description->setWordWrap(true); layout->addWidget(description);
    auto* status = new QLabel(&dialog); status->setObjectName(QStringLiteral("flowStatus")); status->setWordWrap(true); layout->addWidget(status);
    auto* pause = new QCheckBox(QStringLiteral("Pause display (capture continues)"),&dialog); layout->addWidget(pause);
    auto* table = new QTableWidget(0,12,&dialog); table->setObjectName(QStringLiteral("currentFlows")); install_table_copy_menu(table);
    table->setHorizontalHeaderLabels({QStringLiteral("Flow ID"),QStringLiteral("Observed VLAN"),QStringLiteral("Protocol"),QStringLiteral("Endpoint A"),QStringLiteral("Endpoint B"),QStringLiteral("A → B packets"),QStringLiteral("B → A packets"),QStringLiteral("A → B IP bytes"),QStringLiteral("B → A IP bytes"),QStringLiteral("Duration ms"),QStringLiteral("Last seen (session ms)"),QStringLiteral("TCP flags A→B / B→A")});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers); table->setSelectionBehavior(QAbstractItemView::SelectRows); table->setAlternatingRowColors(true);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive); table->setColumnWidth(3,190); table->setColumnWidth(4,190); layout->addWidget(table,1);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close,&dialog); layout->addWidget(buttons); connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    auto* normalized=new QPushButton(QStringLiteral("Preview normalized flow..."),&dialog);layout->insertWidget(layout->count()-1,normalized);
    connect(normalized,&QPushButton::clicked,&dialog,[&]{
        if(table->selectedItems().isEmpty()||!table->item(table->currentRow(),0)||normalization_session_.isEmpty())return;
        const auto id=table->item(table->currentRow(),0)->text().toULongLong();const auto snap=flows_->snapshot();if(!snap)return;
        const auto found=std::find_if(snap->rows.begin(),snap->rows.end(),[&](const auto& row){return row.id==id;});
        if(found!=snap->rows.end())show_normalized(&dialog,events::flow(*found,normalization_session_.toStdString()));else show_normalized(&dialog,{});
    });
    std::optional<std::uint64_t> revision;
    const auto endpoint=[](const FlowEndpoint& ep) {
        auto addr=QString::fromStdString(address_text(ep.address));
        if (!ep.port) return addr;
        if (ep.address.value.index()==1) addr=QStringLiteral("[")+addr+QStringLiteral("]");
        return addr+QStringLiteral(":")+QString::number(*ep.port);
    };
    const auto flags=[](std::optional<unsigned> value) {
        if (!value) return QStringLiteral("unknown");
        QStringList names;
        constexpr const char* bits[]{"FIN","SYN","RST","PSH","ACK","URG","ECE","CWR"};
        for (unsigned i=0;i<8u;++i) if ((*value & (1u<<i))!=0u) names.append(QString::fromLatin1(bits[i]));
        return names.isEmpty()?QStringLiteral("none set"):names.join(QLatin1Char(' '));
    };
    const auto refresh=[&] {
        if (pause->isChecked() || QApplication::activePopupWidget()) return;
        const auto snap=flows_->snapshot(revision); if (!snap) return; revision=snap->counters.revision;
        const auto& c=snap->counters;
        status_message(status,c.evicted||c.unclassified?StatusTone::warning:c.active?StatusTone::success:StatusTone::notice,
            QStringLiteral("%1 · %2 displayed / %3 retained (peak %4, limit 4096) · Created %5 · Idle expired %6 · Capacity evicted %7 · Classified packets %8 · Unclassified packets %9")
            .arg(c.active?QStringLiteral("Capture active"):QStringLiteral("Capture inactive / last session"),number_text(snap->rows.size()),number_text(c.retained),number_text(c.peak),number_text(c.created),number_text(c.expired),number_text(c.evicted),number_text(c.observed),number_text(c.unclassified)));
        const auto selected=table->currentRow()>=0 && table->item(table->currentRow(),0)?table->item(table->currentRow(),0)->text():QString{};
        table->setUpdatesEnabled(false); table->setRowCount(static_cast<int>(snap->rows.size()));
        int selected_row=-1;
        for (std::size_t i=0;i<snap->rows.size();++i) {
            const auto& f=snap->rows[i]; const auto id=number_text(f.id);
            const QStringList values{id,f.key.vlan?QString::number(f.key.vlan):QStringLiteral("Untagged"),protocol_name(f.key.protocol),endpoint(f.key.a),endpoint(f.key.b),number_text(f.ab.count.packets),number_text(f.ba.count.packets),number_text(f.ab.count.bytes),number_text(f.ba.count.bytes),number_text(f.last_ms-f.first_ms),number_text(f.last_ms),f.key.protocol==6?QStringLiteral("%1 / %2").arg(flags(f.ab.tcp_flags),flags(f.ba.tcp_flags)):QStringLiteral("—")};
            for (int col=0;col<values.size();++col) { auto* cell=table->item(static_cast<int>(i),col); if (!cell) { cell=new QTableWidgetItem; table->setItem(static_cast<int>(i),col,cell); } cell->setText(values.at(col)); }
            if (id==selected) selected_row=static_cast<int>(i);
        }
        if (selected_row>=0) { table->setCurrentCell(selected_row,0); table->selectRow(selected_row); } else { table->clearSelection(); table->setCurrentItem(nullptr); }
        table->setUpdatesEnabled(true);
    };
    QTimer timer; timer.setInterval(1000); connect(&timer,&QTimer::timeout,&dialog,refresh); connect(pause,&QCheckBox::toggled,&dialog,[&](bool paused){if (!paused) refresh();});
    refresh(); timer.start(); dialog.exec(); timer.stop();
}
void TrafficPage::show_metadata() {
    QDialog dialog(this); dialog.setWindowTitle(QStringLiteral("Passive DNS and protocol metadata"));
    dialog.resize(1150,600);
    auto* layout=new QVBoxLayout(&dialog);
    auto* description=new QLabel(QStringLiteral("Opt-in, memory-only observations from already authorized capture. DNS names may be sensitive; disabling clears retained rows. DNS data is reported, not verified identity. TCP hints do not establish a stream or negotiated protocol. Incomplete, encrypted DNS, fragmented and unsupported data remain unknown. Capture length and recording are unchanged. Closing this dialog does not disable extraction; consent remains enabled for subsequent sessions until unchecked or application restart."),&dialog);
    description->setTextFormat(Qt::PlainText); description->setWordWrap(true); layout->addWidget(description);
    auto* enabled=new QCheckBox(QStringLiteral("Collect passive protocol metadata (including visible DNS names)"),&dialog);
    enabled->setObjectName(QStringLiteral("collectProtocolMetadata")); enabled->setChecked(metadata_->enabled());
    auto* options=new QHBoxLayout; options->addWidget(enabled); options->addStretch();
    auto* refresh_button=new QPushButton(QStringLiteral("Refresh now"),&dialog); refresh_button->setObjectName(QStringLiteral("refreshProtocolMetadata")); options->addWidget(refresh_button);
    auto* review_button=new QPushButton(QStringLiteral("Review DNS patterns..."),&dialog);
    review_button->setObjectName(QStringLiteral("reviewDnsPatterns")); options->addWidget(review_button); layout->addLayout(options);
    auto* status=new QLabel(&dialog); status->setObjectName(QStringLiteral("protocolMetadataStatus")); status->setWordWrap(true); layout->addWidget(status);
    auto* table=new QTableWidget(0,9,&dialog); table->setObjectName(QStringLiteral("protocolMetadataTable")); install_table_copy_menu(table);
    table->setHorizontalHeaderLabels({QStringLiteral("ID"),QStringLiteral("Session ms"),QStringLiteral("Observed VLAN"),QStringLiteral("Source"),QStringLiteral("Src port"),QStringLiteral("Destination"),QStringLiteral("Dst port"),QStringLiteral("Protocol evidence"),QStringLiteral("Reported metadata / hint")});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers); table->setSelectionBehavior(QAbstractItemView::SelectRows); table->setAlternatingRowColors(true);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive); table->horizontalHeader()->setStretchLastSection(true);
    table->setColumnWidth(3,140); table->setColumnWidth(5,140); table->setColumnWidth(7,150); layout->addWidget(table,1);
    auto* normalized=new QPushButton(QStringLiteral("Preview normalized protocol observation..."),&dialog);layout->addWidget(normalized);
    connect(normalized,&QPushButton::clicked,&dialog,[&]{
        if(table->selectedItems().isEmpty()||!table->item(table->currentRow(),0)||normalization_session_.isEmpty())return;
        const auto id=table->item(table->currentRow(),0)->text().toULongLong();auto snap=metadata_->snapshot();if(!snap||!snap->counters.enabled)return;
        const auto found=std::find_if(snap->rows.begin(),snap->rows.end(),[&](const auto& row){return row.id==id;});
        if(found!=snap->rows.end()){const auto event=events::application(*found,normalization_session_.toStdString(),metadata_->enabled());snap.reset();show_normalized(&dialog,event);}else show_normalized(&dialog,{});
    });
    std::optional<std::uint64_t> revision;
    const auto refresh=[&] {
        const auto snap=metadata_->snapshot(revision); if (!snap) return; revision=snap->counters.revision;
        const auto& counts=snap->counters;
        review_button->setEnabled(counts.enabled);
        status_message(status,counts.unavailable||counts.evicted?StatusTone::warning:counts.active&&counts.enabled?StatusTone::success:StatusTone::notice,
            QStringLiteral("%1 · %2 · Displayed %3 / retained %4 (limit 1024) · Candidates %5 · Observed %6 · Unavailable %7 · Evicted %8 · Cleared %9")
            .arg(counts.active?QStringLiteral("Capture active"):QStringLiteral("Capture inactive / last session"),counts.enabled?QStringLiteral("Collection enabled"):QStringLiteral("Collection disabled"),number_text(snap->rows.size()),number_text(counts.retained),number_text(counts.candidates),number_text(counts.observed),number_text(counts.unavailable),number_text(counts.evicted),number_text(counts.cleared)));
        const auto selected=table->currentRow()>=0 && table->item(table->currentRow(),0)?table->item(table->currentRow(),0)->text():QString{};
        table->setUpdatesEnabled(false); table->setRowCount(static_cast<int>(snap->rows.size()));
        int selected_row=-1;
        for (std::size_t i=0;i<snap->rows.size();++i) {
            const auto& item=snap->rows[i]; const auto id=number_text(item.id);
            const QStringList values{id,number_text(item.elapsed_ms),item.vlan?QString::number(item.vlan):QStringLiteral("Untagged"),QString::fromStdString(address_text(item.source)),QString::number(item.source_port),QString::fromStdString(address_text(item.destination)),QString::number(item.destination_port),QString::fromStdString(item.metadata.protocol),QString::fromStdString(item.metadata.summary)};
            for (int col=0;col<values.size();++col) { auto* cell=table->item(static_cast<int>(i),col); if (!cell) { cell=new QTableWidgetItem; table->setItem(static_cast<int>(i),col,cell); } cell->setText(values.at(col)); cell->setToolTip(values.at(col)); }
            if (id==selected) selected_row=static_cast<int>(i);
        }
        if (selected_row>=0) { table->setCurrentCell(selected_row,0); table->selectRow(selected_row); } else { table->clearSelection(); table->setCurrentItem(nullptr); }
        table->setUpdatesEnabled(true);
    };
    connect(review_button,&QPushButton::clicked,&dialog,[&]{
        DnsFindingsReport report;
        std::size_t retained=0;
        {
            const auto sample=metadata_->snapshot();
            if (!sample || !sample->counters.enabled) return;
            retained=sample->counters.retained;
            report=review_dns(*sample,storage_.rule_policy);
        } // discard the copied DNS names before showing the review
        QDialog review(&dialog); review.setWindowTitle(QStringLiteral("Retained DNS pattern review")); review.resize(850,450);
        auto* review_layout=new QVBoxLayout(&review);
        auto* explanation=new QLabel(QStringLiteral("One-time memory-only review of up to 200 newest retained observations in this session. Fixed session-relative minutes; distinct case-insensitive question names. Registry policy at review time; defaults: RCODE 3 requires 8 names, RCODE 2 or 5 requires 5. An override applies to all three codes. Groups separate responder, recipient, VLAN and UDP/TCP. TCP is a segment hint. No proof of resolver failure, malicious activity or verified identity. IDs refer to this snapshot only and may expire; no saved Traffic link."),&review);
        explanation->setWordWrap(true); review_layout->addWidget(explanation);
        auto* output=new QPlainTextEdit(&review); output->setReadOnly(true); output->setObjectName(QStringLiteral("dnsPatternReview"));
        QString text=QStringLiteral("%1 examined / %2 retained; %3 eligible response observations; %4 matches (%5 shown). Unavailable, cleared and evicted observations are not analyzed.\n")
            .arg(number_text(report.examined),number_text(retained),number_text(report.eligible),number_text(report.total),number_text(report.findings.size()));
        if (report.findings.empty()) text+=QStringLiteral("No matching rule in this sample; not a clean-network guarantee.");
        for (const auto& f:report.findings) {
            text+=QStringLiteral("\nReview: base RCODE %1 · %2 distinct names · %3 · VLAN %4\nResponder %5 → recipient %6 · session minute %7 · example observation %8 (at %9 ms)\n")
                .arg(QString::number(f.base_rcode),number_text(f.distinct_names),f.transport==17u?QStringLiteral("UDP"):QStringLiteral("TCP segment hint"),f.vlan?QString::number(f.vlan):QStringLiteral("Untagged"),QString::fromStdString(address_text(f.responder)),QString::fromStdString(address_text(f.recipient)),number_text(f.minute),number_text(f.example_id),number_text(f.last_ms));
        }
        output->setPlainText(text); review_layout->addWidget(output,1);
        auto* buttons=new QDialogButtonBox(QDialogButtonBox::Close,&review); connect(buttons,&QDialogButtonBox::rejected,&review,&QDialog::reject); review_layout->addWidget(buttons);
        review.exec();
    });
    connect(enabled,&QCheckBox::toggled,&dialog,[&](bool value){metadata_->set_enabled(value); refresh();});
    connect(refresh_button,&QPushButton::clicked,&dialog,refresh);
    QTimer timer; timer.setInterval(1000); connect(&timer,&QTimer::timeout,&dialog,[&]{if (!QApplication::activePopupWidget()) refresh();});
    refresh(); timer.start(); dialog.exec(); timer.stop();
}
TrafficPage::~TrafficPage() { live_tick_.stop(); live_index_->set_enabled(false); delay_.stop(); poll_.stop(); retention_.stop(); if (stop_) stop_->store(true); if (job_.valid()) job_.wait(); }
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
    leave_live_mode();
    vlan_->setText(QStringLiteral("0"));
    address_->setText(QString::fromStdString(address_text(address))); protocol_->setCurrentIndex(0); port_->clear();
    refresh_locations(); show_page(false);
}
void TrafficPage::select_evidence(const QString& path, Address address, std::int64_t id, unsigned vlan) {
    leave_live_mode();
    refresh_locations();
    const int found = locations_->findData(path);
    if (found < 0) { displayed_packets_.clear();table_->setRowCount(0);update_vulnerability_control(); older_->setEnabled(false); status_message(query_status_,StatusTone::warning,QStringLiteral("Finding index is no longer available.")); return; }
    { const QSignalBlocker block(locations_); locations_->setCurrentIndex(found); }
    address_->setText(QString::fromStdString(address_text(address))); protocol_->setCurrentIndex(0); port_->clear();
    vlan_->setText(QString::number(vlan)); show_page(false, id);
}
void TrafficPage::locations_changed() {
    // A job uses a copied configuration. Stop it at the next packet boundary;
    // completed commits remain valid, then start a fresh pass if enabled.
    if (stop_) stop_->store(true);
    refresh_locations();
    if (!live_->isChecked()) show_page(false);
    else { live_query_.cutoff_us=cutoff(storage_.index_days); live_revision_.reset(); }
    schedule();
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
    try { const auto result=job_.get(); storage_.audit_event(result.tone>=StatusTone::warning||stop_->load()?audit::Kind::index_fault:audit::Kind::index_completed); status_message(status_,result.tone,result.message); }
    catch (const std::exception& e) { storage_.audit_event(audit::Kind::index_fault); status_message(status_,StatusTone::error,QStringLiteral("Indexing failed: ") + QString::fromUtf8(e.what())); }
    stop_.reset(); start_->setEnabled(true); cancel_->setEnabled(false);
    const auto old_path = locations_->currentData().toString(); refresh_locations();
    if (!live_->isChecked() && (!older_page_ || old_path != locations_->currentData().toString() || storage_.index_days > 0)) show_page(false);
    if (index_changed) index_changed();
    arm();
}
QString TrafficPage::dashboard_index_path() const {
    const auto selected=locations_->currentData().toString();
    for(const auto& loc:locations(storage_,false))if(database(loc)==selected&&available(loc)&&QFileInfo(selected).isFile()&&!QFileInfo(selected).isSymLink())return selected;
    return {};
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
void TrafficPage::set_live_mode(bool enabled, bool refresh) {
    live_index_->set_enabled(enabled);
    live_revision_.reset(); live_epoch_.reset(); live_paused_ = false; live_filters_valid_ = false;
    title_->setText(enabled ? QStringLiteral("Live Network Traffic:") : QStringLiteral("Saved Network Traffic:"));
    description_->setText(enabled ? QStringLiteral("Recent authorized packet metadata in memory, not saved evidence. Capture must be started separately. Completed PCAP indexing remains independent.") : QStringLiteral("Process completed PCAP files from configured raw folders into SQLite metadata rows. Active partial files and packet payloads are not indexed. Choose a saved indexed location to inspect its records; no network activity is generated."));
    locations_->setEnabled(!enabled); reload_->setEnabled(!enabled); older_->setEnabled(false);
    displayed_packets_.clear();table_->setRowCount(0);update_vulnerability_control(); table_->scrollToTop();
    table_->horizontalHeaderItem(9)->setText(enabled ? QStringLiteral("Live observation (not saved ID)") : QStringLiteral("PCAP / record"));
    if (enabled) live_tick_.start(); else live_tick_.stop();
    if (refresh) show_page(false);
}
void TrafficPage::leave_live_mode() {
    if (!live_->isChecked()) return;
    const QSignalBlocker block(live_); live_->setChecked(false); set_live_mode(false, false);
}
bool TrafficPage::read_filters(PacketQuery& query) {
    query = {}; query.cutoff_us = cutoff(storage_.index_days);
    if (!address_->text().trimmed().isEmpty()) {
        query.address = parse_address(address_->text().trimmed().toStdString());
        if (!query.address) { status_message(query_status_,StatusTone::warning,QStringLiteral("Enter a numeric IPv4 or IPv6 address.")); return false; }
    }
    if (!vlan_->text().trimmed().isEmpty()) {
        bool ok=false; const auto value=vlan_->text().trimmed().toUInt(&ok);
        if (!ok || value>4094) { status_message(query_status_,StatusTone::warning,QStringLiteral("Enter VLAN 0–4094, or leave blank.")); return false; }
        query.vlan=value;
    }
    const int proto = protocol_->currentData().toInt(); if (proto >= 0) query.protocol = static_cast<unsigned>(proto);
    if (!port_->text().trimmed().isEmpty()) {
        bool ok = false; const auto n = port_->text().trimmed().toUInt(&ok);
        if (!ok || n > 65535) { status_message(query_status_,StatusTone::warning,QStringLiteral("Enter a port from 0 to 65535.")); return false; }
        query.port = n;
    }
    return true;
}
void TrafficPage::show_live(bool force) {
    if (!live_->isChecked() || !live_filters_valid_) return;
    // A new session must replace even a paused view; do not show stale rows
    // as observations of the newly approved scope.
    const auto page = live_index_->snapshot(live_query_, force || live_paused_ ? std::optional<std::uint64_t>{} : live_revision_);
    const bool reset = page && (!live_epoch_ || *live_epoch_ != page->epoch);
    // Keep a scrolled table or open copy menu stable; acquisition continues.
    if (!force && !reset && (table_->verticalScrollBar()->value() > 0 || QApplication::activePopupWidget())) {
        if (!live_paused_) {
            live_paused_ = true;
            status_message(query_status_,StatusTone::notice,QStringLiteral("Live display paused while browsing; capture continues if active. Scroll to top or Search / newest to resume. Memory only; not saved evidence."));
        }
        return;
    }
    if (!page) return;
    live_paused_=false; live_revision_=page->revision; live_epoch_=page->epoch;
    if (reset) { displayed_packets_.clear();table_->setRowCount(0);update_vulnerability_control(); table_->scrollToTop(); }
    render_rows(page->rows,true);
    const auto tone = page->invalid ? StatusTone::warning : page->active ? StatusTone::success : StatusTone::notice;
    status_message(query_status_,tone,QStringLiteral("%1 · %2 displayed / %3 retained of %4 observations · %5 evicted at live buffer limit · %6 invalid metadata · memory only; saved SQLite uses completed PCAPs")
        .arg(page->active ? QStringLiteral("Live capture") : QStringLiteral("No active capture (last live observations, if any)"))
        .arg(static_cast<qulonglong>(page->rows.size())).arg(static_cast<qulonglong>(page->retained)).arg(number_text(page->received)).arg(number_text(page->evicted)).arg(number_text(page->invalid)));
}
void TrafficPage::update_vulnerability_control(){
    const int row=table_->currentRow();
    vulnerability_->setEnabled(row>=0&&row<table_->rowCount()&&!table_->selectedItems().isEmpty()&&static_cast<std::size_t>(row)<displayed_packets_.size()&&table_->item(row,0)&&table_->item(row,0)->data(Qt::UserRole).toLongLong()==displayed_packets_[static_cast<std::size_t>(row)].id);
    normalize_->setEnabled(vulnerability_->isEnabled());
}
void TrafficPage::render_rows(const std::vector<IndexedPacket>& rows, bool live) {
    displayed_packets_=rows;
    // Reuse cells during live refresh, preserving an existing selection by
    // observation identity rather than leaving it on a different packet.
    const auto selected = live && table_->currentItem() && table_->currentItem()->isSelected() ? table_->currentItem()->data(Qt::UserRole).toLongLong() : qlonglong{0};
    const int column = table_->currentColumn();
    const QSignalBlocker block(table_);
    table_->setUpdatesEnabled(false);
    table_->setRowCount(static_cast<int>(rows.size()));
    int row = 0, selected_row = -1;
    for (const auto& p : rows) {
        const auto time = QDateTime::fromSecsSinceEpoch(p.time_us / 1000000, QTimeZone::utc())
                              .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")) +
                          QStringLiteral(".%1").arg(static_cast<qlonglong>(p.time_us % 1000000), 6, 10, QLatin1Char('0'));
        const auto identity = live ? QStringLiteral("Live / %1").arg(static_cast<qlonglong>(p.id)) : QString::fromStdString(p.segment) + QStringLiteral(" / ") + QString::number(static_cast<qlonglong>(p.ordinal));
        const QStringList fields{time, QString::fromStdString(address_text(p.source)), QString::fromStdString(address_text(p.destination)), protocol_name(p.protocol), port(p.source_port), port(p.destination_port), QString::number(p.ip_bytes), QString::number(p.captured_bytes), QString::number(p.wire_bytes), identity,p.vlan?QString::number(p.vlan):QStringLiteral("Untagged")};
        if (selected != 0 && selected == p.id) selected_row=row;
        for (int col = 0; col < fields.size(); ++col) {
            auto* item = table_->item(row,col);
            if (!item) { item = new QTableWidgetItem; table_->setItem(row,col,item); }
            const auto id = static_cast<qlonglong>(p.id);
            if (item->text() != fields[col] || item->data(Qt::UserRole).toLongLong() != id) {
                item->setText(fields[col]); item->setData(Qt::UserRole,id);
                item->setToolTip(fields[col] + (live ? QStringLiteral(" · Temporary live observation %1; not a saved packet ID") : QStringLiteral(" · Packet ID %1")).arg(id));
            }
        }
        ++row;
    }
    if (live) {
        table_->clearSelection();
        if (selected_row >= 0) {
            table_->setCurrentCell(selected_row, std::max(0,column), QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
        } else table_->setCurrentCell(-1,-1);
        table_->scrollToTop();
    }
    table_->setUpdatesEnabled(true);update_vulnerability_control();
}
void TrafficPage::show_page(bool older, std::int64_t anchor) {
    if (live_->isChecked()) {
        if (older) return;
        live_filters_valid_=read_filters(live_query_); live_revision_.reset(); live_paused_=false;
        displayed_packets_.clear();table_->setRowCount(0);update_vulnerability_control(); table_->scrollToTop();
        if (live_filters_valid_) show_live(true);
        return;
    }
    older_page_ = older || anchor > 0; older_->setEnabled(false); displayed_packets_.clear();table_->setRowCount(0);update_vulnerability_control();
    const auto path = locations_->currentData().toString();
    bool valid = false;
    for (const auto& loc : locations(storage_, false)) if (available(loc) && path == database(loc) && QFileInfo(path).isFile() && !QFileInfo(path).isSymLink()) valid = true;
    if (!valid) { status_message(query_status_,StatusTone::warning,QStringLiteral("No available packet index. Index saved captures first.")); return; }
    if (!older) {
        query_path_ = path;
        if (!read_filters(query_)) return;
        if (anchor > 0 && anchor < std::numeric_limits<std::int64_t>::max()) query_.before = anchor + 1;
    } else {
        if (query_path_ != path || next_before_ <= 0) return;
        query_.before = next_before_; query_.cutoff_us = cutoff(storage_.index_days);
    }
    std::string error; const auto rows = query_packets(path.toUtf8().toStdString(), query_, error);
    if (!rows) { status_message(query_status_,StatusTone::error,QStringLiteral("Query unavailable: ") + QString::fromStdString(error)); return; }
    render_rows(*rows,false);
    if (!rows->empty()) next_before_ = rows->back().id;
    older_->setEnabled(rows->size() == 200);
    status_message(query_status_,StatusTone::success,QStringLiteral("%1 rows · newest imported first (not capture-time order) · one indexed location · %2").arg(static_cast<qulonglong>(rows->size())).arg(path));
    if (anchor > 0) {
        if (!rows->empty() && rows->front().id == anchor) { table_->selectRow(0); status_message(query_status_,StatusTone::success,status_plain_text(query_status_) + QStringLiteral(" · Example packet ID %1 selected").arg(static_cast<qlonglong>(anchor))); }
        else status_message(query_status_,StatusTone::warning,status_plain_text(query_status_) + QStringLiteral(" · Example packet is no longer retained; showing older related rows if available."));
    }
}
}
