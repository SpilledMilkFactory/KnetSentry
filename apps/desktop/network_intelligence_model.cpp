// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "network_intelligence_model.hpp"
#include <QDateTime>
#include <QRandomGenerator>
#include <QTimeZone>
#include <algorithm>
#include <array>
#include <limits>

namespace knetsentry::desktop {
namespace {
namespace ni = service::network_intelligence;
QString number(std::uint64_t n) { return QString::number(static_cast<qulonglong>(n)); }
QString timestamp(std::uint64_t ms) {
    if (ms > static_cast<std::uint64_t>(std::numeric_limits<qint64>::max())) return QObject::tr("Unknown time");
    return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(ms), QTimeZone::utc()).toString(Qt::ISODateWithMs);
}
QString label(const ni::AddressKey& key) {
    return QString::fromStdString(key.address) + (key.local ? QObject::tr(" · LAN · ") : QObject::tr(" · external peer · ")) +
        QString::fromStdString(key.segment);
}
QString traffic(const ni::Traffic& value) {
    return QObject::tr("%1 packet observations / %2 IP bytes").arg(number(value.packets), number(value.bytes));
}
QString signature(agent::live_packet::ServiceSignature value) {
    constexpr std::array<std::string_view, 10> names{"unknown", "SSH 2.0", "SSH 1.99", "RFB 3.3", "RFB 3.7", "RFB 3.8", "SMTP", "FTP", "POP3", "IMAP"};
    return QString::fromStdString(std::string(names.at(static_cast<std::size_t>(value))));
}
QString state_name(service::NetworkReadState state) {
    using S = service::NetworkReadState;
    switch (state) {
    case S::Inactive: return QObject::tr("inactive");
    case S::Starting: return QObject::tr("starting");
    case S::Active: return QObject::tr("active");
    case S::Complete: return QObject::tr("complete");
    case S::Stopped: return QObject::tr("stopped");
    case S::Withdrawn: return QObject::tr("withdrawn");
    }
    return QObject::tr("unknown");
}
QString protocol(std::uint16_t value) {
    switch (value) {
    case 1: return QStringLiteral("ICMP");
    case 6: return QStringLiteral("TCP");
    case 17: return QStringLiteral("UDP");
    case 58: return QStringLiteral("ICMPv6");
    default: return QObject::tr("Unknown");
    }
}
} // namespace
NetworkIntelligenceModel::NetworkIntelligenceModel(const QString& directory, QObject* parent)
    : QObject(parent), directory_(directory.toUtf8()) {
    exchange_.setInterval(20); refresh_.setInterval(15000);
    traffic_exchange_.setInterval(20);
    traffic_deadline_.setInterval(6000); traffic_deadline_.setSingleShot(true);
    traffic_expiry_.setInterval(30000); traffic_expiry_.setSingleShot(true);
    connect(&traffic_exchange_, &QTimer::timeout, this, &NetworkIntelligenceModel::advanceTraffic);
    connect(&traffic_deadline_, &QTimer::timeout, this, [this] { finishTraffic(tr("Traffic window deadline exceeded; no coherent total available.")); });
    connect(&traffic_expiry_, &QTimer::timeout, this, [this] { finishTraffic(tr("Traffic window expired.")); });
    expiry_.setInterval(30000); expiry_.setSingleShot(true);
    deadline_.setInterval(6000); deadline_.setSingleShot(true);
    coverage_exchange_.setInterval(20); coverage_expiry_.setInterval(30000); coverage_expiry_.setSingleShot(true);
    connect(&coverage_exchange_, &QTimer::timeout, this, &NetworkIntelligenceModel::advanceCoverage);
    connect(&coverage_expiry_, &QTimer::timeout, this, [this] { coverage_ = tr("Live accounting expired."); Q_EMIT changed(); });
    connect(&exchange_, &QTimer::timeout, this, &NetworkIntelligenceModel::advance);
    connect(&refresh_, &QTimer::timeout, this, [this] { refresh(); refreshCoverage(); if (!traffic_busy_ && !traffic_more_) refreshTraffic(1, QString{}); });
    connect(&expiry_, &QTimer::timeout, this, [this] { discard(tr("Stored network snapshot expired. Refresh to view evidence.")); });
    connect(&deadline_, &QTimer::timeout, this, [this] {
        if (materialized_mode_ && materialized_header_ && !materialized_view_.assets.empty()) publish(true, false);
        else if (catalog_mode_ && catalog_.records() != 0) publish(true, false);
        else if (!pending_.empty()) publish(true, false);
        else discard(tr("Network snapshot query deadline exceeded."));
    });
    clear();
}
void NetworkIntelligenceModel::setDirectory(const QString& directory) {
    if (directory_ == directory.toUtf8()) return;
    directory_ = directory.toUtf8(); clear();
}
void NetworkIntelligenceModel::discard(const QString& reason) {
    client_.cancel(); exchange_.stop(); expiry_.stop(); deadline_.stop(); pending_.clear();
    catalog_ = ni::InventoryBuilder(detail_window_.has_value()); catalog_pages_ = 0;
    materialized_view_ = {}; materialized_services_.clear(); materialized_candidates_.clear(); materialized_header_.reset();
    query_ = {}; snapshot_.reset(); keys_.clear(); peer_keys_.clear(); labels_.clear(); peer_labels_.clear(); peer_links_.clear(); minute_labels_.clear(); minute_bytes_.clear();
    selected_ = -1; detail_.clear(); busy_ = false; older_ = false; summary_ = reason; Q_EMIT changed();
}
void NetworkIntelligenceModel::clear() {
    automatic_ = false; catalog_mode_ = false; materialized_mode_ = false; detail_window_.reset(); refresh_.stop(); filter_.clear(); address_.clear(); kind_ = storage::NetworkKind::Any; selection_.reset();
    coverage_client_.cancel(); coverage_exchange_.stop(); coverage_expiry_.stop(); coverage_kind_ = service::NetworkRead::None;
    coverage_ = tr("Live capture and discovery accounting not requested.");
    finishTraffic(tr("No traffic window requested."));
    discard(configured() ? tr("No current network snapshot. Refresh to inspect indexed evidence.") :
        tr("Network intelligence unavailable — no explicitly approved event IPC directory."));
}
void NetworkIntelligenceModel::setAutomatic(bool enabled) {
    automatic_ = enabled && configured();
    if (automatic_) { refresh_.start(); refresh(); refreshCoverage(); refreshTraffic(1, QString{}); } else refresh_.stop();
    Q_EMIT changed();
}
void NetworkIntelligenceModel::refresh() {
    if (!configured() || busy_) return;
    if (selected_ >= 0) selection_ = keys_.at(static_cast<std::size_t>(selected_));
    // Clear any old snapshot before a new manager/revision is consulted.
    discard(tr("Reading audited indexed network evidence…"));
    query_.mode = 4; query_.source = std::string(agent::network_source); query_.descending = true;
    query_.network_kind = kind_; query_.network_address = address_.toUtf8().toStdString();
    query_.traffic_window = detail_window_; query_.traffic_details = detail_window_.has_value();
    if (materialized_mode_) { query_.materialized_catalog = true; query_.descending = false; }
    busy_ = true; deadline_.start(); request(); Q_EMIT changed();
}
QString NetworkIntelligenceModel::selectedAddress() const {
    return selected_ >= 0 ? QString::fromStdString(keys_.at(static_cast<std::size_t>(selected_)).address) : QString{};
}
void NetworkIntelligenceModel::setQuery(int kind, const QString& address) {
    if (kind < 0 || kind > 4 || address.size() > 45 || busy_) return;
    const auto requested = static_cast<storage::NetworkKind>(kind);
    const auto numeric = address.toUtf8().toStdString();
    if (!storage::valid_network_filter({requested, numeric})) {
        discard(tr("Invalid exact IPv4 or canonical IPv6 address.")); return;
    }
    catalog_mode_ = false; materialized_mode_ = false; detail_window_.reset(); kind_ = requested; address_ = address; filter_.clear(); selection_.reset(); refresh();
}
void NetworkIntelligenceModel::startCatalog(bool includeTraffic) {
    if (!configured() || busy_) return;
    automatic_ = false; refresh_.stop(); catalog_mode_ = true; materialized_mode_ = false; detail_window_.reset();
    kind_ = includeTraffic ? storage::NetworkKind::Any : storage::NetworkKind::Inventory;
    address_.clear(); filter_.clear(); selection_.reset(); refresh();
}
void NetworkIntelligenceModel::startTrafficDetails(int minutes, const QString& address) {
    if (!configured() || busy_ || (minutes != 1 && minutes != 15 && minutes != 60 && minutes != 1440) || address.size() > 45) return;
    if (!storage::valid_network_filter({storage::NetworkKind::Traffic, address.toUtf8().toStdString()})) {
        discard(tr("Invalid exact address for detailed traffic window.")); return;
    }
    const auto now = QDateTime::currentMSecsSinceEpoch();
    const auto duration = static_cast<qint64>(minutes) * 60000;
    if (now <= duration) { discard(tr("Invalid receiver clock.")); return; }
    automatic_ = false; refresh_.stop(); catalog_mode_ = true; materialized_mode_ = false;
    detail_window_ = service::ReceiverWindow{static_cast<std::uint64_t>(now - duration), static_cast<std::uint64_t>(now - 1)};
    kind_ = storage::NetworkKind::Traffic; address_ = address; filter_.clear(); selection_.reset(); refresh();
}
void NetworkIntelligenceModel::startMaterializedCatalog() {
    if (!configured() || busy_) return;
    automatic_ = false; refresh_.stop(); catalog_mode_ = true; materialized_mode_ = true;
    detail_window_.reset(); kind_ = storage::NetworkKind::Any;
    address_.clear(); filter_.clear(); selection_.reset(); refresh();
}
void NetworkIntelligenceModel::older() {
    if (!older_ || busy_) return;
    automatic_ = false; refresh_.stop();
    if (catalog_mode_) {
        // Preserve the cursor, builder and revision; never merge a new revision.
        client_.cancel(); exchange_.stop(); expiry_.stop(); deadline_.stop();
        catalog_pages_ = 0; older_ = false;
        summary_ = tr("Continuing the same retained-index inventory revision…");
    } else {
        const auto continuation = query_;
        discard(tr("Reading older indexed network records…"));
        query_ = continuation;
    } busy_ = true; deadline_.start(); request(); Q_EMIT changed();
}
void NetworkIntelligenceModel::finishTraffic(const QString& message) {
    traffic_client_.cancel(); traffic_exchange_.stop(); traffic_deadline_.stop(); traffic_expiry_.stop();
    traffic_query_ = {}; traffic_totals_ = {}; traffic_pages_ = 0; traffic_busy_ = false; traffic_more_ = false;
    traffic_window_ = message; Q_EMIT changed();
}
void NetworkIntelligenceModel::refreshTraffic(int minutes, const QString& address) {
    if (!configured() || traffic_busy_ || (minutes != 1 && minutes != 15 && minutes != 60 && minutes != 1440) || address.size() > 45) return;
    const auto numeric = address.toUtf8().toStdString();
    if (!storage::valid_network_filter({storage::NetworkKind::Traffic, numeric})) {
        finishTraffic(tr("Invalid exact address for traffic window.")); return;
    }
    const auto now = QDateTime::currentMSecsSinceEpoch();
    const auto duration = static_cast<qint64>(minutes) * 60000;
    if (now <= duration) { finishTraffic(tr("Invalid receiver clock.")); return; }
    finishTraffic(tr("Reading audited receiver-time traffic totals…"));
    traffic_query_.mode = 4; traffic_query_.source = std::string(agent::network_source); traffic_query_.descending = true;
    traffic_query_.network_kind = storage::NetworkKind::Traffic; traffic_query_.network_address = numeric;
    traffic_query_.traffic_window = service::ReceiverWindow{static_cast<std::uint64_t>(now - duration), static_cast<std::uint64_t>(now - 1)};
    traffic_busy_ = true; traffic_deadline_.start(); requestTraffic(); Q_EMIT changed();
}
void NetworkIntelligenceModel::continueTraffic() {
    if (!configured() || traffic_busy_ || !traffic_more_ || !traffic_query_.traffic_window) return;
    automatic_ = false; refresh_.stop(); traffic_expiry_.stop();
    traffic_pages_ = 0; traffic_more_ = false; traffic_busy_ = true;
    traffic_deadline_.start(); requestTraffic(); Q_EMIT changed();
}
void NetworkIntelligenceModel::requestTraffic() {
    const auto id = QString::number(QRandomGenerator::system()->generate64(), 16).rightJustified(16, QLatin1Char('0')).toLatin1();
    traffic_client_.begin_events(std::string_view(directory_.constData(), static_cast<std::size_t>(directory_.size())),
        std::string_view(id.constData(), static_cast<std::size_t>(id.size())), traffic_query_);
    if (traffic_client_.state() != service::HealthQueryState::Pending) { finishTraffic(tr("Traffic window unavailable.")); return; }
    traffic_exchange_.start();
}
void NetworkIntelligenceModel::advanceTraffic() {
    traffic_client_.advance();
    if (traffic_client_.state() == service::HealthQueryState::Pending) return;
    traffic_exchange_.stop();
    const auto& reply = traffic_client_.events();
    if (traffic_client_.state() != service::HealthQueryState::Available || !reply ||
        reply->page.status != storage::StoreStatus::Ok || !reply->traffic ||
        (!traffic_query_.session.empty() && (reply->session != traffic_query_.session || reply->page.revision != traffic_query_.revision))) {
        finishTraffic(tr("Traffic window unavailable or storage revision changed; no mixed totals displayed.")); return;
    }
    const auto& r = *reply->traffic;
    traffic_query_.session = reply->session; traffic_query_.revision = reply->page.revision;
    const auto add = [](std::uint64_t& total, std::uint64_t value) {
        if (value > UINT64_MAX - total) return false;
        total += value; return true;
    };
    if (!add(traffic_totals_.records, r.records) || !add(traffic_totals_.inbound_packets, r.inbound_packets) ||
        !add(traffic_totals_.inbound_bytes, r.inbound_bytes) || !add(traffic_totals_.outbound_packets, r.outbound_packets) ||
        !add(traffic_totals_.outbound_bytes, r.outbound_bytes) || !add(traffic_totals_.local_packets, r.local_packets) ||
        !add(traffic_totals_.local_bytes, r.local_bytes)) {
        finishTraffic(tr("Traffic aggregate overflow; no total asserted.")); return;
    }
    ++traffic_pages_;
    traffic_query_.after = r.cursor;
    if (!reply->page.more || traffic_pages_ == 32) { publishTraffic(!reply->page.more); return; }
    traffic_client_.cancel(); requestTraffic();
}
void NetworkIntelligenceModel::publishTraffic(bool complete) {
    const auto window = *traffic_query_.traffic_window;
    const auto duration = window.through_ms - window.from_ms + 1;
    const auto& t = traffic_totals_;
    const auto line = [&](std::uint64_t packets, std::uint64_t bytes) {
        const auto base = tr("%1 observations / %2 IP bytes").arg(number(packets), number(bytes));
        return complete ? base + (bytes <= UINT64_MAX / 8000U ? tr(" / %1 observed bit/s").arg(number(bytes * 8000U / duration)) : tr(" / rate out of range")) : base;
    };
    const auto scope = traffic_query_.network_address.empty() ? tr("all approved observation scopes") :
        QString::fromStdString(traffic_query_.network_address) + tr(" (all matching scopes)");
    auto message = tr("Receiver-time window %1 – %2 · %3\nInbound: %4\nOutbound: %5\nEast-west: %6")
        .arg(timestamp(window.from_ms), timestamp(window.through_ms), scope, line(t.inbound_packets, t.inbound_bytes),
            line(t.outbound_packets, t.outbound_bytes), line(t.local_packets, t.local_bytes));
    message += complete ? tr("\nComplete matching retained index scan. Observed rates are not physical link bandwidth; capture loss, retention and duplicate sensors may affect them.") :
        tr("\nPartial window (%1 records): continue the same retained-index revision; no rate asserted.").arg(number(t.records));
    if (complete) finishTraffic(message);
    else {
        traffic_client_.cancel(); traffic_exchange_.stop(); traffic_deadline_.stop();
        traffic_busy_ = false; traffic_more_ = true; traffic_window_ = message; Q_EMIT changed();
    }
    traffic_expiry_.start();
}
void NetworkIntelligenceModel::refreshCoverage() {
    if (!configured() || coverage_kind_ != service::NetworkRead::None) return;
    coverage_expiry_.stop(); coverage_ = tr("Reading independently audited session counters…");
    coverage_kind_ = service::NetworkRead::Capture; requestCoverage(); Q_EMIT changed();
}
void NetworkIntelligenceModel::requestCoverage() {
    const auto id = QString::number(QRandomGenerator::system()->generate64(), 16).rightJustified(16, QLatin1Char('0')).toLatin1();
    coverage_client_.begin_network(std::string_view(directory_.constData(), static_cast<std::size_t>(directory_.size())),
        std::string_view(id.constData(), static_cast<std::size_t>(id.size())), coverage_kind_);
    coverage_exchange_.start();
}
void NetworkIntelligenceModel::advanceCoverage() {
    coverage_client_.advance();
    if (coverage_client_.state() == service::HealthQueryState::Pending) return;
    coverage_exchange_.stop();
    using R = service::NetworkRead;
    const auto& result = coverage_client_.network();
    if (!result || coverage_client_.state() != service::HealthQueryState::Available) {
        coverage_ = tr("Capture/discovery accounting unavailable or not authorized for this manager.");
        coverage_kind_ = R::None; coverage_client_.cancel(); Q_EMIT changed(); return;
    }
    const auto& c = result->counts;
    const auto state = state_name(result->state);
    if (coverage_kind_ == R::Capture) {
        coverage_ = tr("Capture (%1): %2 examined · %3 accepted · %4 unsupported · %5 rejected · %6 filtered socket packets · %7 kernel drops · %8 raw / %9 indexed confirmed")
            .arg(state, number(c[1]), number(c[2]), number(c[3]), number(c[4]), number(c[5]), number(c[6]), number(c[7]), number(c[8]));
        coverage_kind_ = R::Ports;
    } else if (coverage_kind_ == R::Ports) {
        coverage_ += tr("\nPort discovery (%1): %2 planned · %3 attempted · %4 open · %5 refused · %6 unknown · %7 denied · %8 confirmed")
            .arg(state, number(c[0]), number(c[1]), number(c[2]), number(c[3]), number(c[4]), number(c[5]), number(c[6]));
        coverage_kind_ = R::Hosts;
    } else if (coverage_kind_ == R::Hosts) {
        coverage_ += tr("\nHost discovery (%1): %2 planned · %3 responsive · %4 nonresponsive · %5 unreachable · %6 untested · %7 recognized greetings · %8 unstarted port checks")
            .arg(state, number(c[0]), number(c[1]), number(c[2]), number(c[3]), number(c[4]), number(c[5]), number(c[6]));
        coverage_kind_ = R::Rates;
    } else {
        coverage_ += tr("\nLive durable admission rates (%1)").arg(state);
        if (result->state == service::NetworkReadState::Active) {
            const auto rate = [&](std::uint64_t bytes) {
                return bytes <= UINT64_MAX / 8U ? tr("%1 observed bit/s").arg(number(bytes * 8U / c[0])) : tr("rate out of range");
            };
            coverage_ += tr(" over %1 complete monotonic seconds: inbound %2 · outbound %3 · east-west %4")
                .arg(number(c[0]), rate(c[2]), rate(c[4]), rate(c[6]));
        } else coverage_ += tr(" — no current complete rate window.");
        coverage_ += tr("\nSeparate session-local reads, not a synchronized snapshot or whole-LAN visibility guarantee. Read at %1.")
            .arg(QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
        coverage_kind_ = R::None; coverage_expiry_.start();
    }
    coverage_client_.cancel();
    if (coverage_kind_ != R::None) requestCoverage();
    Q_EMIT changed();
}
void NetworkIntelligenceModel::request() {
    const auto id = QString::number(QRandomGenerator::system()->generate64(), 16).rightJustified(16, QLatin1Char('0')).toLatin1();
    client_.begin_events(std::string_view(directory_.constData(), static_cast<std::size_t>(directory_.size())),
        std::string_view(id.constData(), static_cast<std::size_t>(id.size())), query_);
    if (client_.state() != service::HealthQueryState::Pending) { discard(tr("Network evidence query unavailable.")); return; }
    exchange_.start();
}
void NetworkIntelligenceModel::advance() {
    client_.advance();
    if (client_.state() == service::HealthQueryState::Pending) return;
    exchange_.stop();
    const auto& response = client_.events();
    if (client_.state() != service::HealthQueryState::Available || !response) {
        discard(tr("Network evidence query unavailable or rejected.")); return;
    }
    if (materialized_mode_) {
        if (response->page.status != storage::StoreStatus::Ok || !response->catalog ||
            (!query_.session.empty() && (response->session != query_.session || response->page.revision != query_.revision))) {
            discard(tr("Manager catalog unavailable, rebuilding, or snapshot expired. Refresh to retry.")); return;
        }
        const auto& page = *response->catalog;
        if (materialized_header_ && (materialized_header_->records != page.records || materialized_header_->receiver_ms != page.receiver_ms ||
            materialized_header_->total != page.total || materialized_header_->caught_up != page.caught_up)) {
            discard(tr("Inconsistent manager catalog publication.")); return;
        }
        if (!materialized_header_) {
            materialized_header_ = page; materialized_header_->entries.clear();
            materialized_view_.records = static_cast<std::size_t>(page.records);
        }
        for (const auto& entry : page.entries) {
            if ((!materialized_view_.assets.empty() && !(materialized_view_.assets.rbegin()->first < entry.key)) ||
                !materialized_view_.assets.emplace(entry.key, entry.asset).second) {
                discard(tr("Duplicate or unordered manager catalog entry.")); return;
            }
            materialized_services_.emplace(entry.key, entry.service_count);
            materialized_candidates_.emplace(entry.key, entry.candidate_count);
        }
        if (materialized_view_.assets.size() > page.total || (!response->page.more && materialized_view_.assets.size() != page.total)) {
            discard(tr("Invalid manager catalog page extent.")); return;
        }
        query_.session = response->session; query_.revision = response->page.revision;
        query_.after = materialized_view_.assets.size(); ++catalog_pages_;
        if (!response->page.more || catalog_pages_ == 64) { publish(response->page.more, false); return; }
        client_.cancel(); request(); return;
    }
    if (catalog_mode_) {
        if (response->page.status != storage::StoreStatus::Ok ||
            (!query_.session.empty() && (response->session != query_.session || response->page.revision != query_.revision)) ||
            !catalog_.append(response->page.events, response->page.more)) {
            discard(tr("Catalog unavailable: revision changed, invalid evidence, or explicit catalog capacity exceeded. No mixed inventory displayed.")); return;
        }
        query_.session = response->session; query_.revision = response->page.revision;
        if (!response->page.events.empty()) query_.after = response->page.events.back().id;
        ++catalog_pages_;
        if (!response->page.more || catalog_pages_ == 64) { publish(response->page.more, false); return; }
        client_.cancel(); request(); return;
    }
    // Under continuous ingestion a strict continuation may become stale. Show
    // only the first complete page, never combine different revisions.
    if (response->page.status == storage::StoreStatus::Stale && !pending_.empty() && response->session == query_.session) {
        pending_.resize(std::min(pending_.size(), service::event_page_size)); publish(true, true); return;
    }
    if (response->page.status != storage::StoreStatus::Ok ||
        (!query_.session.empty() && (response->session != query_.session || response->page.revision != query_.revision)) ||
        pending_.size() + response->page.events.size() > (kind_ == storage::NetworkKind::Inventory ? ni::max_records : ni::recent_records)) {
        discard(tr("Network snapshot refused, unavailable or changed manager session.")); return;
    }
    query_.session = response->session; query_.revision = response->page.revision;
    pending_.insert(pending_.end(), response->page.events.begin(), response->page.events.end());
    if (!response->page.more || pending_.size() == (kind_ == storage::NetworkKind::Inventory ? ni::max_records : ni::recent_records)) { publish(response->page.more, false); return; }
    if (response->page.events.empty()) { discard(tr("Invalid network continuation.")); return; }
    query_.after = response->page.events.back().id; client_.cancel(); request();
}
void NetworkIntelligenceModel::publish(bool more, bool changed_revision) {
    if (!pending_.empty()) query_.after = pending_.back().id;
    snapshot_ = materialized_mode_ ? std::optional<Projection>(materialized_view_) : catalog_mode_ ? catalog_.snapshot() : ni::project(pending_, more);
    client_.cancel(); exchange_.stop(); deadline_.stop(); pending_.clear(); busy_ = false;
    if (!snapshot_) { discard(tr("Invalid network snapshot; no attribution displayed.")); return; }
    const auto& s = *snapshot_;
    const auto local = std::count_if(s.assets.begin(), s.assets.end(), [](const auto& entry) { return entry.first.local; });
    if (materialized_mode_ && materialized_header_) {
        const auto& h = *materialized_header_;
        summary_ = tr("Manager-maintained catalog · %1 of %2 scoped address entries · %3 local entries shown\n%4 indexed observations processed · published %5")
            .arg(number(s.assets.size()), number(h.total), number(static_cast<std::uint64_t>(local)), number(h.records), timestamp(h.receiver_ms));
        summary_ += h.caught_up ? tr("\nCaught up at publication; newer admissions may follow.") : tr("\nBackfill in progress at publication; incomplete catalog.");
        if (more) summary_ += tr("\nMore address entries in this immutable publication; continue before it expires.");
        summary_ += tr("\nRetained evidence only. Latest evidence reference, bounded service and candidate summaries per address; use indexed history for full details. No authenticated identity asserted.");
        older_ = more; expiry_.start(); rebuild(selection_); return;
    }
    summary_ = tr("%1 indexed network records · %2 scoped LAN address entries · %3 directed conversations\nInbound: %4\nOutbound: %5\nEast-west: %6")
        .arg(number(s.records), number(static_cast<std::uint64_t>(local)), number(s.conversations.size()), traffic(s.inbound), traffic(s.outbound), traffic(s.east_west));
    if (s.records != 0) summary_ += tr("\nReceiver time range: %1 – %2").arg(timestamp(s.first_ms), timestamp(s.last_ms));
    summary_ += changed_revision ? tr("\nStorage changed during paging; first coherent page only.") : more ? tr("\nOlder records omitted by the bounded view; use Older indexed records.") : tr("\nEnd of returned indexed history.");
    if (catalog_mode_) summary_ += more ? tr("\nPartial retained catalog: continue older indexed records to accumulate the same revision.") :
        tr("\nComplete matching retained catalog. Subject to index retention; only observed/discovered addresses, not proof of all physical hosts.");
    if (detail_window_) summary_ += tr("\nDetailed traffic window %1 – %2: %3. Up to 8,192 distinct directed port/protocol conversations and 32,768 address/minute pairs; no silent clipping.")
        .arg(timestamp(detail_window_->from_ms), timestamp(detail_window_->through_ms), more ? tr("partial") : tr("complete matching retained history"));
    if (catalog_mode_ && !detail_window_) summary_ += tr("\nCatalog limits: 4,096 scoped addresses, 32,768 distinct address/service pairs, latest 16 evidence IDs per address; use traffic history for conversation details.");
    if (kind_ == storage::NetworkKind::Inventory)
        summary_ += tr("\nDurably indexed discovery and address-resolution evidence, independent of packet volume; subject to index retention. Target mentions are not confirmed devices.");
    summary_ += tr("\nNot a physical network inventory guarantee or link bandwidth measurement; duplicate observations across sensors are not deduplicated.");
    for (const auto& [id, total] : s.protocols) summary_ += tr("\n%1: %2").arg(protocol(id), traffic(total));
    older_ = more && !changed_revision; expiry_.start(); rebuild(selection_);
}
void NetworkIntelligenceModel::setFilter(const QString& filter) {
    if (filter.size() > 128) return;
    const auto preserve = selected_ >= 0 ? std::optional<Key>(keys_.at(static_cast<std::size_t>(selected_))) : std::nullopt;
    filter_ = filter; rebuild(preserve);
}
void NetworkIntelligenceModel::rebuild(const std::optional<Key>& preserve) {
    keys_.clear(); labels_.clear(); peer_keys_.clear(); peer_labels_.clear(); peer_links_.clear(); minute_labels_.clear(); minute_bytes_.clear(); detail_.clear(); selected_ = -1;
    if (snapshot_) {
        for (const auto& [key, asset] : snapshot_->assets) {
            Q_UNUSED(asset);
            if (!label(key).contains(filter_, Qt::CaseInsensitive)) continue;
            if (preserve && key == *preserve) selected_ = static_cast<int>(keys_.size());
            keys_.push_back(key); labels_.push_back(label(key));
        }
        if (selected_ < 0 && !keys_.empty()) selected_ = 0;
        if (selected_ >= 0) inspect(keys_.at(static_cast<std::size_t>(selected_)));
    }
    Q_EMIT changed();
}
void NetworkIntelligenceModel::select(int row) {
    if (!snapshot_ || row < 0 || static_cast<std::size_t>(row) >= keys_.size()) return;
    selected_ = row; selection_ = keys_.at(static_cast<std::size_t>(row)); inspect(*selection_); Q_EMIT changed();
}
void NetworkIntelligenceModel::selectPeer(int row) {
    if (!snapshot_ || row < 0 || static_cast<std::size_t>(row) >= peer_keys_.size()) return;
    const auto key = peer_keys_.at(static_cast<std::size_t>(row));
    filter_.clear(); selection_ = key; rebuild(key);
}
void NetworkIntelligenceModel::inspect(const Key& key) {
    peer_keys_.clear(); peer_labels_.clear(); peer_links_.clear(); minute_labels_.clear(); minute_bytes_.clear();
    const auto& a = snapshot_->assets.at(key);
    detail_ = label(key) + tr("\nUnauthenticated address observation; no enrolled identity, OS, manufacturer or vulnerability asserted.");
    detail_ += tr("\nSource observed: %1 · discovery response: %2 · reachable neighbor: %3 · target mentioned: %4")
        .arg(a.source_seen ? tr("yes") : tr("not in sample"), a.discovery_seen ? tr("yes") : tr("not in sample"),
            a.neighbor_seen ? tr("yes") : tr("not in sample"), a.target_only ? tr("yes") : tr("not in sample"));
    if (a.mac != 0) detail_ += a.mac_conflict ? tr("\nConflicting MAC claims; no attribution made.") :
        tr("\nObserved MAC claim: %1 (not authenticated)").arg(QString::number(static_cast<qulonglong>(a.mac), 16).rightJustified(12, QLatin1Char('0')));
    for (const auto& related : a.related_addresses)
        detail_ += tr("\nCandidate same-link address (matching unauthenticated MAC claim): %1").arg(label(related));
    detail_ += tr("\nFirst/last in returned evidence: %1 – %2\nSent: %3\nReceived: %4").arg(timestamp(a.first_ms), timestamp(a.last_ms), traffic(a.sent), traffic(a.received));
    if (materialized_mode_) {
        detail_ += tr("\nDiscovered service entries: %1 (%2 newest shown). Candidate addresses: %3 (%4 shown). Use indexed history for complete details.")
            .arg(number(materialized_services_.at(key)), number(a.services.size()), number(materialized_candidates_.at(key)), number(a.related_addresses.size()));
    }
    for (const auto& [port, observed] : a.services) {
        detail_ += tr("\nTCP %1: %2 · greeting %3 · evidence #%4 at %5").arg(number(port), observed.open ? tr("open observed") : tr("refused observed"),
            signature(observed.signature), number(observed.id), timestamp(observed.received_ms));
    }
    struct Links { ni::Traffic sent, received; };
    std::map<Key, Links> links;
    std::map<std::uint16_t, Links> protocols;
    std::map<std::pair<std::uint16_t, std::uint16_t>, Links> ports;
    const auto accumulate = [](ni::Traffic& into, const ni::Traffic& from) {
        into.packets += from.packets; into.bytes += from.bytes;
    };
    for (const auto& [conversation, total] : snapshot_->conversations) {
        if (conversation.source != key && conversation.destination != key) continue;
        const bool outgoing = conversation.source == key;
        const auto& peer = outgoing ? conversation.destination : conversation.source;
        auto& aggregate = outgoing ? links[peer].sent : links[peer].received;
        accumulate(aggregate, total);
        auto& by_protocol = protocols[conversation.protocol];
        accumulate(outgoing ? by_protocol.sent : by_protocol.received, total);
        if (conversation.protocol == 6 || conversation.protocol == 17) {
            auto& by_port = ports[{conversation.protocol, outgoing ? conversation.source_port : conversation.destination_port}];
            accumulate(outgoing ? by_port.sent : by_port.received, total);
        }
        if (conversation.source == key && conversation.destination == key) {
            accumulate(links[peer].received, total); accumulate(by_protocol.received, total);
            if (conversation.protocol == 6 || conversation.protocol == 17)
                accumulate(ports[{conversation.protocol, conversation.destination_port}].received, total);
        }
        detail_ += tr("\n%1 %2 %3:%4 → %5:%6 · %7").arg(outgoing ? tr("Sent") : tr("Received"), protocol(conversation.protocol),
            QString::fromStdString(conversation.source.address), number(conversation.source_port),
            QString::fromStdString(conversation.destination.address), number(conversation.destination_port), traffic(total));
    }
    for (const auto& [peer, totals] : links) {
        peer_keys_.push_back(peer); peer_labels_.push_back(label(peer));
        peer_links_.push_back(tr("→ %1 packets · ← %2 packets").arg(number(totals.sent.packets), number(totals.received.packets)));
    }
    for (const auto& [id, totals] : protocols)
        detail_ += tr("\nProtocol %1 · sent %2 · received %3").arg(protocol(id), traffic(totals.sent), traffic(totals.received));
    for (const auto& [id, totals] : ports)
        detail_ += tr("\nLocal endpoint %1 port %2 · sent %3 · received %4").arg(protocol(id.first), number(id.second), traffic(totals.sent), traffic(totals.received));
    detail_ += tr("\nObserved IP bytes by receiver minute (partial buckets, not bandwidth):");
    const auto skip = a.minutes.size() > 6 ? a.minutes.size() - 6 : 0;
    std::size_t index{};
    bool chart_safe = true;
    for (const auto& [minute, total] : a.minutes) {
        if (index++ < skip) continue;
        minute_labels_.push_back(timestamp(minute * 60000U));
        if (total.bytes > static_cast<std::uint64_t>(std::numeric_limits<int>::max() / 6)) chart_safe = false;
        else minute_bytes_.push_back(static_cast<int>(total.bytes));
    }
    if (!chart_safe) { minute_labels_.clear(); minute_bytes_.clear(); detail_ += tr("\nChart range exceeded; exact minute totals listed below."); }
    for (const auto& [minute, total] : a.minutes) detail_ += tr("\n%1 · %2").arg(timestamp(minute * 60000U), traffic(total));
    QStringList ids; for (auto id : a.evidence) ids.push_back(number(id));
    detail_ += tr("\nEvidence IDs (latest admission first): %1").arg(ids.join(QStringLiteral(", ")));
}
} // namespace knetsentry::desktop
