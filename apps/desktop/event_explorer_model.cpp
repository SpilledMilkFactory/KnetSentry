// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "event_explorer_model.hpp"
#include <QRandomGenerator>
#include <QVariant>
#include <array>
#include <string>

namespace knetsentry::desktop {
namespace {
QString outcome_name(agent::OcsfStatus status) {
    switch (status) {
    case agent::OcsfStatus::Success: return QStringLiteral("Success");
    case agent::OcsfStatus::Failure: return QStringLiteral("Failure");
    case agent::OcsfStatus::Unknown: return QStringLiteral("Unknown");
    }
    return QStringLiteral("Unknown");
}
QString mapping_name(agent::MappingResult mapping) {
    switch (mapping) {
    case agent::MappingResult::Classified: return QStringLiteral("Classified");
    case agent::MappingResult::MetadataOnly: return QStringLiteral("Metadata only");
    case agent::MappingResult::AuditTypeUnmapped: return QStringLiteral("Audit type unmapped");
    case agent::MappingResult::Redacted: return QStringLiteral("Redacted");
    case agent::MappingResult::Unclassified: return QStringLiteral("Unclassified");
    }
    return QStringLiteral("Unknown");
}
QString mode_name(agent::JournalMode mode) {
    switch (mode) {
    case agent::JournalMode::Metadata: return QStringLiteral("Journal metadata");
    case agent::JournalMode::Authentication: return QStringLiteral("Authentication");
    case agent::JournalMode::Audit: return QStringLiteral("Audit");
    case agent::JournalMode::NetworkObservation: return QStringLiteral("LAN packet metadata");
    case agent::JournalMode::Unsupported: return QStringLiteral("Unsupported");
    }
    return QStringLiteral("Unknown");
}
QString activity_name(agent::OcsfActivity activity) {
    switch (activity) {
    case agent::OcsfActivity::Unknown: return QStringLiteral("Unknown");
    case agent::OcsfActivity::Logon: return QStringLiteral("Logon");
    case agent::OcsfActivity::Logoff: return QStringLiteral("Logoff");
    }
    return QStringLiteral("Unknown");
}
QString decimal(std::uint64_t n) { return QString::number(static_cast<qulonglong>(n)); }
} // namespace
EventExplorerModel::EventExplorerModel(const QString& directory, QObject* parent)
    : QAbstractListModel(parent), directory_(directory.toUtf8()) {
    exchange_.setInterval(20);
    expiry_.setSingleShot(true);
    expiry_.setInterval(30000);
    connect(&exchange_, &QTimer::timeout, this, &EventExplorerModel::advance);
    connect(&expiry_, &QTimer::timeout, this, &EventExplorerModel::clear);
    clear();
}
int EventExplorerModel::rowCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : static_cast<int>(rows_.size());
}
QVariant EventExplorerModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.model() != this || index.column() != 0 || index.row() < 0 ||
        index.row() >= rowCount()) { return {}; }
    const auto& e = rows_[static_cast<std::size_t>(index.row())];
    switch (role) {
    case EventLabel:
    case Qt::DisplayRole: return QStringLiteral("#%1 · %2 · %3").arg(decimal(e.id), QString::fromStdString(e.source_unit), outcome_name(e.status_id));
    case EventIdText: return QStringLiteral("#%1").arg(decimal(e.id));
    case EventSourceText: return QString::fromStdString(e.source_unit);
    case EventOutcomeText: return outcome_name(e.status_id);
    default: return {};
    }
}
QHash<int, QByteArray> EventExplorerModel::roleNames() const { return {{EventLabel, "eventLabel"}, {EventIdText, "eventIdText"}, {EventSourceText, "eventSourceText"}, {EventOutcomeText, "eventOutcomeText"}}; }
void EventExplorerModel::discard() {
    exchange_.stop(); expiry_.stop(); client_.cancel();
    beginResetModel(); rows_.clear(); endResetModel();
    busy_ = false; more_ = false; detail_.clear();
}
void EventExplorerModel::setDirectory(const QString& directory) {
    const auto next = directory.toUtf8();
    if (directory_ == next) return;
    directory_ = next; clear();
}
void EventExplorerModel::clear() {
    discard(); query_ = {};
    status_ = directory_.isEmpty() ? QStringLiteral("Unavailable — start with an explicit event-enabled manager IPC directory.") :
        QStringLiteral("No current search. Select filters and Search.");
    Q_EMIT changed();
}
void EventExplorerModel::search(const QString& source, int mode, int outcome, bool descending) {
    discard(); query_ = {};
    // Reject before converting potentially oversized QML input.
    if (source.size() > 128) { status_ = QStringLiteral("Invalid source filter."); Q_EMIT changed(); return; }
    query_.source = source.toUtf8().toStdString(); query_.mode = mode; query_.outcome = outcome; query_.descending = descending;
    if (!service::valid_event_query(query_)) { status_ = QStringLiteral("Invalid search filters."); Q_EMIT changed(); return; }
    request();
}
void EventExplorerModel::searchNetwork(const QString& address, int kind, int outcome, bool descending) {
    discard(); query_ = {};
    if (address.size() > 45 || kind < 0 || kind > 4) { status_ = tr("Invalid network filter."); Q_EMIT changed(); return; }
    query_.source = std::string(agent::network_source); query_.mode = 4; query_.outcome = outcome; query_.descending = descending;
    query_.network_kind = static_cast<storage::NetworkKind>(kind); query_.network_address = address.toUtf8().toStdString();
    if (!service::valid_event_query(query_)) { status_ = tr("Invalid numeric address or record class."); Q_EMIT changed(); return; }
    request();
}
void EventExplorerModel::next() {
    if (busy_ || !more_ || rows_.empty()) { return; }
    query_.after = rows_.back().id;
    request();
}
void EventExplorerModel::request() {
    discard();
    const auto id = QString::number(QRandomGenerator::system()->generate64(), 16).rightJustified(16, QLatin1Char('0')).toLatin1();
    client_.begin_events(std::string_view(directory_.constData(), static_cast<std::size_t>(directory_.size())),
        std::string_view(id.constData(), static_cast<std::size_t>(id.size())), query_);
    busy_ = client_.state() == service::HealthQueryState::Pending;
    status_ = busy_ ? QStringLiteral("Searching approved storage…") : QStringLiteral("Event query unavailable or rejected.");
    if (busy_) { exchange_.start(); }
    Q_EMIT changed();
}
void EventExplorerModel::advance() {
    client_.advance();
    if (client_.state() == service::HealthQueryState::Pending) { return; }
    exchange_.stop(); busy_ = false;
    const auto& result = client_.events();
    if (client_.state() != service::HealthQueryState::Available || !result) {
        status_ = QStringLiteral("Event query unavailable or rejected. Search again.");
    } else if (result->page.status == storage::StoreStatus::Ok) {
        query_.session = result->session; query_.revision = result->page.revision;
        beginResetModel(); rows_ = result->page.events; endResetModel();
        more_ = result->page.more;
        status_ = rows_.empty() ? QStringLiteral("No matching stored events in this snapshot.") :
            QStringLiteral("%1 matching records on this page — stored snapshot, not live monitoring. %2")
                .arg(rowCount()).arg(more_ ? tr("More matching records available.") : tr("End of matching results."));
        expiry_.start();
    } else if (result->page.status == storage::StoreStatus::IntegrityFailure) {
        status_ = QStringLiteral("Evidence integrity verification failed. No records displayed.");
    } else if (result->page.status == storage::StoreStatus::Stale) {
        status_ = QStringLiteral("Storage snapshot changed. Start a new search.");
    } else { status_ = QStringLiteral("Approved event storage unavailable."); }
    client_.cancel();
    Q_EMIT changed();
}
void EventExplorerModel::select(int row) {
    detail_.clear();
    if (row >= 0 && row < rowCount()) {
        const auto& e = rows_[static_cast<std::size_t>(row)];
        detail_ = QStringLiteral("Event ID: %1\nSource: %2\nCollector: %3\nSource time (Unix ms): %4\nReceiver time (Unix ms): %5\nOCSF class: %6\nActivity: %7\nOutcome: %8\nMapping: %9\nSeverity: Unknown (mapping revision 1)")
            .arg(decimal(e.id), QString::fromStdString(e.source_unit), mode_name(e.source_mode),
                 decimal(e.time_ms), decimal(e.received_ms), decimal(static_cast<std::uint64_t>(e.class_uid)),
                 activity_name(e.activity_id), outcome_name(e.status_id), mapping_name(e.mapping));
        if (e.network) {
            const auto& n = *e.network;
            const auto& p = n.packet;
            if (p.protocol == agent::live_packet::LanProtocol::DiscoveryNeighbor) {
                detail_ += QStringLiteral("\nUnauthenticated kernel reachable-neighbor observation (not a confirmed probe response)\nInterface: %1 (%2)\nTarget: %3\nObserved MAC: %4")
                    .arg(QString::fromStdString(n.approved.interface), decimal(p.interface_index),
                         QString::fromStdString(p.ipv6 ? core::live_lan::ipv6_text(p.destination6) : core::live_lan::address_text(p.destination)),
                         QString::number(static_cast<qulonglong>(p.target_mac), 16).rightJustified(12, QLatin1Char('0')));
            } else if (p.protocol == agent::live_packet::LanProtocol::DiscoveryTcp) {
                detail_ += QStringLiteral("\nUnauthenticated active TCP discovery observation\nInterface: %1 (%2)\nTarget: %3:%4\nOutcome: %5")
                    .arg(QString::fromStdString(n.approved.interface), decimal(p.interface_index),
                         p.ipv6 ? QStringLiteral("[") + QString::fromStdString(core::live_lan::ipv6_text(p.destination6)) + QStringLiteral("]") :
                             QString::fromStdString(core::live_lan::address_text(p.destination)), decimal(p.destination_port),
                         p.discovery_result == 1 ? QStringLiteral("connection established") : QStringLiteral("connection refused"));
                constexpr std::array<std::string_view, 10> signatures{"unknown", "SSH 2.0", "SSH 1.99", "RFB 3.3", "RFB 3.7", "RFB 3.8", "SMTP", "FTP", "POP3", "IMAP"};
                detail_ += QStringLiteral("\nObserved server greeting signature (unverified): %1").arg(QString::fromStdString(std::string(signatures.at(static_cast<std::size_t>(p.service_signature)))));
            } else if (p.protocol == agent::live_packet::LanProtocol::Ndp) {
                detail_ += tr("IPv6 neighbor discovery (unauthenticated): type %1, source %2, destination %3, target %4\n")
                    .arg(decimal(p.ndp_type), QString::fromStdString(core::live_lan::ipv6_text(p.source6)),
                         QString::fromStdString(core::live_lan::ipv6_text(p.destination6)), QString::fromStdString(core::live_lan::ipv6_text(p.ndp_target6)));
            } else if (p.ipv6) {
                detail_ += QStringLiteral("\nUnauthenticated IPv6 packet observation\nInterface: %1 (%2)\nSource IPv6: [%3]:%4\nDestination IPv6: [%5]:%6\nIP protocol: %7\nIP bytes: %8\nLink/scope: %9")
                    .arg(QString::fromStdString(n.approved.interface), decimal(p.interface_index),
                         QString::fromStdString(core::live_lan::ipv6_text(p.source6)), decimal(p.source_port),
                         QString::fromStdString(core::live_lan::ipv6_text(p.destination6)), decimal(p.destination_port),
                         decimal(static_cast<std::uint64_t>(p.protocol)), decimal(p.ip_bytes),
                         decimal(static_cast<std::uint64_t>(p.link)) + QStringLiteral("/") + decimal(static_cast<std::uint64_t>(p.scope)));
            } else if (p.protocol == agent::live_packet::LanProtocol::Arp) {
                const auto mac = [](std::uint64_t value) { return QString::number(static_cast<qulonglong>(value), 16).rightJustified(12, QLatin1Char('0')); };
                detail_ += QStringLiteral("\nUnauthenticated ARP observation\nInterface: %1 (%2)\nSender IPv4: %3\nTarget IPv4: %4\nSender MAC: %5\nTarget MAC: %6\nARP operation: %7")
                    .arg(QString::fromStdString(n.approved.interface), decimal(p.interface_index),
                         QString::fromStdString(core::live_lan::address_text(p.source)),
                         QString::fromStdString(core::live_lan::address_text(p.destination)),
                         mac(p.sender_mac), mac(p.target_mac), decimal(p.arp_operation));
            } else detail_ += QStringLiteral("\nUnauthenticated packet observation\nInterface: %1 (%2)\nSource IPv4: %3:%4\nDestination IPv4: %5:%6\nIP protocol: %7\nIP bytes: %8\nLink/scope: %9")
                .arg(QString::fromStdString(n.approved.interface), decimal(p.interface_index),
                    QString::fromStdString(core::live_lan::address_text(p.source)), decimal(p.source_port),
                    QString::fromStdString(core::live_lan::address_text(p.destination)), decimal(p.destination_port),
                    decimal(static_cast<std::uint64_t>(p.protocol)), decimal(p.ip_bytes),
                    decimal(static_cast<std::uint64_t>(p.link)) + QStringLiteral("/") + decimal(static_cast<std::uint64_t>(p.scope)));
            if (p.vlan) detail_ += QStringLiteral("\nObserved VLAN: ID %1, priority %2, DEI %3, TPID 0x%4 (not an authorization claim)")
                .arg(decimal(p.vlan->tci & 0x0fffU), decimal(p.vlan->tci >> 13U), decimal((p.vlan->tci >> 12U) & 1U),
                    QString::number(p.vlan->tpid, 16));
            if (n.addressless) detail_ += QStringLiteral("\nObservation interface: explicitly approved addressless interface (mirror/TAP intended)");
        }
    }
    Q_EMIT changed();
}
} // namespace knetsentry::desktop
