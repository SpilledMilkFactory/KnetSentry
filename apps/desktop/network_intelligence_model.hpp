// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/service/health_client.hpp>
#include <knetsentry/service/network_intelligence.hpp>
#include <QByteArray>
#include <QObject>
#include <QList>
#include <QStringList>
#include <QTimer>
#include <QtQmlIntegration/qqmlintegration.h>

namespace knetsentry::desktop {
class NetworkIntelligenceModel final : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Desktop-owned audited network projection")
    Q_PROPERTY(bool configured READ configured NOTIFY changed FINAL)
    Q_PROPERTY(bool busy READ busy NOTIFY changed FINAL)
    Q_PROPERTY(bool automatic READ automatic NOTIFY changed FINAL)
    Q_PROPERTY(QString summary READ summary NOTIFY changed FINAL)
    Q_PROPERTY(QStringList assets READ assets NOTIFY changed FINAL)
    Q_PROPERTY(int selected READ selected NOTIFY changed FINAL)
    Q_PROPERTY(QString detail READ detail NOTIFY changed FINAL)
    Q_PROPERTY(QStringList peers READ peers NOTIFY changed FINAL)
    Q_PROPERTY(QStringList peerLinks READ peerLinks NOTIFY changed FINAL)
    Q_PROPERTY(QString filter READ filter NOTIFY changed FINAL)
    Q_PROPERTY(QString coverage READ coverage NOTIFY changed FINAL)
    Q_PROPERTY(bool olderAvailable READ olderAvailable NOTIFY changed FINAL)
    Q_PROPERTY(int recordKind READ recordKind NOTIFY changed FINAL)
    Q_PROPERTY(QString address READ address NOTIFY changed FINAL)
    Q_PROPERTY(QStringList minuteLabels READ minuteLabels NOTIFY changed FINAL)
    Q_PROPERTY(QList<int> minuteBytes READ minuteBytes NOTIFY changed FINAL)
    Q_PROPERTY(QString selectedAddress READ selectedAddress NOTIFY changed FINAL)
    Q_PROPERTY(QString trafficWindow READ trafficWindow NOTIFY changed FINAL)
    Q_PROPERTY(bool trafficBusy READ trafficBusy NOTIFY changed FINAL)
    Q_PROPERTY(bool trafficMore READ trafficMore NOTIFY changed FINAL)
public:
    explicit NetworkIntelligenceModel(const QString& directory, QObject* parent = nullptr);
    [[nodiscard]] bool configured() const noexcept { return !directory_.isEmpty(); }
    [[nodiscard]] bool busy() const noexcept { return busy_; }
    [[nodiscard]] bool automatic() const noexcept { return automatic_; }
    [[nodiscard]] QString summary() const { return summary_; }
    [[nodiscard]] QStringList assets() const { return labels_; }
    [[nodiscard]] int selected() const noexcept { return selected_; }
    [[nodiscard]] QString detail() const { return detail_; }
    [[nodiscard]] QStringList peers() const { return peer_labels_; }
    [[nodiscard]] QStringList peerLinks() const { return peer_links_; }
    [[nodiscard]] QString filter() const { return filter_; }
    [[nodiscard]] QString coverage() const { return coverage_; }
    [[nodiscard]] bool olderAvailable() const noexcept { return older_; }
    [[nodiscard]] int recordKind() const noexcept { return static_cast<int>(kind_); }
    [[nodiscard]] QString address() const { return address_; }
    [[nodiscard]] QString selectedAddress() const;
    [[nodiscard]] QString trafficWindow() const { return traffic_window_; }
    [[nodiscard]] bool trafficBusy() const noexcept { return traffic_busy_; }
    [[nodiscard]] bool trafficMore() const noexcept { return traffic_more_; }
    Q_INVOKABLE void refreshTraffic(int minutes, const QString& address);
    Q_INVOKABLE void continueTraffic();
    [[nodiscard]] QStringList minuteLabels() const { return minute_labels_; }
    [[nodiscard]] QList<int> minuteBytes() const { return minute_bytes_; }
    void setDirectory(const QString& directory);
    Q_INVOKABLE void refresh();
    Q_INVOKABLE void older();
    Q_INVOKABLE void setQuery(int kind, const QString& address);
    Q_INVOKABLE void startCatalog(bool includeTraffic);
    Q_INVOKABLE void startTrafficDetails(int minutes, const QString& address);
    Q_INVOKABLE void startMaterializedCatalog();
    Q_INVOKABLE void refreshCoverage();
    Q_INVOKABLE void clear();
    Q_INVOKABLE void setAutomatic(bool enabled);
    Q_INVOKABLE void select(int row);
    Q_INVOKABLE void selectPeer(int row);
    Q_INVOKABLE void setFilter(const QString& filter);
Q_SIGNALS:
    void changed();
private:
    using Key = service::network_intelligence::AddressKey;
    using Projection = service::network_intelligence::Projection;
    void request();
    void requestCoverage();
    void requestTraffic();
    void advanceTraffic();
    void finishTraffic(const QString& message);
    void publishTraffic(bool complete);
    void advanceCoverage();
    void advance();
    void discard(const QString& reason);
    void publish(bool more, bool changed_revision);
    void rebuild(const std::optional<Key>& preserve);
    void inspect(const Key& key);
    QByteArray directory_;
    service::HealthClient client_, coverage_client_, traffic_client_;
    service::EventQuery traffic_query_;
    service::TrafficRollupPage traffic_totals_;
    QTimer traffic_exchange_, traffic_deadline_, traffic_expiry_;
    QString traffic_window_;
    bool traffic_busy_{}, traffic_more_{};
    unsigned traffic_pages_{};
    service::NetworkRead coverage_kind_{service::NetworkRead::None};
    storage::NetworkKind kind_{storage::NetworkKind::Any};
    QString address_, coverage_;
    std::optional<Key> selection_;
    service::EventQuery query_;
    std::vector<storage::EventSummary> pending_;
    std::optional<Projection> snapshot_;
    service::network_intelligence::InventoryBuilder catalog_;
    bool catalog_mode_{};
    std::optional<service::ReceiverWindow> detail_window_;
    bool materialized_mode_{};
    Projection materialized_view_;
    std::map<Key, std::uint64_t> materialized_services_, materialized_candidates_;
    std::optional<service::CatalogPage> materialized_header_;
    unsigned catalog_pages_{};
    std::vector<Key> keys_, peer_keys_;
    QStringList labels_, peer_labels_, peer_links_, minute_labels_;
    QList<int> minute_bytes_;
    QString summary_, detail_, filter_;
    QTimer exchange_, refresh_, expiry_, deadline_, coverage_exchange_, coverage_expiry_;
    int selected_{-1};
    bool busy_{}, automatic_{}, older_{};
};
} // namespace knetsentry::desktop
