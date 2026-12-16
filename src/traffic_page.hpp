// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "status_message.hpp"
#include "storage.hpp"
#include "packet_index.hpp"
#include "live_traffic_index.hpp"
#include "flow_tracker.hpp"
#include "passive_metadata.hpp"
#include <QWidget>
#include <QTimer>
#include <QStringList>
#include <future>
#include <memory>
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;
namespace ks {
// UI owns one cancellable background job; no daemon or persistent worker service.
class TrafficPage final : public QWidget {
public:
    TrafficPage(Storage& storage, bool temporary, QWidget* parent = nullptr);
    ~TrafficPage() override;
    void schedule(const QString& path = {});
    QString dashboard_index_path() const;
    QString explorer_session() const { return normalization_session_; }
    void select_address(Ip address);
    void locations_changed();
    void set_capture_session_id(const QString& id) { normalization_session_=id; }
    void select_evidence(const QString& path, Address address, std::int64_t id, unsigned vlan = 0);
    std::function<void()> index_changed;
    std::shared_ptr<LiveTrafficIndex> live_index() const { return live_index_; }
    std::shared_ptr<FlowTracker> flows() const { return flows_; }
    std::shared_ptr<PassiveMetadata> metadata() const { return metadata_; }
private:
    void show_metadata();
    void show_flows();
    void update_vulnerability_control();
    struct JobResult { QString message; StatusTone tone{StatusTone::notice}; };
    void begin();
    void arm();
    void finished();
    void refresh_locations();
    void show_page(bool older, std::int64_t anchor = 0);
    bool read_filters(PacketQuery& query);
    void render_rows(const std::vector<IndexedPacket>& rows, bool live);
    void set_live_mode(bool enabled, bool refresh = true);
    void leave_live_mode();
    void show_live(bool force = false);
    Storage& storage_;
    QTimer delay_, poll_, retention_, live_tick_;
    std::shared_ptr<PassiveMetadata> metadata_{std::make_shared<PassiveMetadata>()};
    std::shared_ptr<FlowTracker> flows_{std::make_shared<FlowTracker>()};
    std::shared_ptr<LiveTrafficIndex> live_index_{std::make_shared<LiveTrafficIndex>()};
    std::optional<std::uint64_t> live_revision_, live_epoch_;
    PacketQuery live_query_;
    bool live_filters_valid_{}, live_paused_{};
    std::future<JobResult> job_;
    std::shared_ptr<std::atomic_bool> stop_;
    bool pending_full_{}, pending_maintenance_{}, temporary_{}, older_page_{};
    QStringList pending_files_;
    std::shared_ptr<std::atomic_uint64_t> progress_;
    QCheckBox *automatic_{}, *live_{};
    QComboBox *locations_{}, *protocol_{};
    QLineEdit *address_{}, *port_{}, *vlan_{};
    QLabel *status_{}, *query_status_{}, *title_{}, *description_{};
    QPushButton *start_{}, *cancel_{}, *older_{}, *reload_{}, *vulnerability_{}, *normalize_{};
    QTableWidget* table_{};
    std::vector<IndexedPacket> displayed_packets_;
    PacketQuery query_;
    QString query_path_, normalization_session_;
    std::int64_t next_before_{};
};
}
