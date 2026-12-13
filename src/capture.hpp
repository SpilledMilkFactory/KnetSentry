// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery.hpp"
#include "traffic_core.hpp"
#include "capture_queue.hpp"
#include "live_traffic_index.hpp"
#include "flow_tracker.hpp"
#include "passive_metadata.hpp"
#include <QElapsedTimer>
#include <QByteArray>
#include <memory>
#include <optional>

namespace ks {
// Dedicated receive input, independent of the authorized discovery scope.
struct MonitorInterface {
    QString name, mac;
    int index{};
    bool operator==(const MonitorInterface&) const = default;
};
// Linux only: active Ethernet interfaces without IPv4 or non-link-local IPv6.
// Eligibility is not proof of an actual TAP, mirror, or receive-only OS configuration.
std::vector<MonitorInterface> monitor_interfaces(const Lan& lan);
bool monitor_interface_available(const Lan& lan, const MonitorInterface& source);
// Operator identifies which of the two validated bridge members faces the gateway.
struct InlineBridge {
    MonitorInterface gateway, downstream;
    bool operator==(const InlineBridge&) const = default;
};
std::vector<InlineBridge> inline_bridge_choices(const Lan& lan);
bool inline_bridge_available(const Lan& lan, const InlineBridge& topology);
struct CaptureStats {
    std::uint64_t rejected{}, full_batches{}, invalid_recording_metadata{};
    std::uint64_t counter_sample_ms{};
    std::optional<unsigned> kernel_drops, kernel_received, interface_drops;
    double bits_per_second{};
    bool rate_available{}, batch_limited{};
};
// Single-owner backend. The worker creates, polls and destroys it on its own thread.
// Each nonblocking poll has a fixed work budget.
class Capture final {
public:
    std::shared_ptr<LiveTrafficIndex> live_index;
    std::shared_ptr<FlowTracker> flows;
    std::shared_ptr<PassiveMetadata> metadata;
    std::shared_ptr<ContinuousDetection> detection;
    Capture();
    ~Capture();
    Capture(const Capture&) = delete;
    Capture& operator=(const Capture&) = delete;
    std::function<void(const QByteArray&, quint32, quint32, quint32)> recorded;
    bool start(const Lan& lan, bool promiscuous, QString& error, bool full_packets = false,
               const std::optional<MonitorInterface>& source = {},
               const std::optional<InlineBridge>& bridge = {},
               const std::vector<MonitorPrefix>& extra = {});
    void stop();
    bool active() const;
    bool poll(QString& error);
    const Traffic& traffic() const { return traffic_; }
    const CaptureStats& stats() const { return stats_; }
    std::uint64_t elapsed_ms() const;
private:
    struct Backend;
    std::unique_ptr<Backend> backend_;
    Traffic traffic_;
    CaptureStats stats_;
    Lan lan_;
    std::optional<MonitorInterface> monitor_;
    std::optional<InlineBridge> bridge_;
    QElapsedTimer clock_;
    unsigned snaplen_{96};
    std::uint64_t last_ms_{}, last_bytes_{};
};
// GUI/consumer facade: no worker callback touches storage or widgets. All public
// methods (including recorded) belong to the consumer thread only.
class CaptureWorker final {
public:
    static constexpr std::size_t max_queue_items = 2048;
    static constexpr std::size_t max_queue_bytes = 4 * 1024 * 1024;
    CaptureWorker();
    ~CaptureWorker();
    CaptureWorker(const CaptureWorker&) = delete;
    CaptureWorker& operator=(const CaptureWorker&) = delete;
    std::function<void(const QByteArray&, quint32, quint32, quint32)> recorded;
    bool start(const Lan&, bool promiscuous, QString& error, bool full_packets = false,
               const std::optional<MonitorInterface>& source = {},
               const std::optional<InlineBridge>& bridge = {},
               const std::vector<MonitorPrefix>& extra = {}, bool recording = false,
               std::shared_ptr<LiveTrafficIndex> live_index = {}, std::shared_ptr<FlowTracker> flows = {},
               std::shared_ptr<PassiveMetadata> metadata = {}, std::shared_ptr<ContinuousDetection> detection = {});
    bool active() const;
    bool poll(QString& error);
    // Stop acquisition, join, drain the bounded queue and retain final statistics.
    // Must precede storage finalization. No more packets can arrive after return.
    bool quiesce(QString& error);
    void stop();
    const Traffic& traffic() const { return traffic_; }
    const CaptureStats& stats() const { return stats_; }
    const QueueCounters& queue_stats() const { return queue_stats_; }
    std::uint64_t elapsed_ms() const { return elapsed_ms_; }
private:
    struct State;
    std::unique_ptr<State> state_;
    Traffic traffic_;
    CaptureStats stats_;
    QueueCounters queue_stats_;
    std::uint64_t elapsed_ms_{}, generation_{};
    void refresh_snapshot();
    void drain(bool all);
};

}
