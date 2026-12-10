// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery.hpp"
#include "traffic_core.hpp"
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
    std::uint64_t rejected{}, full_batches{};
    std::uint64_t counter_sample_ms{};
    std::optional<unsigned> kernel_drops, kernel_received, interface_drops;
    double bits_per_second{};
    bool rate_available{}, batch_limited{};
};
// The pcap handle belongs to the GUI thread. Each nonblocking poll has a fixed work budget.
class Capture final {
public:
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
}
