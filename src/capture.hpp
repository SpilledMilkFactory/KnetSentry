// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery.hpp"
#include "traffic_core.hpp"
#include <QElapsedTimer>
#include <QByteArray>
#include <memory>

namespace ks {
struct CaptureStats {
    std::uint64_t rejected{}, full_batches{};
    std::optional<unsigned> kernel_drops;
    double bits_per_second{};
    bool rate_available{};
};
// The pcap handle belongs to the GUI thread. Each nonblocking poll has a fixed work budget.
class Capture final {
public:
    Capture();
    ~Capture();
    Capture(const Capture&) = delete;
    Capture& operator=(const Capture&) = delete;
    std::function<void(const QByteArray&, quint32, quint32, quint32)> recorded;
    bool start(const Lan& lan, bool promiscuous, QString& error, bool full_packets = false);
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
    QElapsedTimer clock_;
    unsigned snaplen_{96};
    std::uint64_t last_ms_{}, last_bytes_{};
};
}
