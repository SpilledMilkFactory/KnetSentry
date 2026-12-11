// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "packet_index.hpp"
#include "traffic_core.hpp"
#include <atomic>
#include <deque>
#include <mutex>

namespace ks {
// In-memory, session-local metadata only. Never a saved packet ID or PCAP claim.
// Only the authorized capture path may submit observations. No payloads retained.
struct LiveTrafficSnapshot {
    std::uint64_t revision{}, epoch{}, received{}, evicted{}, invalid{};
    bool active{};
    std::size_t retained{};
    std::vector<IndexedPacket> rows;
};
class LiveTrafficIndex final {
public:
    static constexpr std::size_t capacity = 2048, page_size = 200;
    void set_enabled(bool enabled) {
        std::lock_guard lock(mutex_);
        if (this->enabled() == enabled) return;
        clear_locked(); consent_.fetch_add(1);
    }
    bool enabled() const { return (consent_.load() & 1u) != 0u; }
    void begin_session() { std::lock_guard lock(mutex_); clear_locked(); active_ = true; }
    void end_session() { std::lock_guard lock(mutex_); if (active_) { active_ = false; ++revision_; } }
    // The packet has already passed both structural and scope checks in Capture.
    // Recheck consent under the lock; a disabled view retains no observations.
    template<class Metadata>
    void observe(const Metadata& m, unsigned captured, unsigned wire, std::int64_t sec, std::int64_t usec) {
        const auto consent = consent_.load();
        if ((consent & 1u) == 0u) return;
        std::lock_guard lock(mutex_);
        if (consent_.load() != consent || !active_) return;
        if (sequence_ == std::numeric_limits<std::int64_t>::max() || sec < 0 || sec > 0xffffffffLL || usec < 0 || usec >= 1000000 || captured > wire || captured > 65535u) {
            ++invalid_; ++revision_; return;
        }
        IndexedPacket p;
        p.id = ++sequence_; p.time_us = sec * 1000000 + usec;
        p.source = m.packet.source; p.destination = m.packet.destination;
        p.protocol = m.packet.protocol; p.ip_bytes = m.packet.bytes; p.vlan = m.packet.vlan;
        p.source_port = m.source_port; p.destination_port = m.destination_port;
        p.captured_bytes = captured; p.wire_bytes = wire;
        if (rows_.size() == capacity) { rows_.pop_front(); ++evicted_; }
        rows_.push_back(std::move(p)); ++received_; ++revision_;
    }
    std::optional<LiveTrafficSnapshot> snapshot(const PacketQuery& query = {}, std::optional<std::uint64_t> known = {}) const {
        std::lock_guard lock(mutex_);
        if (known && *known == revision_) return {};
        LiveTrafficSnapshot s{revision_,epoch_,received_,evicted_,invalid_,active_,rows_.size(),{}};
        s.rows.reserve(std::min(page_size, rows_.size()));
        for (auto it = rows_.rbegin(); it != rows_.rend() && s.rows.size() < page_size; ++it) {
            const auto& p = *it;
            if (query.address && p.source != *query.address && p.destination != *query.address) continue;
            if (query.protocol && p.protocol != *query.protocol) continue;
            if (query.port && p.source_port != query.port && p.destination_port != query.port) continue;
            if (query.vlan && p.vlan != *query.vlan) continue;
            if (p.time_us < query.cutoff_us) continue;
            s.rows.push_back(p);
        }
        return s;
    }
private:
    void clear_locked() { rows_.clear(); received_ = evicted_ = invalid_ = 0; ++revision_; ++epoch_; }
    mutable std::mutex mutex_;
    // Odd generations admit observations; toggling invalidates an in-flight admission.
    std::atomic_uint64_t consent_{0};
    bool active_{};
    std::deque<IndexedPacket> rows_;
    std::int64_t sequence_{};
    std::uint64_t revision_{}, epoch_{}, received_{}, evicted_{}, invalid_{};
};
}
