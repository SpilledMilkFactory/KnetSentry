// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "traffic_core.hpp"
#include <list>
#include <mutex>
#include <limits>

namespace ks {
struct FlowEndpoint {
    Address address;
    std::optional<unsigned> port;
    auto operator<=>(const FlowEndpoint&) const = default;
};
struct FlowKey {
    unsigned vlan{}, protocol{};
    FlowEndpoint a, b;
    auto operator<=>(const FlowKey&) const = default;
};
struct FlowDirection {
    Count count;
    std::optional<unsigned> tcp_flags; // union of observed flags, never inferred TCP state
};
struct FlowRecord {
    FlowKey key;
    std::uint64_t id{}, first_ms{}, last_ms{};
    FlowDirection ab, ba;
};
struct FlowCounters {
    std::uint64_t created{}, expired{}, evicted{}, observed{}, unclassified{}, revision{};
    std::size_t retained{}, peak{};
    bool active{};
};
struct FlowSnapshot { FlowCounters counters; std::vector<FlowRecord> rows; };
// Session-local passive tuple aggregation. Only the authorized acquisition path
// submits parsed metadata. No payload, socket state or durable evidence identity.
class FlowTracker final {
public:
    static constexpr std::size_t capacity = 4096, page_size = 200;
    static constexpr std::uint64_t idle_ms = 60000;
    void begin_session() {
        std::lock_guard lock(mutex_);
        index_.clear(); rows_.clear();
        const auto revision = counters_.revision + 1;
        counters_ = {}; counters_.revision = revision; counters_.active = true; clock_ = 0;
    }
    void end_session() {
        std::lock_guard lock(mutex_);
        if (counters_.active) { counters_.active = false; ++counters_.revision; }
    }
    void expire(std::uint64_t now) {
        std::lock_guard lock(mutex_);
        if (counters_.active) expire_locked(now);
    }
    template<class Metadata>
    void observe(const Metadata& m, std::uint64_t now) {
        std::lock_guard lock(mutex_);
        if (!counters_.active) return;
        expire_locked(now);
        const auto& p = m.packet;
        const bool transport = p.protocol == 6 || p.protocol == 17;
        // Never merge unknown transport ports into a valid TCP/UDP tuple.
        if (p.vlan > 4094u || (transport && (!m.source_port || !m.destination_port ||
                *m.source_port > 65535u || *m.destination_port > 65535u))) {
            ++counters_.unclassified; ++counters_.revision; return;
        }
        FlowEndpoint a{p.source, transport ? m.source_port : std::nullopt};
        FlowEndpoint b{p.destination, transport ? m.destination_port : std::nullopt};
        const bool reverse = b < a;
        if (reverse) std::swap(a,b);
        const FlowKey key{p.vlan,p.protocol,a,b};
        auto found = index_.find(key);
        if (found == index_.end()) {
            if (rows_.size() == capacity) { remove_oldest(); ++counters_.evicted; }
            rows_.push_front(FlowRecord{key,counters_.created+1,clock_,clock_,{}, {}});
            try { found = index_.emplace(key,rows_.begin()).first; }
            catch (...) { rows_.pop_front(); throw; }
            ++counters_.created;
            counters_.peak = std::max(counters_.peak,rows_.size());
        } else rows_.splice(rows_.begin(),rows_,found->second);
        auto& row = *found->second;
        row.last_ms = clock_;
        auto& direction = reverse ? row.ba : row.ab;
        direction.count.add(p.bytes);
        if (p.protocol == 6 && m.tcp_flags) direction.tcp_flags = direction.tcp_flags.value_or(0u) | *m.tcp_flags;
        ++counters_.observed; ++counters_.revision; counters_.retained = rows_.size();
    }
    FlowCounters counters() const { std::lock_guard lock(mutex_); return counters_; }
    std::optional<FlowSnapshot> snapshot(std::optional<std::uint64_t> known = {}) const {
        std::lock_guard lock(mutex_);
        if (known && *known == counters_.revision) return {};
        FlowSnapshot result{counters_,{}};
        result.rows.reserve(std::min(page_size,rows_.size()));
        for (const auto& row:rows_) { if (result.rows.size() == page_size) break; result.rows.push_back(row); }
        return result;
    }
private:
    void remove_oldest() { index_.erase(rows_.back().key); rows_.pop_back(); counters_.retained = rows_.size(); }
    void expire_locked(std::uint64_t now) {
        clock_ = std::max(clock_,now); // monotonic acquisition clock; never wall time
        while (!rows_.empty() && clock_ - rows_.back().last_ms >= idle_ms) {
            remove_oldest(); ++counters_.expired; ++counters_.revision;
        }
    }
    mutable std::mutex mutex_;
    std::list<FlowRecord> rows_; // newest observation first; O(1) recency update
    std::map<FlowKey,std::list<FlowRecord>::iterator> index_;
    FlowCounters counters_;
    std::uint64_t clock_{};
};
}
