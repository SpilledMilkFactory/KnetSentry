// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <utility>

namespace ks {
// Nonblocking admission: drop newest on saturation; preserve admitted FIFO order.
// The byte bound counts payloads; the independent item bound limits container overhead.
struct QueueCounters {
    std::size_t items{}, bytes{}, peak_items{}, peak_bytes{};
    std::uint64_t admitted{}, removed{}, dropped{}, dropped_bytes{};
};
template<class T> class CaptureQueue final {
public:
    CaptureQueue(std::size_t items, std::size_t bytes) : max_items_(items), max_bytes_(bytes) {}
    bool push(T item, std::size_t bytes) {
        std::lock_guard lock(mutex_);
        if (bytes == 0 || counters_.items >= max_items_ || bytes > max_bytes_ - counters_.bytes) {
            ++counters_.dropped; counters_.dropped_bytes += bytes; return false;
        }
        queue_.emplace_back(std::move(item), bytes);
        ++counters_.admitted; ++counters_.items; counters_.bytes += bytes;
        counters_.peak_items = std::max(counters_.peak_items, counters_.items);
        counters_.peak_bytes = std::max(counters_.peak_bytes, counters_.bytes);
        return true;
    }
    std::optional<T> pop() {
        std::lock_guard lock(mutex_);
        if (queue_.empty()) return {};
        auto entry = std::move(queue_.front()); queue_.pop_front();
        --counters_.items; counters_.bytes -= entry.second; ++counters_.removed;
        return std::move(entry.first);
    }
    QueueCounters counters() const { std::lock_guard lock(mutex_); return counters_; }
private:
    const std::size_t max_items_, max_bytes_;
    mutable std::mutex mutex_;
    std::deque<std::pair<T, std::size_t>> queue_;
    QueueCounters counters_;
};
}
