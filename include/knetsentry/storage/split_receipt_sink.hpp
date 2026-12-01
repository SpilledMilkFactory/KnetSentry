// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/agent/delivery.hpp>
#include <knetsentry/storage/split_event_store.hpp>
#include <chrono>

namespace knetsentry::storage {
// Same receiver binding as the SQLite adapter, but ACK follows raw commitment only.
class SplitReceiptSink final : public agent::ReceiptSink {
public:
    SplitReceiptSink(SplitStoreOwner& store, enrollment::EndpointId endpoint,
        identity::Fingerprint manager, agent::JournalMode mode, std::string_view unit)
        : store_(store), endpoint_(endpoint), mode_(mode),
          unit_(unit.size() <= 128 ? unit : std::string_view{}),
          binding_(agent::delivery_binding(endpoint, manager)) {}
    [[nodiscard]] bool commit(const enrollment::EndpointId& endpoint,
        std::string_view binding, std::string_view row) noexcept override try {
        if (endpoint != endpoint_ || !agent::valid_delivery_binding(binding_) || binding != binding_ ||
            row.empty() || row.size() > agent::IngestionPipeline::max_row) return false;
        const auto received = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        if (received <= 0) return false;
        const auto result = store_.append({binding_, unit_, row, mode_, static_cast<std::uint64_t>(received)});
        return result.id != 0 && result.durability == Durability::Durable &&
            (result.status == StoreStatus::Ok || result.status == StoreStatus::ExactRetry);
    } catch (...) { return false; }
private:
    SplitStoreOwner& store_;
    enrollment::EndpointId endpoint_;
    agent::JournalMode mode_;
    std::string unit_, binding_;
};
} // namespace knetsentry::storage
