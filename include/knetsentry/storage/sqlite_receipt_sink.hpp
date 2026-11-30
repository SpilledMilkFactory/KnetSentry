// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/agent/delivery.hpp>
#include <knetsentry/storage/sqlite_event_store.hpp>

namespace knetsentry::storage {
// Trusted serialized receiver owner only. The store must outlive this adapter.
// DeliveryReceiver supplies authentication and current enrollment checks; this
// adapter independently binds the endpoint, destination and source. No network
// authority, index publication, or implicit storage creation is granted here.
class SqliteReceiptSink final : public agent::ReceiptSink {
public:
    SqliteReceiptSink(SqliteEventStore& store, enrollment::EndpointId endpoint,
        identity::Fingerprint manager, agent::JournalMode mode, std::string_view unit);
    SqliteReceiptSink(const SqliteReceiptSink&) = delete;
    SqliteReceiptSink& operator=(const SqliteReceiptSink&) = delete;
    [[nodiscard]] bool commit(const enrollment::EndpointId& endpoint,
        std::string_view binding, std::string_view row) noexcept override;
private:
    SqliteEventStore& store_;
    enrollment::EndpointId endpoint_;
    agent::JournalMode mode_;
    std::string unit_, binding_;
};
} // namespace knetsentry::storage
