// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/service/audit.hpp>
#include <knetsentry/storage/sqlite_event_store.hpp>
#include <knetsentry/storage/split_event_store.hpp>
#include <memory>

namespace knetsentry::service {
// Single explicitly configured peer, serialized with manager queries/indexing.
// A stopped owner cannot be reactivated. No implicit network permission.
class ManagerIngress final {
public:
    ManagerIngress();
    ~ManagerIngress();
    ManagerIngress(const ManagerIngress&) = delete;
    ManagerIngress& operator=(const ManagerIngress&) = delete;
    [[nodiscard]] bool start(std::string_view profile, std::string_view registry,
        storage::SqliteEventStore& store, AuditLog& audit) noexcept;
    [[nodiscard]] bool start(std::string_view profile, std::string_view registry,
        storage::SplitEventStore& store, AuditLog& audit) noexcept;
    [[nodiscard]] bool step() noexcept;
    [[nodiscard]] std::optional<std::uint64_t> receipt_age_ms() const noexcept;
    void stop() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    bool attempted_{};
};
} // namespace knetsentry::service
