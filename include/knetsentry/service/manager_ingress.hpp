// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/service/audit.hpp>
#include <knetsentry/storage/sqlite_event_store.hpp>
#include <knetsentry/storage/split_event_store.hpp>
#include <memory>
#include <knetsentry/core/live_lan.hpp>
#include <knetsentry/agent/journal.hpp>
#include <knetsentry/core/enrollment.hpp>

namespace knetsentry::service {
// Pure profile parsing; actual interface, key and registry authority is checked at startup.
inline constexpr std::size_t ingress_peer_limit = 4;
struct IngressPeerPolicy final {
    std::uint32_t address{};
    enrollment::EndpointId endpoint{};
    agent::JournalMode mode{};
    std::string unit;
};
struct IngressPolicy final {
    core::live_lan::Binding binding;
    std::uint16_t port{};
    std::vector<IngressPeerPolicy> peers;
};
[[nodiscard]] std::optional<IngressPolicy> parse_ingress_policy(std::string_view text);
// Bounded explicitly configured peers, serialized with manager queries/indexing.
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
        storage::SplitStoreOwner& store, AuditLog& audit) noexcept;
    [[nodiscard]] bool step() noexcept;
    [[nodiscard]] std::optional<std::uint64_t> receipt_age_ms() const noexcept;
    void stop() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    bool attempted_{};
};
} // namespace knetsentry::service
