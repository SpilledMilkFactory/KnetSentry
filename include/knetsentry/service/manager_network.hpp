// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/agent/normalization.hpp>
#include <knetsentry/service/audit.hpp>
#include <knetsentry/storage/split_event_store.hpp>
#include <memory>
#include <utility>

namespace knetsentry::service {
// Explicit session-only startup authority, no discovery or automatic rearm.
struct NetworkScope final {
    core::live_lan::Binding binding;
    bool addressless{};
    std::string ipv6_prefix;
};
[[nodiscard]] std::optional<NetworkScope> parse_network_scope(std::string_view scope);
// One explicit group, distinct interface indices, bounded at four sensors.
[[nodiscard]] std::optional<std::vector<NetworkScope>> parse_network_scopes(std::string_view scopes);
struct DiscoveryScope final {
    core::live_lan::Binding binding;
    // Canonical sorted, disjoint inclusive TCP port ranges; bounded plan.
    std::vector<std::pair<std::uint16_t, std::uint16_t>> ports;
    // IPv6 discovery enumerates explicitly selected candidates, never a /64.
    std::string ipv6_prefix{};
    core::live_lan::IPv6Address source6{};
    std::vector<core::live_lan::IPv6Address> candidates6{};
    bool historical_candidates{};
    static constexpr std::size_t max_candidates = 128;
    static constexpr std::uint64_t max_targets = 4096, max_attempts = 262144;
};
[[nodiscard]] std::optional<DiscoveryScope> parse_discovery_scope(std::string_view scope);
class ManagerNetwork final {
public:
    ManagerNetwork();
    ~ManagerNetwork();
    ManagerNetwork(const ManagerNetwork&) = delete;
    ManagerNetwork& operator=(const ManagerNetwork&) = delete;
    [[nodiscard]] bool start(std::string_view helper, const NetworkScope& scope,
        storage::SplitStoreOwner& store, AuditLog& audit) noexcept;
    [[nodiscard]] bool start(std::string_view helper, const std::vector<NetworkScope>& scopes,
        storage::SplitStoreOwner& store, AuditLog& audit) noexcept;
    [[nodiscard]] bool start_discovery(const DiscoveryScope& scope,
        storage::SplitStoreOwner& store, AuditLog& audit) noexcept;
    [[nodiscard]] bool discovery_active() const noexcept;
    [[nodiscard]] bool discovery_withdrawn() const noexcept;
    [[nodiscard]] std::string discovery_accounting(std::string_view request_id) const;
    [[nodiscard]] std::string discovery_hosts(std::string_view request_id) const;
    // Serialized with the shared store owner. A withdrawn sensor is not rearmed.
    [[nodiscard]] bool step() noexcept;
    [[nodiscard]] bool stop() noexcept;
    [[nodiscard]] bool active() const noexcept;
    // Same-owner audited IPC only. Counts represent completed validated turns
    // and confirmed store operations, not all wire traffic or durable counters.
    [[nodiscard]] std::string accounting(std::string_view request_id) const;
    [[nodiscard]] std::string rates(std::string_view request_id) const;
private:
    struct Discovery;
    std::unique_ptr<Discovery> discovery_;
    bool discovery_attempted_{};
    struct Impl;
    std::vector<std::unique_ptr<Impl>> sessions_;
    std::size_t next_session_{};
    bool attempted_{};
};
} // namespace knetsentry::service
