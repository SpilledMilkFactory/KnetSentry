// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include "knetsentry/core/network_scope.hpp"
#include "knetsentry/core/live_lan.hpp"

#include <cstdint>
#include <string_view>

namespace knetsentry::core {

// Single-thread-owned, namespace-bound observation epoch. Invalidation is
// sticky: a new epoch requires external administrative binding revalidation.
enum class TopologyState : std::uint8_t { Unavailable, Current, Invalidated };
struct TopologyResult final {
    TopologyState state{TopologyState::Unavailable};
    ScopeDecision decision{ScopeDecision::DeniedRoute};
};

class LinuxTopology final {
public:
    LinuxTopology() noexcept;
    ~LinuxTopology();
    LinuxTopology(const LinuxTopology&) = delete;
    LinuxTopology& operator=(const LinuxTopology&) = delete;
    LinuxTopology(LinuxTopology&&) = delete;
    LinuxTopology& operator=(LinuxTopology&&) = delete;

    // Nonblocking. Any subscribed notification, loss, namespace or owner
    // change invalidates the epoch. No automatic rearm or cached permission.
    [[nodiscard]] TopologyState check_changes() noexcept;

    // Ignore proposal.route completely; only locally acquired evidence is
    // supplied to the pure policy. Expected interface name is trusted admin
    // input, not inferred from the route. No IP socket is opened.
    [[nodiscard]] TopologyResult evaluate(const NetworkScopePolicy& policy,
        const NetworkProposal& proposal, std::string_view expected_interface) noexcept;

    // Discovery-specific, explicitly approved private IPv4 binding. Checks
    // both route views and a current exact source/interface before any socket.
    [[nodiscard]] bool discovery_on_link(const live_lan::Binding& binding,
        std::uint32_t destination, std::uint16_t port) noexcept;
    [[nodiscard]] bool discovery_on_link(const live_lan::Binding& binding, std::string_view prefix,
        const live_lan::IPv6Address& source, const live_lan::IPv6Address& destination, std::uint16_t port) noexcept;
    // A current kernel NUD_REACHABLE snapshot, not proof that a particular
    // probe caused the neighbor response. No transmission or cache mutation.
    [[nodiscard]] std::optional<std::uint64_t> reachable_neighbor(const live_lan::Binding& binding,
        std::uint32_t destination, std::uint16_t port) noexcept;
    [[nodiscard]] std::optional<std::uint64_t> reachable_neighbor(const live_lan::Binding& binding,
        std::string_view prefix, const live_lan::IPv6Address& source, const live_lan::IPv6Address& destination,
        std::uint16_t port) noexcept;
private:
    int watcher_{-1};
    int namespace_fd_{-1};
    int owner_tid_{};
    std::uint64_t generation_{};
    TopologyState state_{TopologyState::Unavailable};
};

} // namespace knetsentry::core
