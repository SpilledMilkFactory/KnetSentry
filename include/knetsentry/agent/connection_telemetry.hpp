// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

namespace knetsentry::agent::connections {

// Scope is supplied only by a trusted local configuration/host integration.
// A transport permit, peer assertion or IP address alone cannot authorize collection.
struct Policy final {
    std::uint64_t generation{};
    bool approved_host_integration{};
    bool collection_enabled{};
    bool peer_metadata_allowed{};
    std::uint32_t interface_index{};
    std::string_view interface_name;
    std::string_view local_address;
};

enum class Family : std::uint8_t { IPv4 = 4, IPv6 = 6 };
enum class LocalRole : std::uint8_t { Unknown, Initiator, Acceptor };
enum class Status : std::uint8_t { Denied, InvalidPolicy, InvalidSocket, ScopeMismatch, Unavailable, Ok };
struct Endpoint final {
    Family family{Family::IPv4};
    std::array<std::uint8_t, 16> address{}; // Network byte order, IPv4 tail zero.
    std::uint16_t port{}; // Host byte order.
    std::uint32_t zone{}; // IPv6 link-local scope only.
    bool operator==(const Endpoint&) const = default;
};
struct Event final {
    static constexpr std::uint32_t schema_version = 1;
    std::uint64_t observed_unix_ms{};
    std::uint64_t policy_generation{};
    std::uint32_t local_interface_index{}; // Address attachment, not packet route.
    Endpoint local;
    Endpoint peer;
    LocalRole role{LocalRole::Unknown}; // Trusted caller assertion, not inferred by kernel.
    [[nodiscard]] std::optional<Endpoint> source() const noexcept;
    [[nodiscard]] std::optional<Endpoint> destination() const noexcept;
};
struct Result final {
    Status status{Status::Denied};
    std::optional<Event> event;
};

// Inspect one explicitly supplied, borrowed, established TCP socket. Caller must
// own the descriptor throughout the call, supply current administrative consent
// and ensure it belongs to the approved host integration/current network namespace.
// No socket enumeration, payload read, connection initiation or persistence.
// The kernel namespace cookie is compared with a fresh unbound local socket.
// Role is Unknown unless the integration witnessed connect/accept. This result
// is a point-in-time observation, not an identity or authorization grant.
[[nodiscard]] Result collect(int socket_fd, const Policy& policy,
    std::uint64_t expected_generation, LocalRole role = LocalRole::Unknown) noexcept;

} // namespace knetsentry::agent::connections
