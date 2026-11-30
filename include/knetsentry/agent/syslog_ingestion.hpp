// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace knetsentry::agent::syslog {

inline constexpr std::size_t max_datagram = 1024;
inline constexpr std::size_t max_senders = 64;
using Address = std::array<std::uint8_t, 4>;

enum class Status : std::uint8_t { Accepted, Denied, InvalidPolicy, InvalidSocket,
    NoData, Unavailable, ScopeMismatch, SenderDenied, Malformed, Oversized, Paced, RateLimited };
enum class Trust : std::uint8_t { UnauthenticatedUdp };

// Trusted administrator configuration only; never derived from datagram fields.
struct Policy final {
    std::uint64_t generation{};
    bool collection_enabled{};
    bool allow_unauthenticated_udp{};
    bool retain_text{};
    std::string_view local_address;
    std::uint16_t local_port{};
    std::string_view interface_name;
    std::uint32_t interface_index{};
    std::span<const std::string_view> senders;
};

struct Event final {
    static constexpr std::uint32_t schema_version = 1;
    Trust trust{Trust::UnauthenticatedUdp};
    std::uint64_t observed_unix_ms{};
    std::uint64_t policy_generation{};
    std::uint32_t interface_index{};
    Address sender{};
    Address destination{};
    std::uint16_t sender_port{};
    std::uint16_t destination_port{};
    std::uint8_t facility{};
    std::uint8_t severity{};
    std::size_t datagram_size{};
    std::size_t text_size{};
    std::array<char, max_datagram> text{}; // opaque untrusted body, not identity
};

struct Result final {
    Status status{Status::Unavailable};
    std::optional<Event> event;
};

// Receive at most one datagram without blocking for data. Caller exclusively owns
// the bound, unconnected IPv4 UDP socket and immutable current policy throughout.
// IP_PKTINFO must be enabled. Replace/drain sockets across authority epochs.
// No production listener, logging, persistence, authentication or forwarding.
[[nodiscard]] Result receive(int fd, const Policy& policy,
    std::uint64_t expected_generation) noexcept;

} // namespace knetsentry::agent::syslog
