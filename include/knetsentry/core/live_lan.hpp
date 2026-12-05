// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace knetsentry::core::live_lan {
// Numeric IPv4 values are in host byte order. Approval is session-local.
struct Binding final {
    std::string interface;
    unsigned int index{};
    std::uint32_t address{};
    std::uint32_t mask{};
    bool operator==(const Binding&) const = default;
};
using IPv6Address = std::array<std::uint32_t, 4>; // network-order words
struct IPv6Prefix final {
    IPv6Address network{}, mask{};
    bool operator==(const IPv6Prefix&) const = default;
};
[[nodiscard]] std::optional<IPv6Prefix> parse_ipv6_prefix(std::string_view text) noexcept;
[[nodiscard]] bool ipv6_contains(const IPv6Prefix& prefix, const IPv6Address& address) noexcept;
[[nodiscard]] bool ipv6_unicast(const IPv6Address& address) noexcept;
[[nodiscard]] std::optional<IPv6Address> parse_ipv6_address(std::string_view text) noexcept;
[[nodiscard]] bool ipv6_discovery_current(const Binding& binding, std::string_view prefix, const IPv6Address& source);
[[nodiscard]] std::string ipv6_text(const IPv6Address& address);
[[nodiscard]] bool ipv6_observation_current(const Binding& binding, bool addressless, std::string_view prefix);
struct Counters final {
    std::uint64_t received{};
    std::uint64_t transmitted{};
};
struct Snapshot final {
    Counters counters;
    std::vector<std::uint32_t> neighbors;
    std::size_t local_tcp_connections{};
};
// A current numeric relationship projection, not a verified device graph.
struct RelationshipSnapshot final {
    std::uint32_t network{};
    unsigned int prefix{};
    std::vector<std::uint32_t> cached_addresses;
    std::size_t local_tcp_connections{};
};
[[nodiscard]] std::optional<RelationshipSnapshot> relationships(const Binding& binding,
    const Snapshot& snapshot, bool approved);
[[nodiscard]] bool valid(const Binding& binding) noexcept;
[[nodiscard]] std::string address_text(std::uint32_t address);
[[nodiscard]] unsigned int prefix_length(std::uint32_t mask) noexcept;
[[nodiscard]] std::vector<Binding> candidates();
// Explicit passive mirror scope: address is a prefix anchor, not a local IP.
// An addressless Ethernet interface must be up, running, current and have no
// configured IPv4 or IPv6 address. Ordinary monitoring still requires candidates().
[[nodiscard]] bool observation_current(const Binding& binding, bool addressless);
// Pure parsers for bounded kernel snapshots; no identity attribution.
[[nodiscard]] std::optional<Counters> parse_counters(std::string_view text, const Binding& binding);
[[nodiscard]] std::optional<std::vector<std::uint32_t>> parse_neighbors(std::string_view text, const Binding& binding);
[[nodiscard]] std::optional<std::size_t> parse_tcp(std::string_view text, const Binding& binding);
// Reads only after explicit consent and a current exact interface binding.
[[nodiscard]] std::optional<Snapshot> sample(const Binding& binding, bool approved);
} // namespace knetsentry::core::live_lan
