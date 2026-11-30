// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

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
// Pure parsers for bounded kernel snapshots; no identity attribution.
[[nodiscard]] std::optional<Counters> parse_counters(std::string_view text, const Binding& binding);
[[nodiscard]] std::optional<std::vector<std::uint32_t>> parse_neighbors(std::string_view text, const Binding& binding);
[[nodiscard]] std::optional<std::size_t> parse_tcp(std::string_view text, const Binding& binding);
// Reads only after explicit consent and a current exact interface binding.
[[nodiscard]] std::optional<Snapshot> sample(const Binding& binding, bool approved);
} // namespace knetsentry::core::live_lan
