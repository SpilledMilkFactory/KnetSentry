// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/storage/event_store.hpp>
#include <compare>
#include <map>
#include <span>

namespace knetsentry::service::network_intelligence {
// Bounded view of one audited indexed snapshot. It is not an inventory of
// all hosts, an authenticated identity map, or a deduplicated link counter.
inline constexpr std::size_t max_records = 64;
struct AddressKey final {
    std::string segment, address;
    bool local{};
    auto operator<=>(const AddressKey&) const = default;
};
struct Service final {
    std::uint16_t port{};
    bool open{};
    agent::live_packet::ServiceSignature signature{};
    std::uint64_t id{}, received_ms{};
};
struct Traffic final {
    std::uint64_t packets{}, bytes{};
    void add(std::uint32_t count) noexcept { ++packets; bytes += count; }
};
struct Asset final {
    bool source_seen{}, target_only{}, discovery_seen{}, neighbor_seen{}, mac_conflict{};
    std::uint64_t mac{}, first_ms{}, last_ms{};
    Traffic sent, received;
    std::map<std::uint16_t, Service> services;
    std::map<std::uint64_t, Traffic> minutes;
    std::vector<std::uint64_t> evidence;
};
struct ConversationKey final {
    AddressKey source, destination;
    std::uint16_t protocol{}, source_port{}, destination_port{};
    auto operator<=>(const ConversationKey&) const = default;
};
struct Projection final {
    std::size_t records{};
    bool more{};
    std::uint64_t first_ms{}, last_ms{};
    Traffic inbound, outbound, east_west;
    std::map<AddressKey, Asset> assets;
    std::map<ConversationKey, Traffic> conversations;
    std::map<std::uint16_t, Traffic> protocols;
    std::map<std::uint64_t, Traffic> minutes;
};
// The caller must supply one manager-session/revision, strictly descending
// unique global IDs. No network I/O, identity inference or persistent writes.
[[nodiscard]] std::optional<Projection> project(std::span<const storage::EventSummary> rows, bool more);
} // namespace knetsentry::service::network_intelligence
