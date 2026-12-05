// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/storage/event_store.hpp>
#include <compare>
#include <array>
#include <map>
#include <span>

namespace knetsentry::service::network_intelligence {
// Bounded views of one audited retained-index revision. Neither view is
// an authenticated identity map or a deduplicated physical link counter.
inline constexpr std::size_t max_records = 512;
inline constexpr std::size_t recent_records = 64;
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
struct DirectionTotals final {
    Traffic inbound, outbound, east_west;
};
struct LiveRateSnapshot final {
    std::uint64_t seconds{};
    DirectionTotals totals;
};
// Monotonic complete-second buckets. No allocation, no persistent writes,
// and no rate over the partial startup second or an unfinished current second.
class RollingTraffic final {
public:
    static constexpr std::uint64_t window_seconds = 60;
    void start(std::uint64_t second) noexcept;
    [[nodiscard]] bool note(const agent::live_packet::LanObservation& packet, std::uint64_t second) noexcept;
    [[nodiscard]] std::optional<LiveRateSnapshot> snapshot(std::uint64_t second) const noexcept;
private:
    struct Bucket { std::uint64_t second{}; DirectionTotals totals; };
    std::array<Bucket, window_seconds + 1> buckets_{};
    std::uint64_t first_full_second_{}, last_second_{};
    bool started_{};
};
struct Asset final {
    bool source_seen{}, target_only{}, discovery_seen{}, neighbor_seen{}, mac_conflict{};
    std::uint64_t mac{}, first_ms{}, last_ms{};
    std::string link_domain; // Candidate link only, never authenticated device identity.
    std::vector<std::string> conflicting_domains;
    std::vector<AddressKey> related_addresses;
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
// Reconstruct a device catalog from strictly descending retained-index pages.
// Only identity/service evidence and aggregate per-address traffic survive in
// the catalog, not a copy of every packet. The caller pins session/revision.
// A failed append invalidates the whole catalog; no silent capacity clipping.
class InventoryBuilder final {
public:
    static constexpr std::size_t max_assets = 4096, max_services = 32768, evidence_per_asset = 16;
    [[nodiscard]] bool append(std::span<const storage::EventSummary> rows, bool more);
    [[nodiscard]] std::optional<Projection> snapshot() const;
    [[nodiscard]] std::size_t records() const noexcept { return view_.records; }
private:
    Projection view_;
    std::uint64_t last_id_{};
    std::size_t services_{};
    bool valid_{true}, complete_{};
};
} // namespace knetsentry::service::network_intelligence
