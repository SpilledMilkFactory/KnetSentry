// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/storage/event_store.hpp>
#include <knetsentry/storage/split_event_store.hpp>
#include <knetsentry/service/network_intelligence.hpp>
#include <optional>
#include <string>
#include <string_view>

namespace knetsentry::service {
inline constexpr std::size_t event_page_size = 8;
inline constexpr std::size_t catalog_page_size = 4, catalog_service_sample = 8, catalog_candidate_sample = 4;
inline constexpr std::size_t max_event_request = 256;
inline constexpr std::size_t max_event_response = 16384;
struct ReceiverWindow {
    std::uint64_t from_ms{}, through_ms{}; // Inclusive, fixed across continuation.
    bool operator==(const ReceiverWindow&) const = default;
};
inline constexpr std::uint64_t max_traffic_window_ms = 86400000;
struct TrafficRollupPage {
    std::uint64_t cursor{}, records{}, inbound_packets{}, inbound_bytes{}, outbound_packets{}, outbound_bytes{}, local_packets{}, local_bytes{};
};
struct EventQuery {
    std::string source;
    int mode{-1}, outcome{-1}; // -1 = any; mode 0..2 or 4 (network); outcome 0..2.
    bool descending{};
    std::uint64_t after{}, revision{};
    std::string session; // manager instance; empty only on initial request.
    storage::NetworkKind network_kind{storage::NetworkKind::Any};
    std::string network_address{}; // Private exact numeric filter; never saved in categorical views.
    std::optional<ReceiverWindow> traffic_window{}; // Fixed receiver window.
    bool traffic_details{}; // H: typed pages for detailed aggregates; R: direction rollup.
    bool materialized_catalog{}; // C: bounded manager catalog, ordinal cursor instead of evidence ID.
};
struct CatalogEntry {
    network_intelligence::AddressKey key;
    network_intelligence::Asset asset;
    std::uint64_t service_count{}, candidate_count{};
};
struct CatalogPage {
    std::uint64_t records{}, receiver_ms{}, total{};
    bool caught_up{};
    std::vector<CatalogEntry> entries;
};
struct EventPage {
    storage::SearchPage page;
    std::string session;
    std::optional<TrafficRollupPage> traffic{};
    std::optional<CatalogPage> catalog{};
};
[[nodiscard]] bool valid_event_query(const EventQuery& q) noexcept;
[[nodiscard]] std::string encode_event_request(const EventQuery& q, std::string_view id);
[[nodiscard]] std::optional<EventQuery> decode_event_request(std::string_view payload, std::string_view id);
[[nodiscard]] std::string query_events(const storage::EventStore* store, std::string_view session,
    const EventQuery& q, std::string_view id);
[[nodiscard]] std::string query_events(const storage::SplitStoreOwner& store, std::string_view session,
    const EventQuery& q, std::string_view id);
[[nodiscard]] std::string query_catalog(network_intelligence::MaterializedCatalog& catalog, std::string_view session,
    const EventQuery& q, std::string_view id, network_intelligence::MaterializedCatalog::Clock::time_point now, std::uint64_t receiver_ms);
[[nodiscard]] std::optional<EventPage> decode_event_page(std::string_view payload, std::string_view id,
    const EventQuery& q);
} // namespace knetsentry::service
