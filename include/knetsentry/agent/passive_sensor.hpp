// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace knetsentry::agent::passive {

inline constexpr std::size_t max_header = 44;

// Trusted local broker binding, never derived from observed packet bytes.
struct Binding final {
    std::uint64_t generation{};
    std::uint64_t sensor_id{};
    std::uint64_t namespace_cookie{};
    std::uint32_t interface_index{};
    bool operator==(const Binding&) const = default;
};

struct Policy final {
    Binding binding;
    bool approved_sensor_integration{};
    bool collection_enabled{};
    bool external_peer_metadata_allowed{};
    std::string_view approved_segment; // Canonical numeric IPv4/IPv6 CIDR.
};

// Broker strips link headers and all payload before supplying one observation.
// Only base IP header + first four transport header bytes (TCP/UDP) allowed.
struct Header final {
    Binding binding;
    std::uint64_t observed_unix_ms{};
    std::uint32_t ip_packet_size{}; // Original IP length, excluding link padding.
    std::size_t size{};
    std::array<std::uint8_t, max_header> bytes{};
};

// Invalid is an explicit rejected broker outcome, never a ready observation.
enum class ReadStatus : std::uint8_t { NoData, Unavailable, Ready, Invalid = 255 };
class Source {
public:
    virtual ~Source() = default;
    [[nodiscard]] virtual Binding binding() const noexcept = 0;
    // Trusted nonblocking, bounded broker implementation; no active discovery.
    [[nodiscard]] virtual ReadStatus read(Header& header) noexcept = 0;
};

enum class Family : std::uint8_t { IPv4 = 4, IPv6 = 6 };
enum class Protocol : std::uint8_t { Icmp = 1, Tcp = 6, Udp = 17, Icmpv6 = 58 };
enum class Scope : std::uint8_t { BothLocal, SourceLocal, DestinationLocal };
enum class Trust : std::uint8_t { UnauthenticatedObservation };
enum class Status : std::uint8_t {
    Denied, InvalidPolicy, SourceMismatch, NoData, Unavailable, Malformed,
    Unsupported, ScopeDenied, Accepted
};
struct Endpoint final {
    std::array<std::uint8_t, 16> address{}; // Network order; IPv4 tail zero.
    std::optional<std::uint16_t> port;
};
struct Event final {
    static constexpr std::uint32_t schema_version = 1;
    Binding binding;
    std::uint64_t observed_unix_ms{}; // Broker observation clock, not packet time.
    std::uint32_t ip_packet_size{};
    Family family{Family::IPv4};
    Protocol protocol{Protocol::Tcp};
    Scope scope{Scope::BothLocal}; // Prefix membership, not route/direction proof.
    Trust trust{Trust::UnauthenticatedObservation};
    Endpoint source;
    Endpoint destination;
};
struct Result final {
    Status status{Status::Denied};
    std::optional<Event> event;
};

// Caller owns source and immutable current policy throughout. Broker must enforce
// actual interface/namespace attachment, queue invalidation and acquisition consent.
// This boundary independently validates binding assertions and bounded IP headers;
// it cannot authenticate the broker or establish actual network coverage.
[[nodiscard]] Result collect(Source& source, const Policy& policy,
    std::uint64_t expected_generation) noexcept;

// Revalidate a typed observation against current consent and numeric scope.
// This does not establish provenance or recover the original packet header.
[[nodiscard]] bool valid_event(const Event& event, const Policy& policy) noexcept;
[[nodiscard]] bool valid_policy(const Policy& policy) noexcept;

} // namespace knetsentry::agent::passive
