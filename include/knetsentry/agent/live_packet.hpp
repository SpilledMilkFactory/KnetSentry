// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include "knetsentry/core/live_lan.hpp"
#include <array>
#include <cstddef>
#include <linux/filter.h>
#include <optional>
#include <vector>

namespace knetsentry::agent::live_packet {
// Linux cooked IPv4 socket filter. Only the selected host's base header and
// TCP/UDP port bytes (or ICMP base IP header) may cross into user space.
[[nodiscard]] std::vector<sock_filter> header_filter(const core::live_lan::Binding& binding);
[[nodiscard]] bool lock_header_filter(int descriptor, const core::live_lan::Binding& binding, bool packet_socket);
// Separate explicit LAN-wide scope: approved private prefix, not just host IP.
[[nodiscard]] std::vector<sock_filter> segment_header_filter(const core::live_lan::Binding& binding);
[[nodiscard]] bool lock_segment_filter(int descriptor, const core::live_lan::Binding& binding, bool packet_socket,
    bool account_unsupported = false, std::string_view ipv6_prefix = {});
// Ethernet/IPv4 ARP header only, with independently checked sender/target scope.
[[nodiscard]] std::vector<sock_filter> ipv6_header_filter(std::string_view prefix);
[[nodiscard]] std::vector<sock_filter> arp_header_filter(const core::live_lan::Binding& binding);
// A single inline 802.1Q/802.1ad header; inner filter retains its scope and
// length checks. Stacked tags are outside this profile.
[[nodiscard]] std::vector<sock_filter> vlan_header_filter(std::vector<sock_filter> inner, std::uint16_t ether_type);
struct VlanTag final {
    std::uint16_t tpid{}, tci{};
    bool operator==(const VlanTag&) const = default;
};
[[nodiscard]] bool valid_vlan(VlanTag tag) noexcept;
// Fixed-size, numeric metadata wire records; no original packet bytes.
using LanLine = std::array<char, 256>;
[[nodiscard]] std::size_t format_lan_packet(LanLine& line, const std::array<std::uint64_t, 10>& fields) noexcept;
[[nodiscard]] std::size_t format_lan_turn(LanLine& line, unsigned examined, unsigned accepted) noexcept;
// Consumer-side wire validation only. The caller must separately establish
// current explicit approval, an exclusive trusted sensor pipe and epoch.
// Numeric metadata is unauthenticated observation, not an endpoint identity.
enum class LanProtocol : std::uint16_t { Icmp = 1, Tcp = 6, Udp = 17, Icmpv6 = 58, Arp = 256, DiscoveryTcp = 257, DiscoveryNeighbor = 258, Ndp = 259 };
// Bounded greeting signatures, not authenticated product/version identities.
// No received greeting bytes are persisted.
enum class ServiceSignature : std::uint8_t { Unknown = 0, Ssh2 = 1, Ssh199 = 2, Rfb33 = 3, Rfb37 = 4, Rfb38 = 5, Smtp = 6, Ftp = 7, Pop3 = 8, Imap = 9 };
[[nodiscard]] ServiceSignature classify_service_greeting(std::string_view greeting) noexcept;
enum class LanLink : std::uint8_t { Host = 0, Broadcast = 1, Multicast = 2, OtherHost = 3, Outgoing = 4 };
enum class LanScope : std::uint8_t { BothLocal = 0, SourceLocal = 1, DestinationLocal = 2, NeighborTargetLocal = 3 };
struct LanObservation final {
    static constexpr std::uint32_t schema_version = 1;
    std::uint64_t observed_ms{};
    std::uint32_t interface_index{}, source{}, destination{};
    LanProtocol protocol{};
    std::uint16_t source_port{}, destination_port{};
    std::uint32_t ip_bytes{};
    LanLink link{};
    LanScope scope{};
    // ARP only: Ethernet addresses in network-order numeric representation.
    // Zero sender IP is an address probe, not an identified device.
    std::uint64_t sender_mac{}, target_mac{};
    std::uint16_t arp_operation{};
    // Discovery only: 1 = TCP connection established, 2 = refused.
    // Neither result establishes device identity or application service.
    std::uint8_t discovery_result{};
    bool ipv6{};
    core::live_lan::IPv6Address source6{}, destination6{};
    std::optional<VlanTag> vlan{};
    ServiceSignature service_signature{};
    core::live_lan::IPv6Address ndp_target6{};
    std::uint8_t ndp_type{};
    bool operator==(const LanObservation&) const = default;
};
struct LanTurnCounts final {
    unsigned examined{}, accepted{};
    bool operator==(const LanTurnCounts&) const = default;
};
[[nodiscard]] std::optional<LanObservation> parse_lan_packet(std::string_view line,
    const core::live_lan::Binding& approved_binding) noexcept;
[[nodiscard]] std::size_t format_lan_arp(LanLine& line, const std::array<std::uint64_t, 8>& fields) noexcept;
[[nodiscard]] std::optional<LanObservation> parse_lan_arp(std::string_view line,
    const core::live_lan::Binding& approved_binding) noexcept;
[[nodiscard]] std::size_t format_lan_ipv6(LanLine& line, const std::array<std::uint64_t, 16>& fields) noexcept;
[[nodiscard]] std::optional<LanObservation> parse_lan_ipv6(std::string_view line,
    const core::live_lan::Binding& binding, std::string_view prefix) noexcept;
[[nodiscard]] std::vector<sock_filter> ndp_header_filter(std::string_view prefix);
[[nodiscard]] std::size_t format_lan_ndp(LanLine& line, const std::array<std::uint64_t, 17>& fields) noexcept;
// Upgrade an already canonical P/A/V/N row to the tagged wire variant.
[[nodiscard]] std::size_t append_vlan(LanLine& line, std::size_t size, VlanTag tag) noexcept;
[[nodiscard]] std::optional<LanObservation> parse_lan_observation(std::string_view line,
    const core::live_lan::Binding& approved_binding, std::string_view ipv6_prefix = {}) noexcept;
// Separate manager-originated wire domain; never accepted from sensor pipe.
[[nodiscard]] std::size_t format_discovery(LanLine& line, const std::array<std::uint64_t, 5>& fields) noexcept;
[[nodiscard]] std::optional<LanObservation> parse_discovery(std::string_view line,
    const core::live_lan::Binding& approved_binding, std::string_view ipv6_prefix = {}) noexcept;
[[nodiscard]] std::size_t format_discovery_ipv6(LanLine& line, const std::array<std::uint64_t, 12>& fields) noexcept;
[[nodiscard]] std::size_t append_service_signature(LanLine& line, std::size_t size, ServiceSignature signature) noexcept;
[[nodiscard]] bool discovery_wire(std::string_view line) noexcept;
[[nodiscard]] std::size_t format_discovery_neighbor(LanLine& line, const std::array<std::uint64_t, 4>& fields) noexcept;
[[nodiscard]] std::size_t format_discovery_neighbor6(LanLine& line, const std::array<std::uint64_t, 11>& fields) noexcept;
[[nodiscard]] std::optional<LanTurnCounts> parse_lan_turn(std::string_view line) noexcept;
// Completed turn; kernel counters are reset-on-read socket statistics, not
// an interface-wide denominator. Queued packets may span multiple turns.
struct LanAccounting final {
    unsigned examined{}, accepted{}, unsupported{}, rejected{}, kernel_packets{}, kernel_drops{};
    bool operator==(const LanAccounting&) const = default;
};
[[nodiscard]] std::size_t format_lan_accounting(LanLine& line, const LanAccounting& counts) noexcept;
[[nodiscard]] std::optional<LanAccounting> parse_lan_accounting(std::string_view line) noexcept;
// Wire format: five decimal counts, single spaces, one terminating newline.
using BatchLine = std::array<char, 96>;
[[nodiscard]] std::size_t format_batch(BatchLine& line, const std::array<unsigned, 5>& counts) noexcept;
// Irreversible x86-64 syscall allowlist after acquisition setup. Only the
// designated capture descriptor may receive; only stdout may write.
[[nodiscard]] bool confine(int descriptor, bool capture_statistics = false) noexcept;
} // namespace knetsentry::agent::live_packet
