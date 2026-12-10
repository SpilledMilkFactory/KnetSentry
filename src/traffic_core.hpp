// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "ip_address.hpp"
#include <span>
#include <utility>

namespace ks {
struct Packet {
    Ip source{}, destination{};
    std::uint16_t bytes{}; // IPv4 total length, not Ethernet wire length
    std::uint8_t protocol{};
};
struct PacketMetadata {
    Packet packet;
    std::optional<unsigned> source_port, destination_port;
};
// Shared structural parser for live and recorded Ethernet IPv4 frames.
// Ports are present only for initial TCP/UDP fragments with captured port bytes.
std::optional<PacketMetadata> ethernet_ipv4(std::span<const std::uint8_t> header, std::size_t wire_bytes);
// Live path additionally enforces the approved subnet. No application payload is inspected.
std::optional<Packet> ipv4_packet(std::span<const std::uint8_t> header, std::size_t wire_bytes, const Scope& scope);
struct Packet6 { Ip6 source{}, destination{}; unsigned bytes{}; std::uint8_t protocol{}; };
struct PacketMetadata6 { Packet6 packet; std::optional<unsigned> source_port, destination_port; };
std::optional<PacketMetadata6> ethernet_ipv6(std::span<const std::uint8_t> frame, std::size_t wire_bytes);
std::string capture_filter(const Scope& scope, const std::vector<Scope6>& ipv6_scopes = {});
struct Count {
    std::uint64_t packets{}, bytes{};
    void add(unsigned length) { ++packets; bytes += length; }
};
struct AddressTraffic { Count sent, received; };
struct LinkTraffic { Count count; std::uint64_t last_ms{}; };
using Link = std::pair<Ip, Ip>;
class Traffic {
public:
    static constexpr std::size_t max_links = 512;
    void reset(const Scope& scope, const std::vector<Scope6>& ipv6_scopes = {});
    void expire_links(std::uint64_t elapsed_ms);
    bool observe(const Packet& packet, std::uint64_t elapsed_ms);
    bool observe6(const Packet6& packet);
    Count ipv6_total;
    const auto& addresses() const { return addresses_; }
    const auto& links() const { return links_; }
    Count inbound, outbound, local;
    // Accepted packets with neither endpoint equal to the approved host IP. Not proof of coverage.
    std::uint64_t non_host_packets{}, non_host_inbound{}, non_host_outbound{};
    std::array<Count, 4> protocols{}; // TCP, UDP, ICMP, other
    std::uint64_t omitted_link_packets{};
    std::uint64_t bytes() const { return inbound.bytes + outbound.bytes + local.bytes; }
private:
    std::optional<Scope> scope_;
    std::vector<Scope6> scopes6_;
    std::map<Ip, AddressTraffic> addresses_;
    std::map<Link, LinkTraffic> links_;
};
}
