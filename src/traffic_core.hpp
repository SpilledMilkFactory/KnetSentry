// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery_core.hpp"
#include <span>
#include <utility>

namespace ks {
struct Packet {
    Ip source{}, destination{};
    std::uint16_t bytes{}; // IPv4 total length, not Ethernet wire length
    std::uint8_t protocol{};
};
// Ethernet IPv4 only. No transport payload is inspected or retained.
std::optional<Packet> ipv4_packet(std::span<const std::uint8_t> header, std::size_t wire_bytes, const Scope& scope);
std::string capture_filter(const Scope& scope);
struct Count {
    std::uint64_t packets{}, bytes{};
    void add(std::uint16_t length) { ++packets; bytes += length; }
};
struct AddressTraffic { Count sent, received; };
struct LinkTraffic { Count count; std::uint64_t last_ms{}; };
using Link = std::pair<Ip, Ip>;
class Traffic {
public:
    static constexpr std::size_t max_links = 512;
    void reset(const Scope& scope);
    void expire_links(std::uint64_t elapsed_ms);
    bool observe(const Packet& packet, std::uint64_t elapsed_ms);
    const auto& addresses() const { return addresses_; }
    const auto& links() const { return links_; }
    Count inbound, outbound, local;
    std::array<Count, 4> protocols{}; // TCP, UDP, ICMP, other
    std::uint64_t omitted_link_packets{};
    std::uint64_t bytes() const { return inbound.bytes + outbound.bytes + local.bytes; }
private:
    std::optional<Scope> scope_;
    std::map<Ip, AddressTraffic> addresses_;
    std::map<Link, LinkTraffic> links_;
};
}
