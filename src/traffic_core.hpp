// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "ip_address.hpp"
#include <span>
#include <utility>

namespace ks {
// VLAN 0 denotes an observed untagged frame, not a native VLAN ID.
struct MonitorPrefix {
    unsigned vlan{};
    Address network;
    unsigned prefix{};
    bool valid() const;
    bool contains(const Address& address) const;
    bool boundary(Ip address) const;
    bool operator==(const MonitorPrefix&) const = default;
};
inline constexpr std::size_t max_monitor_prefixes = 16;
bool valid_monitor_prefixes(const std::vector<MonitorPrefix>& prefixes);
std::optional<std::vector<MonitorPrefix>> parse_monitor_prefixes(std::string_view text);
std::string monitor_prefixes_text(const std::vector<MonitorPrefix>& prefixes);
bool monitored_address(const Scope& primary, const std::vector<Scope6>& ipv6_scopes,
                       const std::vector<MonitorPrefix>& extra, unsigned vlan, const Address& address);
bool monitored_endpoint(const Scope& primary, const std::vector<MonitorPrefix>& extra, unsigned vlan, const Address& address);
struct Packet {
    Ip source{}, destination{};
    std::uint16_t bytes{}; // IPv4 total length, not Ethernet wire length
    std::uint8_t protocol{};
    unsigned vlan{};
};
struct PacketMetadata {
    Packet packet;
    std::optional<unsigned> source_port, destination_port;
    std::optional<unsigned> tcp_flags;
};
// Shared structural parser for live and recorded Ethernet IPv4 frames, including a visible single 802.1Q tag.
// Ports are present only for initial TCP/UDP fragments with captured port bytes.
// Optional ephemeral payload coordinates: only complete, unfragmented TCP segments
// or UDP datagrams. Never retain the underlying frame beyond the acquisition call.
struct TransportSlice { std::size_t offset{}, length{}; };
std::optional<PacketMetadata> ethernet_ipv4(std::span<const std::uint8_t> header, std::size_t wire_bytes,
    std::optional<TransportSlice>* payload = nullptr);
// Legacy untagged-only helper. Live multi-scope capture uses Traffic::observe after structural parsing.
std::optional<Packet> ipv4_packet(std::span<const std::uint8_t> header, std::size_t wire_bytes, const Scope& scope);
struct Packet6 { Ip6 source{}, destination{}; unsigned bytes{}; std::uint8_t protocol{}; unsigned vlan{}; };
struct PacketMetadata6 { Packet6 packet; std::optional<unsigned> source_port, destination_port;
    std::optional<unsigned> tcp_flags; };
std::optional<PacketMetadata6> ethernet_ipv6(std::span<const std::uint8_t> frame, std::size_t wire_bytes,
    std::optional<TransportSlice>* payload = nullptr);
std::string capture_filter(const Scope& scope, const std::vector<Scope6>& ipv6_scopes = {}, const std::vector<MonitorPrefix>& extra = {});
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
    void reset(const Scope& scope, const std::vector<Scope6>& ipv6_scopes = {}, const std::vector<MonitorPrefix>& extra = {});
    void expire_links(std::uint64_t elapsed_ms);
    bool observe(const Packet& packet, std::uint64_t elapsed_ms);
    bool observe6(const Packet6& packet);
    Count ipv6_total, tagged_total;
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
    std::vector<MonitorPrefix> extra_;
    std::map<Ip, AddressTraffic> addresses_;
    std::map<Link, LinkTraffic> links_;
};
}
