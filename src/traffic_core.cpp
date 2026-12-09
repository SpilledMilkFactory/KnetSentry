// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "traffic_core.hpp"
#include <algorithm>

namespace ks {
namespace {
bool unicast(Ip address, const Scope& scope) {
    const auto first = address >> 24;
    return first != 0 && first != 127 && first < 224 && address != scope.network && address != scope.broadcast;
}
bool scoped(const Packet& packet, const Scope& scope) {
    return packet.source != packet.destination && packet.bytes >= 20 &&
        unicast(packet.source, scope) && unicast(packet.destination, scope) &&
        (scope.contains(packet.source) || scope.contains(packet.destination));
}
}
std::optional<PacketMetadata> ethernet_ipv4(std::span<const std::uint8_t> frame, std::size_t wire_bytes) {
    constexpr std::size_t ethernet = 14;
    if (frame.size() < ethernet + 20 || frame.size() > wire_bytes || frame[12] != 0x08 || frame[13] != 0x00) return {};
    const auto ip = frame.subspan(ethernet);
    const auto ihl = static_cast<std::size_t>(ip[0] & 15u) * 4;
    const auto length = static_cast<std::uint16_t>((static_cast<unsigned>(ip[2]) << 8) | ip[3]);
    if ((ip[0] >> 4) != 4 || ihl < 20 || ihl > ip.size() || ihl > length || length > wire_bytes - ethernet) return {};
    const auto address = [&](std::size_t offset) {
        Ip value = 0;
        for (std::size_t n = 0; n < 4; ++n) value = (value << 8) | ip[offset + n];
        return value;
    };
    PacketMetadata result{{address(12), address(16), length, ip[9]}, {}, {}};
    const auto be16 = [&](std::size_t offset) { return (static_cast<unsigned>(ip[offset]) << 8) | ip[offset + 1]; };
    if ((result.packet.protocol == 6 || result.packet.protocol == 17) && (be16(6) & 0x1fffu) == 0 && ip.size() >= ihl + 4 && length >= ihl + 4) {
        result.source_port = be16(ihl); result.destination_port = be16(ihl + 2);
    }
    return result;
}
std::optional<Packet> ipv4_packet(std::span<const std::uint8_t> frame, std::size_t wire_bytes, const Scope& scope) {
    const auto metadata = ethernet_ipv4(frame, wire_bytes);
    if (!metadata || !scoped(metadata->packet, scope)) return {};
    return metadata->packet;
}
std::string capture_filter(const Scope& scope) {
    const auto checked = Scope::create(scope.local, scope.prefix);
    if (!checked || *checked != scope) return {};
    return "ip and net " + ipv4(scope.network) + "/" + std::to_string(scope.prefix);
}
void Traffic::reset(const Scope& scope) {
    scope_ = Scope::create(scope.local, scope.prefix);
    if (scope_ != scope) scope_.reset();
    addresses_.clear(); links_.clear(); inbound = {}; outbound = {}; local = {}; protocols = {}; omitted_link_packets = 0; non_host_packets = non_host_inbound = non_host_outbound = 0;
}
void Traffic::expire_links(std::uint64_t elapsed_ms) {
    std::erase_if(links_, [elapsed_ms](const auto& entry) {
        return elapsed_ms >= entry.second.last_ms && elapsed_ms - entry.second.last_ms > 10000;
    });
}
bool Traffic::observe(const Packet& packet, std::uint64_t elapsed_ms) {
    if (!scope_ || !scoped(packet, *scope_)) return false;
    const bool source = scope_->contains(packet.source), destination = scope_->contains(packet.destination);
    if (packet.source != scope_->local && packet.destination != scope_->local) {
        ++non_host_packets;
        if (source && !destination) ++non_host_outbound;
        if (!source && destination) ++non_host_inbound;
    }
    const std::size_t protocol_index = packet.protocol == 6 ? 0 : packet.protocol == 17 ? 1 : packet.protocol == 1 ? 2 : 3;
    protocols[protocol_index].add(packet.bytes);
    if (source) addresses_[packet.source].sent.add(packet.bytes);
    if (destination) addresses_[packet.destination].received.add(packet.bytes);
    if (source && destination) {
        local.add(packet.bytes);
        const Link key{std::min(packet.source, packet.destination), std::max(packet.source, packet.destination)};
        auto it = links_.find(key);
        if (it == links_.end()) {
            if (links_.size() >= max_links) { ++omitted_link_packets; return true; }
            it = links_.try_emplace(key).first;
        }
        it->second.count.add(packet.bytes); it->second.last_ms = elapsed_ms;
    } else if (source) outbound.add(packet.bytes);
    else inbound.add(packet.bytes);
    return true;
}
}
