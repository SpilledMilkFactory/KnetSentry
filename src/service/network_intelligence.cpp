// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/service/network_intelligence.hpp>
#include <knetsentry/core/live_lan.hpp>
#include <algorithm>
#include <limits>

namespace knetsentry::service::network_intelligence {
namespace {
namespace lan = core::live_lan;
using agent::live_packet::LanProtocol;
using agent::live_packet::LanScope;
using agent::NetworkEvidence;
std::string segment(const NetworkEvidence& n) {
    const auto& p = n.packet;
    // Deliberately do not merge observations across interfaces, mirror
    // provenance, address families, or VLAN IDs. Unknown tag is not VLAN 0.
    return n.approved.interface + " #" + std::to_string(n.approved.index) +
        (n.addressless ? " mirror " : " addressed ") +
        (p.ipv6 ? n.ipv6_prefix : lan::address_text(n.approved.address & n.approved.mask) + "/" +
            std::to_string(lan::prefix_length(n.approved.mask))) +
        (p.vlan ? " VLAN " + std::to_string(p.vlan->tpid) + ":" + std::to_string(p.vlan->tci & 0xfffU) : " tag unknown");
}
void mac_claim(Asset& asset, std::uint64_t mac) {
    if (mac == 0) return;
    if (asset.mac == 0) asset.mac = mac;
    else if (asset.mac != mac) asset.mac_conflict = true;
}
Asset& touch(Projection& out, const AddressKey& key, const storage::EventSummary& row) {
    auto& a = out.assets[key];
    if (a.evidence.empty()) a.first_ms = a.last_ms = row.received_ms;
    else { a.first_ms = std::min(a.first_ms, row.received_ms); a.last_ms = std::max(a.last_ms, row.received_ms); }
    if (a.evidence.empty() || a.evidence.back() != row.id) a.evidence.push_back(row.id);
    return a;
}
} // namespace
std::optional<Projection> project(std::span<const storage::EventSummary> rows, bool more) {
    if (rows.size() > max_records || (rows.empty() && more)) return std::nullopt;
    Projection out; out.records = rows.size(); out.more = more;
    std::uint64_t previous{};
    for (const auto& row : rows) {
        if (row.id == 0 || row.received_ms == 0 || row.received_ms > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) || (previous != 0 && row.id >= previous) || !row.network ||
            row.source_mode != agent::JournalMode::NetworkObservation || row.source_unit != agent::network_source) return std::nullopt;
        if (previous == 0) out.first_ms = out.last_ms = row.received_ms;
        else { out.first_ms = std::min(out.first_ms, row.received_ms); out.last_ms = std::max(out.last_ms, row.received_ms); }
        previous = row.id;
        const auto& n = *row.network;
        // Revalidate the typed representation before projecting it. Do not
        // create a second parser or permit producer-domain substitutions.
        const auto wire = agent::encode_network_evidence(n);
        if (wire.empty() || n.packet.observed_ms != row.time_ms || agent::parse_network_evidence(wire) != row.network) return std::nullopt;
        const auto& p = n.packet;
        const auto domain = segment(n);
        const auto key = [&](bool source, bool local) {
            return AddressKey{domain, p.ipv6 ? lan::ipv6_text(source ? p.source6 : p.destination6) :
                lan::address_text(source ? p.source : p.destination), local};
        };
        if (p.protocol == LanProtocol::DiscoveryTcp || p.protocol == LanProtocol::DiscoveryNeighbor) {
            auto& a = touch(out, key(false, true), row);
            if (p.protocol == LanProtocol::DiscoveryNeighbor) { a.neighbor_seen = true; mac_claim(a, p.target_mac); }
            else {
                a.discovery_seen = true;
                // Descending global IDs: first outcome is the latest admission.
                a.services.try_emplace(p.destination_port, Service{p.destination_port, p.discovery_result == 1,
                    p.service_signature, row.id, row.received_ms});
            }
            continue;
        }
        if (p.protocol == LanProtocol::Arp) {
            if (p.source != 0) { auto& a = touch(out, key(true, true), row); a.source_seen = true; mac_claim(a, p.sender_mac); }
            // Request target is only an address of interest, not a response.
            touch(out, key(false, true), row).target_only = true;
            continue;
        }
        if (p.protocol == LanProtocol::Ndp) {
            auto& a = touch(out, {domain, lan::ipv6_text(p.ndp_target6), true}, row);
            a.target_only = true;
            if (p.ndp_type == 136 && p.source6 == p.ndp_target6) a.source_seen = true;
            // Avoid turning solicited-node multicast into device inventory.
            if (lan::ipv6_unicast(p.source6)) {
                const auto prefix = lan::parse_ipv6_prefix(n.ipv6_prefix);
                if (prefix && lan::ipv6_contains(*prefix, p.source6)) touch(out, key(true, true), row).source_seen = true;
            }
            continue;
        }
        if (p.protocol != LanProtocol::Tcp && p.protocol != LanProtocol::Udp &&
            p.protocol != LanProtocol::Icmp && p.protocol != LanProtocol::Icmpv6) return std::nullopt;
        const bool source_local = p.scope != LanScope::DestinationLocal;
        const bool destination_local = p.scope != LanScope::SourceLocal;
        if (p.scope == LanScope::NeighborTargetLocal) return std::nullopt;
        const auto source = key(true, source_local), destination = key(false, destination_local);
        auto& from = touch(out, source, row); auto& to = touch(out, destination, row);
        from.source_seen = true; to.target_only = true;
        from.sent.add(p.ip_bytes); to.received.add(p.ip_bytes);
        const auto minute = row.received_ms / 60000U;
        from.minutes[minute].add(p.ip_bytes);
        if (source != destination) to.minutes[minute].add(p.ip_bytes);
        auto& direction = source_local && destination_local ? out.east_west : source_local ? out.outbound : out.inbound;
        direction.add(p.ip_bytes);
        const auto protocol = static_cast<std::uint16_t>(p.protocol);
        out.protocols[protocol].add(p.ip_bytes); out.minutes[minute].add(p.ip_bytes);
        out.conversations[{source, destination, protocol, p.source_port, p.destination_port}].add(p.ip_bytes);
    }
    return out;
}
} // namespace knetsentry::service::network_intelligence
