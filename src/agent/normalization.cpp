// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/agent/normalization.hpp>
#include <utility>
#include <charconv>
#include <limits>
#include <array>

namespace knetsentry::agent {
namespace {
template<class T> bool numeric(std::string_view text, T& out) noexcept {
    if (text.empty() || (text.size() > 1 && text.front() == '0')) return false;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), out);
    return result.ec == std::errc{} && result.ptr == text.data() + text.size();
}
}
std::optional<NetworkEvidence> parse_network_evidence(std::string_view row) {
    const bool ipv6 = row.starts_with("KSNE/6 ") || row.starts_with("KSNE/7 ") || row.starts_with("KSNE/8 ");
    const bool discovery = row.starts_with("KSNE/5 ") || row.starts_with("KSNE/8 ");
    const bool arp = row.starts_with("KSNE/3 ") || row.starts_with("KSNE/4 ");
    const bool addressless = row.starts_with("KSNE/2 ") || row.starts_with("KSNE/4 ") || row.starts_with("KSNE/7 ");
    if (row.size() > 512 || (!ipv6 && !discovery && !arp && !addressless && !row.starts_with("KSNE/1 "))) return std::nullopt;
    row.remove_prefix(7);
    const auto end = row.find('\n');
    if (end == row.npos) return std::nullopt;
    auto header = row.substr(0, end);
    std::string_view ipv6_prefix;
    if (ipv6) {
        const auto split = header.rfind(' ');
        if (split == header.npos) return std::nullopt;
        ipv6_prefix = header.substr(split + 1); header = header.substr(0, split);
        if (!core::live_lan::parse_ipv6_prefix(ipv6_prefix)) return std::nullopt;
    }
    std::array<std::string_view, 5> fields{};
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto split = header.find(' ');
        if ((i + 1 == fields.size()) != (split == header.npos)) return std::nullopt;
        fields.at(i) = header.substr(0, split);
        if (split != header.npos) header.remove_prefix(split + 1);
    }
    NetworkEvidence evidence;
    evidence.addressless = addressless; evidence.ipv6_prefix = ipv6_prefix;
    evidence.approved.interface = fields.at(1);
    if (!numeric(fields.at(0), evidence.sequence) || evidence.sequence == 0 ||
        evidence.sequence > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
        !numeric(fields.at(2), evidence.approved.index) || !numeric(fields.at(3), evidence.approved.address) ||
        !numeric(fields.at(4), evidence.approved.mask)) return std::nullopt;
    const auto packet = discovery ? live_packet::parse_discovery(row.substr(end + 1), evidence.approved, ipv6_prefix) :
        live_packet::parse_lan_observation(row.substr(end + 1), evidence.approved, ipv6_prefix);
    if (!packet || packet->ipv6 != ipv6 || (packet->protocol == live_packet::LanProtocol::Arp) != arp ||
        ((packet->protocol == live_packet::LanProtocol::DiscoveryTcp || packet->protocol == live_packet::LanProtocol::DiscoveryNeighbor)) != discovery) return std::nullopt;
    evidence.packet = *packet;
    return evidence;
}
std::string encode_network_evidence(std::uint64_t sequence, const core::live_lan::Binding& approved,
    std::string_view packet_line, bool addressless, std::string_view ipv6_prefix) {
    const bool discovery = live_packet::discovery_wire(packet_line);
    if (discovery && addressless) return {};
    const auto observation = discovery ? live_packet::parse_discovery(packet_line, approved, ipv6_prefix) :
        live_packet::parse_lan_observation(packet_line, approved, ipv6_prefix);
    if (!observation) return {};
    const bool arp = observation->protocol == live_packet::LanProtocol::Arp;
    const auto row = std::string(observation->ipv6 ? (discovery ? "KSNE/8 " : addressless ? "KSNE/7 " : "KSNE/6 ") : discovery ? "KSNE/5 " : arp ? (addressless ? "KSNE/4 " : "KSNE/3 ") : (addressless ? "KSNE/2 " : "KSNE/1 ")) + std::to_string(sequence) + " " + approved.interface + " " +
        std::to_string(approved.index) + " " + std::to_string(approved.address) + " " +
        std::to_string(approved.mask) + (observation->ipv6 ? " " + std::string(ipv6_prefix) : std::string{}) + "\n" + std::string(packet_line);
    return parse_network_evidence(row) ? row : std::string{};
}
std::string encode_network_evidence(const NetworkEvidence& evidence) {
    const auto& p = evidence.packet;
    live_packet::LanLine line{};
    if (p.protocol == live_packet::LanProtocol::DiscoveryNeighbor) {
        const auto size = p.ipv6 ? live_packet::format_discovery_neighbor6(line, {p.observed_ms, p.interface_index,
            p.source6[0], p.source6[1], p.source6[2], p.source6[3], p.destination6[0], p.destination6[1], p.destination6[2], p.destination6[3], p.target_mac}) :
            live_packet::format_discovery_neighbor(line, {p.observed_ms, p.interface_index, p.destination, p.target_mac});
        const auto row = encode_network_evidence(evidence.sequence, evidence.approved, std::string_view(line.data(), size), evidence.addressless, evidence.ipv6_prefix);
        const auto checked = parse_network_evidence(row);
        return checked && *checked == evidence ? row : std::string{};
    }
    if (p.protocol == live_packet::LanProtocol::DiscoveryTcp) {
        auto size = p.ipv6 ? live_packet::format_discovery_ipv6(line, {p.observed_ms, p.interface_index,
            p.source6[0], p.source6[1], p.source6[2], p.source6[3], p.destination6[0], p.destination6[1], p.destination6[2], p.destination6[3],
            p.destination_port, p.discovery_result}) : live_packet::format_discovery(line, {p.observed_ms, p.interface_index,
            p.destination, p.destination_port, p.discovery_result});
        if (p.service_signature != live_packet::ServiceSignature::Unknown) size = live_packet::append_service_signature(line, size, p.service_signature);
        const auto row = encode_network_evidence(evidence.sequence, evidence.approved, std::string_view(line.data(), size), evidence.addressless, evidence.ipv6_prefix);
        const auto checked = parse_network_evidence(row);
        return checked && *checked == evidence ? row : std::string{};
    }
    if (p.protocol == live_packet::LanProtocol::Ndp) {
        auto size = live_packet::format_lan_ndp(line, {p.observed_ms, p.interface_index,
            p.source6[0], p.source6[1], p.source6[2], p.source6[3], p.destination6[0], p.destination6[1], p.destination6[2], p.destination6[3],
            p.ndp_target6[0], p.ndp_target6[1], p.ndp_target6[2], p.ndp_target6[3], p.ndp_type, p.ip_bytes, static_cast<std::uint64_t>(p.link)});
        if (p.vlan) size = live_packet::append_vlan(line, size, *p.vlan);
        const auto row = encode_network_evidence(evidence.sequence, evidence.approved, std::string_view(line.data(), size), evidence.addressless, evidence.ipv6_prefix);
        const auto checked = parse_network_evidence(row);
        return checked && *checked == evidence ? row : std::string{};
    }
    if (p.ipv6) {
        auto size = live_packet::format_lan_ipv6(line, {p.observed_ms, p.interface_index,
            p.source6[0], p.source6[1], p.source6[2], p.source6[3], p.destination6[0], p.destination6[1], p.destination6[2], p.destination6[3],
            static_cast<std::uint64_t>(p.protocol), p.source_port, p.destination_port, p.ip_bytes,
            static_cast<std::uint64_t>(p.link), static_cast<std::uint64_t>(p.scope)});
        if (p.vlan) size = live_packet::append_vlan(line, size, *p.vlan);
        const auto row = encode_network_evidence(evidence.sequence, evidence.approved, std::string_view(line.data(), size), evidence.addressless, evidence.ipv6_prefix);
        const auto checked = parse_network_evidence(row);
        return checked && *checked == evidence ? row : std::string{};
    }
    if (p.protocol == live_packet::LanProtocol::Arp) {
        auto size = live_packet::format_lan_arp(line, {p.observed_ms, p.interface_index, p.source,
            p.destination, p.sender_mac, p.target_mac, p.arp_operation, static_cast<std::uint64_t>(p.link)});
        if (p.vlan) size = live_packet::append_vlan(line, size, *p.vlan);
        const auto row = encode_network_evidence(evidence.sequence, evidence.approved, std::string_view(line.data(), size), evidence.addressless);
        const auto checked = parse_network_evidence(row);
        return checked && *checked == evidence ? row : std::string{};
    }
    auto size = live_packet::format_lan_packet(line, {p.observed_ms, p.interface_index,
        p.source, p.destination, static_cast<std::uint64_t>(p.protocol), p.source_port,
        p.destination_port, p.ip_bytes, static_cast<std::uint64_t>(p.link), static_cast<std::uint64_t>(p.scope)});
    if (p.vlan) size = live_packet::append_vlan(line, size, *p.vlan);
    const auto row = encode_network_evidence(evidence.sequence, evidence.approved, std::string_view(line.data(), size), evidence.addressless);
    const auto checked = parse_network_evidence(row);
    return checked && *checked == evidence ? row : std::string{};
}
std::optional<std::string> evidence_cursor(std::string_view row, std::string_view unit, JournalMode mode) {
    if (mode == JournalMode::NetworkObservation) {
        if (unit != network_source) return std::nullopt;
        const auto evidence = parse_network_evidence(row);
        if (!evidence) return std::nullopt;
        return std::to_string(evidence->sequence);
    }
    const auto record = parse_delivery_row(row, unit, mode);
    if (!record) return std::nullopt;
    return record->cursor;
}
std::optional<NormalizedEvent> normalize_event(std::string_view canonical_row,
    std::string_view configured_binding, std::string_view unit, JournalMode mode) {
    if (!valid_delivery_binding(configured_binding)) { return std::nullopt; }
    if (mode == JournalMode::NetworkObservation) {
        if (unit != network_source) return std::nullopt;
        auto evidence = parse_network_evidence(canonical_row);
        if (!evidence) return std::nullopt;
        NormalizedEvent event;
        event.time_ms = evidence->packet.observed_ms;
        event.source_mode = mode;
        event.destination_binding = configured_binding;
        event.canonical_row = canonical_row;
        event.network = std::move(evidence);
        return event;
    }
    auto record = parse_delivery_row(canonical_row, unit, mode);
    if (!record) { return std::nullopt; }
    NormalizedEvent event;
    event.time_ms = record->realtime_usec / 1000U;
    event.source_mode = mode;
    event.destination_binding = configured_binding;
    event.canonical_row = canonical_row;
    event.source = std::move(*record);
    if (mode == JournalMode::Metadata) { return event; }
    if (mode == JournalMode::Audit) {
        event.mapping = MappingResult::AuditTypeUnmapped;
        return event;
    }
    switch (event.source.auth) {
    case AuthEvent::Redacted:
        event.mapping = MappingResult::Redacted;
        return event;
    case AuthEvent::Unclassified:
        event.mapping = MappingResult::Unclassified;
        return event;
    case AuthEvent::None:
        return std::nullopt; // Not a valid authentication row.
    case AuthEvent::SshAccepted:
        event.activity_id = OcsfActivity::Logon;
        event.status_id = OcsfStatus::Success;
        break;
    case AuthEvent::SshFailed:
    case AuthEvent::LoginFailed:
        event.activity_id = OcsfActivity::Logon;
        event.status_id = OcsfStatus::Failure;
        break;
    case AuthEvent::AuthenticationFailed:
        event.status_id = OcsfStatus::Failure;
        break;
    case AuthEvent::SshInvalidUser:
        // A preauthentication observation does not establish a completed attempt.
        break;
    case AuthEvent::SessionOpened:
    case AuthEvent::LoginSessionCreated:
        event.activity_id = OcsfActivity::Logon;
        break;
    case AuthEvent::SessionClosed:
    case AuthEvent::LoginSessionRemoved:
        event.activity_id = OcsfActivity::Logoff;
        break;
    }
    event.class_uid = OcsfClass::Authentication;
    event.mapping = MappingResult::Classified;
    return event;
}
} // namespace knetsentry::agent
