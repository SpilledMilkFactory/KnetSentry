// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/agent/passive_sensor.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <system_error>

namespace knetsentry::agent::passive {
namespace {
using Address = std::array<std::uint8_t, 16>;
struct Prefix final {
    Family family{Family::IPv4};
    Address address{};
    unsigned bits{};
};

bool valid_binding(const Binding& binding) noexcept {
    return binding.generation != 0 && binding.sensor_id != 0 &&
        binding.namespace_cookie != 0 && binding.interface_index != 0;
}

bool bit(const Address& address, unsigned index) noexcept {
    return (static_cast<unsigned>(address[index / 8U]) & (0x80U >> (index % 8U))) != 0;
}

bool unicast(const Address& address, Family family) noexcept {
    if (family == Family::IPv4) {
        return address[0] != 0 && address[0] != 127 && address[0] < 224;
    }
    const bool first_ten_zero = std::all_of(address.begin(), address.begin() + 10,
        [](std::uint8_t value) { return value == 0; });
    const bool first_fifteen_zero = first_ten_zero && std::all_of(address.begin() + 10,
        address.begin() + 15, [](std::uint8_t value) { return value == 0; });
    // Exclude unspecified, loopback, multicast and IPv4-mapped addresses.
    return address[0] != 0xff && !(first_fifteen_zero && address[15] <= 1) &&
        !(first_ten_zero && address[10] == 0xff && address[11] == 0xff);
}

bool parse_prefix(std::string_view text, Prefix& prefix) noexcept {
    if (text.size() > INET6_ADDRSTRLEN + 3U) { return false; }
    const auto slash = text.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash >= INET6_ADDRSTRLEN ||
        text.find('\0') != std::string_view::npos) {
        return false;
    }
    const auto length = text.substr(slash + 1);
    if (length.empty() || length.size() > 3 || (length.size() > 1 && length.front() == '0')) {
        return false;
    }
    const auto converted = std::from_chars(length.data(), length.data() + length.size(), prefix.bits);
    if (converted.ec != std::errc{} || converted.ptr != length.data() + length.size()) {
        return false;
    }
    std::array<char, INET6_ADDRSTRLEN> address{};
    std::copy_n(text.begin(), slash, address.begin());
    if (inet_pton(AF_INET, address.data(), prefix.address.data()) == 1) {
        prefix.family = Family::IPv4;
        if (prefix.bits < 8 || prefix.bits > 32) { return false; }
    } else if (inet_pton(AF_INET6, address.data(), prefix.address.data()) == 1) {
        prefix.family = Family::IPv6;
        if (prefix.bits < 16 || prefix.bits > 128) { return false; }
    } else {
        return false;
    }
    const unsigned width = prefix.family == Family::IPv4 ? 32U : 128U;
    if (!unicast(prefix.address, prefix.family)) { return false; }
    for (unsigned index = prefix.bits; index < width; ++index) {
        if (bit(prefix.address, index)) { return false; }
    }
    return true;
}

bool contains(const Prefix& prefix, const Address& address) noexcept {
    for (unsigned index = 0; index < prefix.bits; ++index) {
        if (bit(prefix.address, index) != bit(address, index)) { return false; }
    }
    return true;
}

bool subnet_boundary(const Prefix& prefix, const Address& address) noexcept {
    if (prefix.family != Family::IPv4 || prefix.bits >= 31 || !contains(prefix, address)) {
        return false;
    }
    bool all_zero = true;
    bool all_one = true;
    for (unsigned index = prefix.bits; index < 32; ++index) {
        const bool set = bit(address, index);
        all_zero = all_zero && !set;
        all_one = all_one && set;
    }
    return all_zero || all_one;
}

std::uint16_t u16(const Header& header, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>((static_cast<unsigned>(header.bytes[offset]) << 8U) |
        static_cast<unsigned>(header.bytes[offset + 1U]));
}

Status decode(const Header& header, Event& event) noexcept {
    if (header.size < 20 || header.size > max_header || header.observed_unix_ms == 0 ||
        !std::all_of(header.bytes.begin() + static_cast<std::ptrdiff_t>(header.size),
            header.bytes.end(), [](std::uint8_t value) { return value == 0; })) {
        return Status::Malformed;
    }
    const auto version = header.bytes[0] >> 4U;
    std::size_t base{};
    std::uint32_t length{};
    std::uint8_t protocol{};
    if (version == 4) {
        const unsigned ihl = header.bytes[0] & 0x0fU;
        if (ihl < 5U) { return Status::Malformed; }
        if (ihl != 5U) { return Status::Unsupported; }
        const auto fragment = u16(header, 6);
        if ((fragment & 0x8000U) != 0) { return Status::Malformed; }
        if ((fragment & 0x3fffU) != 0) { return Status::Unsupported; }
        base = 20;
        length = u16(header, 2);
        protocol = header.bytes[9];
        event.family = Family::IPv4;
        std::copy_n(header.bytes.begin() + 12, 4, event.source.address.begin());
        std::copy_n(header.bytes.begin() + 16, 4, event.destination.address.begin());
    } else if (version == 6) {
        if (header.size < 40) { return Status::Malformed; }
        base = 40;
        const auto payload = u16(header, 4);
        if (payload == 0) { return Status::Unsupported; } // No jumbograms.
        length = 40U + payload;
        protocol = header.bytes[6];
        event.family = Family::IPv6;
        std::copy_n(header.bytes.begin() + 8, 16, event.source.address.begin());
        std::copy_n(header.bytes.begin() + 24, 16, event.destination.address.begin());
    } else {
        return Status::Unsupported;
    }
    if (length != header.ip_packet_size || length < base) { return Status::Malformed; }
    std::size_t minimum{};
    switch (protocol) {
    case 6: event.protocol = Protocol::Tcp; minimum = 20; break;
    case 17: event.protocol = Protocol::Udp; minimum = 8; break;
    case 1:
        if (event.family != Family::IPv4) { return Status::Unsupported; }
        event.protocol = Protocol::Icmp; minimum = 8; break;
    case 58:
        if (event.family != Family::IPv6) { return Status::Unsupported; }
        event.protocol = Protocol::Icmpv6; minimum = 8; break;
    default: return Status::Unsupported; // Includes IPv6 extension headers.
    }
    const bool ports = protocol == 6 || protocol == 17;
    if (length < base + minimum || header.size != base + (ports ? 4U : 0U)) {
        return Status::Malformed;
    }
    if (ports) {
        event.source.port = u16(header, base);
        event.destination.port = u16(header, base + 2U);
    }
    event.ip_packet_size = length;
    return Status::Accepted;
}

} // namespace

Result collect(Source& source, const Policy& policy, std::uint64_t expected_generation) noexcept {
    if (!policy.approved_sensor_integration || !policy.collection_enabled ||
        expected_generation == 0 || policy.binding.generation != expected_generation) {
        return {Status::Denied, std::nullopt};
    }
    Prefix prefix;
    if (!valid_binding(policy.binding) || !parse_prefix(policy.approved_segment, prefix)) {
        return {Status::InvalidPolicy, std::nullopt};
    }
    if (source.binding() != policy.binding) { return {Status::SourceMismatch, std::nullopt}; }
    Header header;
    const auto status = source.read(header);
    if (source.binding() != policy.binding) { return {Status::SourceMismatch, std::nullopt}; }
    if (status == ReadStatus::NoData) { return {Status::NoData, std::nullopt}; }
    if (status != ReadStatus::Ready) { return {Status::Unavailable, std::nullopt}; }
    if (header.binding != policy.binding) { return {Status::SourceMismatch, std::nullopt}; }
    Event event;
    const auto decoded = decode(header, event);
    if (decoded != Status::Accepted) { return {decoded, std::nullopt}; }
    if (event.family != prefix.family || !unicast(event.source.address, event.family) ||
        !unicast(event.destination.address, event.family) ||
        subnet_boundary(prefix, event.source.address) || subnet_boundary(prefix, event.destination.address)) {
        return {Status::ScopeDenied, std::nullopt};
    }
    const bool local_source = contains(prefix, event.source.address);
    const bool local_destination = contains(prefix, event.destination.address);
    if ((!local_source && !local_destination) ||
        (local_source != local_destination && !policy.external_peer_metadata_allowed)) {
        return {Status::ScopeDenied, std::nullopt};
    }
    event.scope = local_source && local_destination ? Scope::BothLocal :
        (local_source ? Scope::SourceLocal : Scope::DestinationLocal);
    event.binding = policy.binding;
    event.observed_unix_ms = header.observed_unix_ms;
    return {Status::Accepted, event};
}

bool valid_policy(const Policy& policy) noexcept {
    Prefix prefix;
    return policy.approved_sensor_integration && policy.collection_enabled &&
        valid_binding(policy.binding) && parse_prefix(policy.approved_segment, prefix);
}

bool valid_event(const Event& event, const Policy& policy) noexcept {
    Prefix prefix;
    if (!valid_policy(policy) || !parse_prefix(policy.approved_segment, prefix) ||
        event.binding != policy.binding || event.observed_unix_ms == 0 ||
        event.trust != Trust::UnauthenticatedObservation || event.family != prefix.family ||
        !unicast(event.source.address, event.family) || !unicast(event.destination.address, event.family) ||
        subnet_boundary(prefix, event.source.address) || subnet_boundary(prefix, event.destination.address)) {
        return false;
    }
    const bool ipv4 = event.family == Family::IPv4;
    const auto zero_tail = [](const Address& address) {
        return std::all_of(address.begin() + 4, address.end(), [](std::uint8_t value) { return value == 0; });
    };
    if (ipv4 && (!zero_tail(event.source.address) || !zero_tail(event.destination.address))) { return false; }
    const bool ports = event.protocol == Protocol::Tcp || event.protocol == Protocol::Udp;
    if (!ports && event.protocol != (ipv4 ? Protocol::Icmp : Protocol::Icmpv6)) { return false; }
    if (event.source.port.has_value() != ports || event.destination.port.has_value() != ports) { return false; }
    const unsigned minimum = (ipv4 ? 20U : 40U) + (event.protocol == Protocol::Tcp ? 20U : 8U);
    if (event.ip_packet_size < minimum || event.ip_packet_size > (ipv4 ? 65535U : 65575U)) { return false; }
    const bool local_source = contains(prefix, event.source.address);
    const bool local_destination = contains(prefix, event.destination.address);
    if ((!local_source && !local_destination) ||
        (local_source != local_destination && !policy.external_peer_metadata_allowed)) { return false; }
    const auto expected = local_source && local_destination ? Scope::BothLocal :
        (local_source ? Scope::SourceLocal : Scope::DestinationLocal);
    return event.scope == expected;
}

} // namespace knetsentry::agent::passive
