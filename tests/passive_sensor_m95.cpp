// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/agent/passive_sensor.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cstdlib>
#include <iostream>
#include <limits>

namespace {
using namespace knetsentry::agent::passive;

void check(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "M9.5 failure: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

constexpr Binding approved{7, 42, 81, 3};
class Fixture final : public Source {
public:
    Binding current{approved};
    Header next;
    ReadStatus outcome{ReadStatus::Ready};
    bool change_during_read{};
    unsigned reads{};
    [[nodiscard]] Binding binding() const noexcept override { return current; }
    [[nodiscard]] ReadStatus read(Header& header) noexcept override {
        ++reads;
        header = next;
        if (change_during_read) { ++current.generation; }
        return outcome;
    }
};

Header ipv4(const char* from = "192.168.50.4", const char* to = "192.168.50.7") {
    Header header;
    header.binding = approved;
    header.observed_unix_ms = 12345;
    header.ip_packet_size = 60;
    header.size = 24;
    header.bytes[0] = 0x45;
    header.bytes[3] = 60;
    header.bytes[6] = 0x40; // Don't fragment.
    header.bytes[9] = 6;
    check(inet_pton(AF_INET, from, header.bytes.data() + 12) == 1, "fixture IPv4 source");
    check(inet_pton(AF_INET, to, header.bytes.data() + 16) == 1, "fixture IPv4 destination");
    header.bytes[20] = 0xc0;
    header.bytes[21] = 0x01;
    header.bytes[23] = 0x50;
    return header;
}

Header ipv6(const char* from = "fd12:3456::4", const char* to = "fd12:3456::7") {
    Header header;
    header.binding = approved;
    header.observed_unix_ms = 56789;
    header.ip_packet_size = 48;
    header.size = 44;
    header.bytes[0] = 0x60;
    header.bytes[5] = 8;
    header.bytes[6] = 17;
    check(inet_pton(AF_INET6, from, header.bytes.data() + 8) == 1, "fixture IPv6 source");
    check(inet_pton(AF_INET6, to, header.bytes.data() + 24) == 1, "fixture IPv6 destination");
    header.bytes[41] = 53;
    header.bytes[42] = 0xc0;
    header.bytes[43] = 0x02;
    return header;
}

void rejected(Fixture& source, const Policy& policy, Status expected,
    std::uint64_t generation = approved.generation) {
    const auto result = collect(source, policy, generation);
    check(result.status == expected && !result.event, "rejection has expected status and no event");
}

void authorization() {
    Fixture source;
    source.next = ipv4();
    Policy policy;
    rejected(source, policy, Status::Denied);
    policy = {approved, true, false, false, "192.168.50.0/24"};
    rejected(source, policy, Status::Denied);
    policy.collection_enabled = true;
    policy.approved_sensor_integration = false;
    rejected(source, policy, Status::Denied);
    policy.approved_sensor_integration = true;
    rejected(source, policy, Status::Denied, 0);
    rejected(source, policy, Status::Denied, 8);
    for (const auto prefix : {"", "0.0.0.0/0", "192.168.50.4/24", "192.168.50.0/024",
        "192.168.50.0/33", "192.168.50.0/-1", "192.168.50.0/24/1", "192.168.50.0/24 ",
        "224.0.0.0/8", "127.0.0.0/8", "fd12:3456::1/64", "::/0", "ff00::/16", "fd12::/129"}) {
        policy.approved_segment = prefix;
        rejected(source, policy, Status::InvalidPolicy);
    }
    policy.approved_segment = std::string_view{"192.168.50.0/24\0x", 17};
    rejected(source, policy, Status::InvalidPolicy);
    policy.approved_segment = "192.168.50.0/24";
    for (const auto binding : {Binding{7, 0, 81, 3}, Binding{7, 42, 0, 3}, Binding{7, 42, 81, 0}}) {
        policy.binding = binding;
        rejected(source, policy, Status::InvalidPolicy);
    }
    policy.binding = approved;
    for (const auto binding : {Binding{8, 42, 81, 3}, Binding{7, 43, 81, 3},
        Binding{7, 42, 82, 3}, Binding{7, 42, 81, 4}}) {
        source.current = binding;
        rejected(source, policy, Status::SourceMismatch);
    }
    check(source.reads == 0, "no source reads without current authority and exact binding");
    source.current = approved;
    for (const auto binding : {Binding{8, 42, 81, 3}, Binding{7, 43, 81, 3},
        Binding{7, 42, 82, 3}, Binding{7, 42, 81, 4}}) {
        source.next.binding = binding;
        rejected(source, policy, Status::SourceMismatch);
    }
    source.next = ipv4();
    source.change_during_read = true;
    rejected(source, policy, Status::SourceMismatch);
    source.change_during_read = false;
    source.current = approved;
    source.outcome = ReadStatus::NoData;
    rejected(source, policy, Status::NoData);
    source.outcome = ReadStatus::Unavailable;
    rejected(source, policy, Status::Unavailable);
    // A populated, otherwise valid header must not override an invalid read status.
    source.outcome = ReadStatus::Invalid;
    rejected(source, policy, Status::Unavailable);
    check(source.reads == 8, "at most one read per authorized invocation");
    source.outcome = ReadStatus::Ready;
    const auto recovered = collect(source, policy, approved.generation);
    check(recovered.status == Status::Accepted && recovered.event.has_value() && source.reads == 9,
        "valid source recovers after invalid status with exactly one read");
    std::cout << "M9.5 default denial and exact passive source binding: PASS\n";
}

void metadata() {
    Fixture source;
    source.next = ipv4();
    Policy policy{approved, true, true, false, "192.168.50.0/24"};
    const auto result = collect(source, policy, 7);
    check(result.status == Status::Accepted && result.event.has_value(), "IPv4 accepted");
    const auto& event = *result.event;
    check(event.binding == approved && event.observed_unix_ms == 12345 && event.ip_packet_size == 60 &&
        event.family == Family::IPv4 && event.protocol == Protocol::Tcp && event.scope == Scope::BothLocal &&
        event.trust == Trust::UnauthenticatedObservation, "IPv4 provenance and scope");
    check(event.source.address == std::array<std::uint8_t, 16>{192, 168, 50, 4} &&
        event.destination.address == std::array<std::uint8_t, 16>{192, 168, 50, 7} &&
        event.source.port == 49153 && event.destination.port == 80, "IPv4 endpoints");
    source.next = ipv4("192.168.50.4", "203.0.113.8");
    rejected(source, policy, Status::ScopeDenied);
    policy.external_peer_metadata_allowed = true;
    const auto outbound = collect(source, policy, 7);
    check(outbound.event && outbound.event->scope == Scope::SourceLocal, "local source membership");
    source.next = ipv4("203.0.113.8", "192.168.50.4");
    const auto inbound = collect(source, policy, 7);
    check(inbound.event && inbound.event->scope == Scope::DestinationLocal, "local destination membership");
    source.next = ipv4("203.0.113.8", "198.51.100.4");
    rejected(source, policy, Status::ScopeDenied);
    for (const auto address : {"192.168.50.0", "192.168.50.255", "0.0.0.0", "224.0.0.1", "127.0.0.1", "255.255.255.255"}) {
        source.next = ipv4("192.168.50.4", address);
        rejected(source, policy, Status::ScopeDenied);
    }
    source.next = ipv4("192.168.50.4", "192.168.50.5");
    policy.approved_segment = "192.168.50.4/31";
    check(collect(source, policy, 7).event.has_value(), "point-to-point prefix");
    policy.approved_segment = "192.168.50.4/32";
    check(collect(source, policy, 7).event.has_value(), "exact host prefix with peer consent");
    policy.approved_segment = "192.168.50.0/24";
    source.next = ipv6();
    rejected(source, policy, Status::ScopeDenied);
    policy.approved_segment = "fd12:3456::/64";
    policy.external_peer_metadata_allowed = false;
    const auto six = collect(source, policy, 7);
    check(six.event && six.event->family == Family::IPv6 && six.event->protocol == Protocol::Udp &&
        six.event->source.port == 53 && six.event->destination.port == 49154 &&
        six.event->source.address[15] == 4 && six.event->destination.address[15] == 7 &&
        six.event->ip_packet_size == 48 && six.event->observed_unix_ms == 56789, "IPv6 UDP metadata");
    source.next = ipv6("fd12:3456::4", "2001:db8::1");
    rejected(source, policy, Status::ScopeDenied);
    policy.external_peer_metadata_allowed = true;
    check(collect(source, policy, 7).event.has_value(), "IPv6 external consent");
    for (const auto address : {"::", "::1", "ff02::1", "::ffff:192.168.50.4"}) {
        source.next = ipv6("fd12:3456::4", address);
        rejected(source, policy, Status::ScopeDenied);
    }
    source.next = ipv6();
    source.next.bytes[6] = 58;
    source.next.size = 40;
    std::fill(source.next.bytes.begin() + 40, source.next.bytes.end(), 0);
    const auto icmp6 = collect(source, policy, 7);
    check(icmp6.event && icmp6.event->protocol == Protocol::Icmpv6 && !icmp6.event->source.port &&
        !icmp6.event->destination.port, "ICMPv6 no ports");
    std::cout << "M9.5 IPv4/IPv6 metadata and explicit segment/peer scope: PASS\n";
}

void malformed() {
    Fixture source;
    const Policy policy{approved, true, true, false, "192.168.50.0/24"};
    for (std::size_t size = 0; size <= max_header + 1; ++size) {
        if (size == 24) { continue; }
        source.next = ipv4();
        source.next.size = size;
        rejected(source, policy, Status::Malformed);
    }
    source.next = ipv4();
    source.next.size = std::numeric_limits<std::size_t>::max();
    rejected(source, policy, Status::Malformed);
    source.next = ipv4();
    source.next.bytes[24] = 1;
    rejected(source, policy, Status::Malformed);
    source.next = ipv4();
    source.next.observed_unix_ms = 0;
    rejected(source, policy, Status::Malformed);
    source.next = ipv4();
    source.next.ip_packet_size = 59;
    rejected(source, policy, Status::Malformed);
    source.next = ipv4();
    source.next.bytes[3] = 39;
    source.next.ip_packet_size = 39;
    rejected(source, policy, Status::Malformed);
    for (const auto first : {std::uint8_t{0x46}, std::uint8_t{0x55}}) {
        source.next = ipv4();
        source.next.bytes[0] = first;
        rejected(source, policy, Status::Unsupported);
    }
    source.next = ipv4();
    source.next.bytes[0] = 0x44;
    rejected(source, policy, Status::Malformed);
    source.next = ipv4();
    source.next.bytes[6] = 0x80;
    rejected(source, policy, Status::Malformed);
    source.next.bytes[6] = 0x20;
    rejected(source, policy, Status::Unsupported);
    source.next.bytes[6] = 0;
    source.next.bytes[7] = 1;
    rejected(source, policy, Status::Unsupported);
    source.next = ipv4();
    source.next.bytes[9] = 47;
    rejected(source, policy, Status::Unsupported);
    source.next = ipv4();
    source.next.bytes[9] = 1;
    source.next.size = 20;
    std::fill(source.next.bytes.begin() + 20, source.next.bytes.end(), 0);
    const auto icmp = collect(source, policy, 7);
    check(icmp.event && icmp.event->protocol == Protocol::Icmp && !icmp.event->source.port, "ICMP no ports");
    Policy six = policy;
    six.approved_segment = "fd12:3456::/64";
    for (const auto extension : {std::uint8_t{0}, std::uint8_t{43}, std::uint8_t{44}, std::uint8_t{60}}) {
        source.next = ipv6();
        source.next.bytes[6] = extension;
        rejected(source, six, Status::Unsupported);
    }
    source.next = ipv6();
    source.next.bytes[5] = 0;
    rejected(source, six, Status::Unsupported);
    source.next = ipv6();
    source.next.size = 39;
    rejected(source, six, Status::Malformed);
    source.next = ipv6();
    source.next.bytes[5] = 7;
    source.next.ip_packet_size = 47;
    rejected(source, six, Status::Malformed);
    // Deterministic mutation of each byte, every possible value. No network I/O.
    for (std::size_t index = 0; index < max_header; ++index) {
        for (unsigned value = 0; value < 256U; ++value) {
            source.next = ipv4();
            source.next.bytes[index] = static_cast<std::uint8_t>(value);
            const auto result = collect(source, policy, 7);
            check((result.status == Status::Accepted) == result.event.has_value(), "mutation result invariant");
            source.next = ipv6();
            source.next.bytes[index] = static_cast<std::uint8_t>(value);
            const auto other = collect(source, six, 7);
            check((other.status == Status::Accepted) == other.event.has_value(), "IPv6 mutation invariant");
        }
    }
    std::cout << "M9.5 bounded header parsing and payload exclusion: PASS\n";
}
} // namespace

int main() {
    authorization();
    metadata();
    malformed();
}
