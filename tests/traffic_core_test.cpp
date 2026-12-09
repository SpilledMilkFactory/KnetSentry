// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "traffic_core.hpp"
#include <array>
#include <cstdlib>
#include <iostream>

namespace {
void check(bool value) { if (!value) std::abort(); }
ks::Ip ip(std::string_view text) { return *ks::parse_ipv4(text); }
std::array<std::uint8_t, 34> frame(ks::Ip source, ks::Ip destination) {
    std::array<std::uint8_t, 34> f{};
    f[12] = 8; f[14] = 0x45; f[16] = 0; f[17] = 60; f[23] = 6;
    for (unsigned i = 0; i < 4; ++i) {
        f[26 + i] = static_cast<std::uint8_t>(source >> (24 - 8*i));
        f[30 + i] = static_cast<std::uint8_t>(destination >> (24 - 8*i));
    }
    return f;
}
}
int main() {
    using namespace ks;
    const auto scope = *Scope::create(ip("192.168.1.2"), 24);
    const auto a = scope.local, b = ip("192.168.1.3"), remote = ip("203.0.113.7");
    const auto f = frame(a, b);
    const auto packet = ipv4_packet(f, 74, scope);
    check(packet && packet->source == a && packet->destination == b && packet->bytes == 60 && packet->protocol == 6);
    check(!ipv4_packet(f, 73, scope));
    for (std::size_t i = 0; i < f.size(); ++i) check(!ipv4_packet(std::span(f).first(i), 74, scope));
    auto bad = f; bad[14] = 0x44; check(!ipv4_packet(bad, 74, scope));
    bad = f; bad[14] = 0x4f; check(!ipv4_packet(bad, 74, scope));
    bad = f; bad[17] = 19; check(!ipv4_packet(bad, 74, scope));
    bad = f; bad[12] = 0x81; check(!ipv4_packet(bad, 74, scope));
    check(!ipv4_packet(frame(a, scope.broadcast), 74, scope));
    check(!ipv4_packet(frame(a, ip("224.0.0.1")), 74, scope));
    check(!ipv4_packet(frame(remote, ip("198.51.100.1")), 74, scope));
    check(capture_filter(scope) == "ip and net 192.168.1.0/24");
    auto forged = scope; forged.network = 0; check(capture_filter(forged).empty());
    Traffic t; t.reset(scope);
    check(t.observe(*packet, 0));
    check(t.observe({b, a, 40, 17}, 10));
    check(t.observe({a, remote, 100, 1}, 20));
    check(t.observe({remote, b, 200, 99}, 30));
    check(!t.observe({remote, scope.broadcast, 60, 6}, 40));
    check(t.local.packets == 2 && t.local.bytes == 100 && t.outbound.bytes == 100 && t.inbound.bytes == 200);
    check(t.bytes() == 400 && t.addresses().size() == 2 && t.links().size() == 1);
    check(t.links().begin()->second.count.bytes == 100 && t.links().begin()->second.last_ms == 10);
    check(t.addresses().at(a).sent.bytes == 160 && t.addresses().at(a).received.bytes == 40);
    check(t.addresses().at(b).received.bytes == 260 && t.addresses().at(b).sent.bytes == 40);
    for (const auto& count : t.protocols) check(count.packets == 1);
    t.expire_links(10010); check(t.links().size() == 1);
    t.expire_links(10011); check(t.links().empty() && t.bytes() == 400);
    t.reset(scope);
    for (Ip source = scope.network + 1; source < scope.network + 6; ++source)
        for (Ip dest = scope.network + 6; dest < scope.broadcast; ++dest)
            check(t.observe({source, dest, 20, 6}, 5));
    check(t.links().size() == Traffic::max_links && t.omitted_link_packets > 0);
    check(t.local.packets == t.links().size() + t.omitted_link_packets);
    t.expire_links(10006); check(t.links().empty());
    check(t.observe({a, b, 20, 6}, 10007) && t.links().size() == 1);
    t.reset(forged); check(!t.observe(*packet, 0) && t.addresses().empty() && t.bytes() == 0);
    // Mirrored gateway traffic need not involve the management workstation.
    t.reset(scope);
    const auto c = ip("192.168.1.4");
    for (const auto& observed : {frame(b, remote), frame(remote, c), frame(b, c)}) {
        const auto mirrored = ipv4_packet(observed, 74, scope);
        check(mirrored && t.observe(*mirrored, 0));
    }
    check(t.inbound.packets == 1 && t.outbound.packets == 1 && t.local.packets == 1);
    check(t.non_host_packets == 3 && t.non_host_inbound == 1 && t.non_host_outbound == 1);
    check(t.addresses().size() == 2 && !t.addresses().contains(a) && !t.addresses().contains(remote));
    check(!ipv4_packet(frame(remote, ip("198.51.100.1")),74,scope));
    check(t.observe({a,remote,20,6},1) && t.non_host_packets==3);
    t.reset(scope); check(t.non_host_packets==0 && t.non_host_inbound==0 && t.non_host_outbound==0);
    std::cout << "Non-host observation counters and session reset: PASS\n";
    std::cout << "Third-party mirrored IPv4 traffic and scope exclusion: PASS\n";
    std::cout << "Scoped Ethernet IPv4 metadata, directional totals, protocol counts and bounded links: PASS\n";
}
