// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/core/live_lan.hpp"

#include <arpa/inet.h>
#include <cstdio>
#include <iostream>
#include <net/if.h>
#include <unistd.h>
#include <string>

namespace lan = knetsentry::core::live_lan;
namespace {
constexpr std::uint32_t local = 0xc0a8010aU;
constexpr std::uint32_t peer = 0xc0a80114U;
const lan::Binding binding{"eth-test", 7, local, 0xffffff00U};
constexpr std::string_view arp_header = "IP address HW type Flags HW address Mask Device\n";
constexpr std::string_view tcp_header = "sl local_address rem_address st tx_queue\n";
std::string hex_address(std::uint32_t address) {
    char buffer[9]{};
    if (std::snprintf(buffer, sizeof(buffer), "%08X", static_cast<unsigned int>(htonl(address))) != 8) { return {}; }
    return buffer;
}
std::string tcp_row(std::uint32_t source, std::uint32_t destination, std::string_view state) {
    return "0: " + hex_address(source) + ":0016 " + hex_address(destination) + ":0017 " + std::string(state) + " 0000\n";
}
bool qualification() {
    if (!lan::valid(binding) || lan::prefix_length(binding.mask) != 24 ||
        lan::address_text(local) != "192.168.1.10" || lan::sample(binding, false)) { return false; }
    for (const auto& invalid : {lan::Binding{"eth-test", 0, local, 0xffffff00U},
            lan::Binding{"eth-test", 7, local, 0xff00ff00U},
            lan::Binding{"eth-test", 7, local, 0xff000000U},
            lan::Binding{"eth-test", 7, 0x08080808U, 0xffffff00U},
            lan::Binding{"eth-test", 7, 0xc0a801ffU, 0xffffff00U},
            lan::Binding{"../bad", 7, local, 0xffffff00U}}) {
        if (lan::valid(invalid) || lan::sample(invalid, true)) { return false; }
    }
    const std::string header = "Inter-| Receive | Transmit\n face |bytes packets\n";
    const std::string selected = " eth-test: 100 0 0 0 0 0 0 0 200 0 0 0 0 0 0 0\n";
    const auto counters = lan::parse_counters(header + selected + " other: 9\n", binding);
    if (!counters || counters->received != 100 || counters->transmitted != 200 ||
        lan::parse_counters(header + selected + selected, binding) ||
        lan::parse_counters(header + " eth-test: -1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n", binding) ||
        lan::parse_counters(header + " eth-test: 2\n", binding)) { return false; }
    const std::string arp = std::string(arp_header) +
        "192.168.1.20 0x1 0x2 aa:bb:cc:dd:ee:ff * eth-test\n"
        "192.168.1.20 0x1 0x6 aa:bb:cc:dd:ee:ff * eth-test\n"
        "192.168.1.21 0x1 0x0 00:00:00:00:00:00 * eth-test\n"
        "192.168.1.22 0x1 0x2 aa:bb:cc:dd:ee:ff * other\n"
        "192.168.2.20 0x1 0x2 aa:bb:cc:dd:ee:ff * eth-test\n"
        "192.168.1.255 0x1 0x2 aa:bb:cc:dd:ee:ff * eth-test\n"
        "192.168.1.10 0x1 0x2 aa:bb:cc:dd:ee:ff * eth-test\n";
    const auto neighbors = lan::parse_neighbors(arp, binding);
    if (!neighbors || neighbors->size() != 1 || neighbors->front() != peer ||
        lan::parse_neighbors(arp + "bad row\n", binding) || lan::parse_neighbors(arp.substr(0, arp.size() - 1), binding)) { return false; }
    const auto empty = lan::parse_neighbors(arp_header, binding);
    if (!empty || !empty->empty()) { return false; }
    std::string many(arp_header);
    for (unsigned int index = 20; index < 150; ++index) {
        many += "192.168.1." + std::to_string(index) + " 0x1 0x2 aa:bb:cc:dd:ee:ff * eth-test\n";
    }
    if (lan::parse_neighbors(many, binding) || lan::parse_neighbors(std::string(1024U * 1024U + 1U, 'x'), binding)) { return false; }
    const std::string tcp = std::string(tcp_header) + tcp_row(local, peer, "01") +
        tcp_row(local, 0x08080808U, "01") + tcp_row(peer, local, "01") + tcp_row(local, peer, "0A") +
        tcp_row(local, local, "01");
    const auto count = lan::parse_tcp(tcp, binding);
    if (!count || *count != 1 || lan::parse_tcp(tcp + "0: 00000000:ZZZZ 00000000:0000 01\n", binding) ||
        lan::parse_tcp(tcp + "broken\n", binding)) { return false; }
    const auto empty_tcp = lan::parse_tcp(tcp_header, binding);
    if (!empty_tcp || *empty_tcp != 0) { return false; }
    const lan::Snapshot snapshot{{100, 200}, {peer}, 1};
    const auto projection = lan::relationships(binding, snapshot, true);
    if (!projection || projection->network != 0xc0a80100U || projection->prefix != 24 ||
        projection->cached_addresses != snapshot.neighbors || projection->local_tcp_connections != 1 ||
        lan::relationships(binding, snapshot, false) ||
        lan::relationships(lan::Binding{}, snapshot, true)) { return false; }
    for (const auto& invalid : {lan::Snapshot{{}, {local}, 0}, lan::Snapshot{{}, {peer, peer}, 0},
            lan::Snapshot{{}, {0xc0a80214U}, 0}, lan::Snapshot{{}, {0xc0a80100U}, 0},
            lan::Snapshot{{}, {0xc0a801ffU}, 0}, lan::Snapshot{{}, {peer + 1U, peer}, 0},
            lan::Snapshot{{}, std::vector<std::uint32_t>(129, peer), 0}, lan::Snapshot{{}, {}, 4097}}) {
        if (lan::relationships(binding, invalid, true)) { return false; }
    }
    lan::Snapshot maximum{{}, {}, 4096};
    for (std::uint32_t offset = 20; offset < 148; ++offset) { maximum.neighbors.push_back(0xc0a80100U + offset); }
    const auto full = lan::relationships(binding, maximum, true);
    if (!full || full->cached_addresses.size() != 128 || full->local_tcp_connections != 4096) { return false; }
    const auto none = lan::relationships(binding, lan::Snapshot{}, true);
    return none && none->cached_addresses.empty() && none->local_tcp_connections == 0;
}
bool kernel_fixture(bool denied) {
    if (::geteuid() == 0) { return false; }
    const lan::Binding live{"kslive0", ::if_nametoindex("kslive0"), 0xc0a8fb0aU, 0xffffff00U};
    if (!lan::valid(live) || lan::sample(live, false)) { return false; }
    const auto result = lan::sample(live, true);
    if (denied) { return !result; }
    if (!result || result->neighbors.size() != 1 || result->neighbors.front() != 0xc0a8fb1eU ||
        result->local_tcp_connections != 1) { return false; }
    const auto projected = lan::relationships(live, *result, true);
    if (!projected || projected->cached_addresses != result->neighbors || projected->network != 0xc0a8fb00U ||
        projected->prefix != 24 || projected->local_tcp_connections != 1) { return false; }
    std::cout << "LIVE5 genuine isolated numeric relationship projection: PASS\n";
    return true;
}
} // namespace
int main(int argc, char** argv) {
    if (argc == 2) {
        const std::string_view mode(argv[1]);
        if (mode != "--kernel-fixture" && mode != "--kernel-fixture-denied") { return 2; }
        if (!kernel_fixture(mode == "--kernel-fixture-denied")) { return 1; }
        std::cout << "LIVE1 isolated kernel sample or withdrawn binding: PASS\n";
        return 0;
    }
    if (argc != 1) { return 2; }
    if (!qualification()) { std::cerr << "LIVE1 kernel metadata contract: FAIL\n"; return 1; }
    std::cout << "LIVE1 scope, bounded kernel metadata and no-consent refusal: PASS\n"
                 "LIVE5 bounded numeric relationships, scope and consent: PASS\n";
    return 0;
}
