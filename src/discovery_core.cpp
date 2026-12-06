// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "discovery_core.hpp"
#include <charconv>
#include <cctype>
#include <sstream>

namespace ks {
std::optional<Ip> parse_ipv4(std::string_view text) {
    Ip result = 0;
    for (unsigned i = 0; i < 4; ++i) {
        const auto dot = text.find('.');
        if ((i == 3) != (dot == std::string_view::npos)) return {};
        const auto part = text.substr(0, dot);
        if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0')) return {};
        unsigned octet = 0;
        const auto [end, ec] = std::from_chars(part.data(), part.data() + part.size(), octet);
        if (ec != std::errc{} || end != part.data() + part.size() || octet > 255) return {};
        result = (result << 8) | octet;
        if (dot != std::string_view::npos) text.remove_prefix(dot + 1);
    }
    return result;
}
std::string ipv4(Ip a) {
    return std::to_string(a >> 24) + '.' + std::to_string((a >> 16) & 255) + '.' +
           std::to_string((a >> 8) & 255) + '.' + std::to_string(a & 255);
}
static unsigned private_block(Ip a) {
    if ((a & 0xff000000u) == 0x0a000000u) return 1;
    if ((a & 0xfff00000u) == 0xac100000u) return 2;
    if ((a & 0xffff0000u) == 0xc0a80000u) return 3;
    return 0;
}
std::optional<Scope> Scope::create(Ip local, unsigned prefix) {
    if (prefix < 22 || prefix > 30) return {};
    const Ip mask = 0xffffffffu << (32 - prefix);
    const Ip network = local & mask;
    const Ip broadcast = network | ~mask;
    if (local == network || local == broadcast || !private_block(network) ||
        private_block(network) != private_block(broadcast)) return {};
    return Scope{local, network, broadcast, prefix};
}
bool Scope::contains(Ip a) const { return a > network && a < broadcast; }
std::vector<Target> plan(const Scope& scope) {
    const auto checked = Scope::create(scope.local, scope.prefix);
    if (!checked || *checked != scope) return {};
    std::vector<Target> result;
    // Sweep each address once per port so reachable devices appear early.
    for (auto port : ports)
        for (Ip a = scope.network + 1; a < scope.broadcast; ++a)
            if (a != scope.local) result.push_back({a, port});
    return result;
}
std::optional<Neighbor> parse_linux_neighbor(std::string_view line, std::string_view interface, const Scope& scope) {
    if (line.size() > 256) return {};
    std::istringstream stream{std::string(line)};
    std::string addr, type, flags, mac, mask, device, extra;
    if (!(stream >> addr >> type >> flags >> mac >> mask >> device) || stream >> extra ||
        device != interface || type != "0x1" || flags != "0x2" || mac.size() != 17) return {};
    const auto ip = parse_ipv4(addr);
    if (!ip || !scope.contains(*ip) || *ip == scope.local) return {};
    unsigned first = 0;
    for (unsigned i = 0; i < 6; ++i) {
        const auto pos = i * 3;
        if (i && mac[pos - 1] != ':') return {};
        unsigned byte = 0;
        const auto [end, ec] = std::from_chars(mac.data() + pos, mac.data() + pos + 2, byte, 16);
        if (ec != std::errc{} || end != mac.data() + pos + 2) return {};
        if (i == 0) first = byte;
        for (unsigned j = 0; j < 2; ++j)
            mac[pos + j] = static_cast<char>(std::tolower(static_cast<unsigned char>(mac[pos + j])));
    }
    if ((first & 1u) || mac == "00:00:00:00:00:00") return {};
    return Neighbor{*ip, mac};
}
}
