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
    const auto normalized = normalize_mac(mac);
    if (!normalized) return {};
    return Neighbor{*ip, *normalized};
}
std::optional<std::string> normalize_mac(std::string_view text) {
    if (text.size() != 17) return {};
    std::string mac(text);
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
    return mac;
}
std::optional<std::uint32_t> manufacturer_prefix(std::string_view text) {
    const auto mac = normalize_mac(text);
    if (!mac) return {};
    std::uint32_t prefix = 0;
    for (unsigned i = 0; i < 3; ++i) {
        unsigned byte = 0;
        const char* pos = mac->data() + i * 3;
        const auto [end, ec] = std::from_chars(pos, pos + 2, byte, 16);
        if (ec != std::errc{} || end != pos + 2 || (i == 0 && (byte & 2u))) return {};
        prefix = (prefix << 8) | byte;
    }
    return prefix;
}
bool Manufacturers::load(std::istream& input) {
    std::map<std::uint32_t, std::string> next;
    std::size_t bytes = 0;
    std::string line;
    const auto read_record = [&]() {
        // Only MA-L (hex) assignment records; ignore address and other registry lines.
        std::istringstream row(line);
        std::string prefix, marker, name;
        if (!(row >> prefix >> marker) || marker != "(hex)" || prefix.size() != 8 || prefix[2] != '-' || prefix[5] != '-') return true;
        prefix[2] = prefix[5] = ':';
        const auto key = manufacturer_prefix(prefix + ":00:00:01");
        std::getline(row >> std::ws, name);
        if (!name.empty() && name.back() == '\r') name.pop_back();
        bool valid = !name.empty() && name.size() <= 160;
        for (unsigned char ch : name) if (ch < 32 || ch == 127) valid = false;
        if (!key || !valid) return true;
        if (next.size() >= 100000 && !next.contains(*key)) return false;
        auto [it, inserted] = next.emplace(*key, name);
        if (!inserted && it->second != name) it->second.clear(); // ambiguous assignment: no guess
        return true;
    };
    // Bound both individual lines and the full registry even for a malformed file.
    for (char c; input.get(c);) {
        if (++bytes > 32u * 1024u * 1024u) return false;
        if (c != '\n') {
            if (line.size() >= 2048) return false;
            line.push_back(c);
            continue;
        }
        if (!read_record()) return false;
        line.clear();
    }
    if (input.bad() || !input.eof() || (!line.empty() && !read_record()) || next.empty()) return false;
    entries_.swap(next);
    return true;
}
std::string Manufacturers::lookup(std::string_view mac) const {
    const auto key = manufacturer_prefix(mac);
    if (!key) return {};
    const auto found = entries_.find(*key);
    return found == entries_.end() ? std::string{} : found->second;
}
RefreshMark refresh_mark(bool refresh, bool existed, bool local, bool tcp, bool cache, bool previously_tcp) {
    if (local) return RefreshMark::normal;
    if (!tcp && !cache) return RefreshMark::missing;
    if (!refresh) return RefreshMark::normal;
    if (!existed) return RefreshMark::added;
    if (!tcp && (!cache || previously_tcp)) return RefreshMark::missing;
    return RefreshMark::normal;
}
std::string_view port_hint(std::uint16_t port) {
    switch (port) {
    case 22: return "SSH"; case 53: return "DNS (TCP)"; case 80: return "HTTP";
    case 139: return "NetBIOS session"; case 443: return "HTTPS"; case 445: return "SMB";
    case 554: return "RTSP"; case 631: return "IPP printing"; case 3389: return "Remote desktop";
    case 8080: return "Alternate HTTP"; case 9100: return "Raw printing";
    default: return {};
    }
}
}
