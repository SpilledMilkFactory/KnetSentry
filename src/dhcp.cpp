// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "dhcp.hpp"
#include "identity_core.hpp"
#include <algorithm>
#include <charconv>
namespace ks::dhcp {
std::optional<Snapshot> parse(std::string_view bytes, const Scope& scope, std::uint64_t now) {
    if (bytes.size() > max_bytes || Scope::create(scope.local, scope.prefix) != scope || now == 0) return {};
    Snapshot result;
    std::size_t lines = 0;
    while (!bytes.empty()) {
        const auto end = bytes.find('\n');
        auto line = bytes.substr(0, end);
        bytes.remove_prefix(end == bytes.npos ? bytes.size() : end + 1);
        if (++lines > 4096 || line.size() > 1024) return {};
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (!std::all_of(line.begin(), line.end(), [](char c) { return c == '\t' || (c >= 32 && c <= 126); })) return {};
        std::array<std::string_view, 5> fields{};
        std::size_t count = 0;
        while (!line.empty()) {
            const auto start = line.find_first_not_of(" \t");
            if (start == line.npos) break;
            line.remove_prefix(start);
            const auto stop = line.find_first_of(" \t");
            if (count == fields.size()) return {};
            fields[count++] = line.substr(0, stop);
            line.remove_prefix(stop == line.npos ? line.size() : stop);
        }
        if (count == 0) continue;
        if (count != fields.size()) return {};
        std::uint64_t expiry{};
        const auto [end_time, ec] = std::from_chars(fields[0].data(), fields[0].data() + fields[0].size(), expiry);
        const auto mac = normalize_mac(fields[1]);
        const auto ip = parse_ipv4(fields[2]);
        if (ec != std::errc{} || end_time != fields[0].data() + fields[0].size() || expiry > 253402300799ULL || !mac || !ip ||
            (fields[3] != "*" && !identity::valid_hostname(fields[3]))) return {};
        // Never retain client identifiers. Expired/out-of-scope claims are not evidence here.
        if (!scope.contains(*ip) || (expiry != 0 && expiry <= now)) { ++result.ignored; continue; }
        Lease lease{expiry, *mac, fields[3] == "*" ? std::string{} : std::string(fields[3])};
        const auto [it, inserted] = result.leases.emplace(*ip, lease);
        if (!inserted && it->second != lease) return {}; // ambiguous active claim; retain prior snapshot in caller
    }
    return result;
}
const Lease* match(const Snapshot& snapshot, Ip ip, std::string_view mac, std::uint64_t now) {
    const auto normalized = normalize_mac(mac);
    const auto it = snapshot.leases.find(ip);
    return normalized && it != snapshot.leases.end() && it->second.mac == *normalized && it->second.active(now) ? &it->second : nullptr;
}
}
