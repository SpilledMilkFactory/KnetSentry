// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/core/live_lan.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <bit>
#include <charconv>
#include <fstream>
#include <ifaddrs.h>
#include <memory>
#include <net/if.h>
#include <net/if_arp.h>
#include <linux/if_packet.h>
#include <sstream>

namespace knetsentry::core::live_lan {
namespace {
constexpr std::size_t max_bytes = 1024U * 1024U;
constexpr std::size_t max_neighbors = 128;
constexpr std::size_t max_bindings = 64;
constexpr std::size_t max_rows = 4096;

bool private_segment(std::uint32_t network, std::uint32_t mask) noexcept {
    return ((mask & 0xff000000U) == 0xff000000U && (network & 0xff000000U) == 0x0a000000U) ||
           ((mask & 0xfff00000U) == 0xfff00000U && (network & 0xfff00000U) == 0xac100000U) ||
           ((mask & 0xffff0000U) == 0xffff0000U && (network & 0xffff0000U) == 0xc0a80000U);
}
bool peer_in_scope(std::uint32_t ip, const Binding& binding) noexcept {
    const auto network = binding.address & binding.mask;
    return (ip & binding.mask) == network && ip != network &&
           ip != (network | ~binding.mask) && ip != binding.address;
}
std::optional<std::uint32_t> numeric_address(const std::string& text) {
    in_addr address{};
    if (::inet_pton(AF_INET, text.c_str(), &address) != 1) { return std::nullopt; }
    return ntohl(address.s_addr);
}
template<class Integer>
bool number(std::string_view text, Integer& value, int base = 10) {
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value, base);
    return result.ec == std::errc{} && result.ptr == text.data() + text.size();
}
std::optional<std::string> bounded_read(const char* path) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) { return std::nullopt; }
    std::string text(max_bytes + 1, '\0');
    stream.read(text.data(), static_cast<std::streamsize>(text.size()));
    const auto count = stream.gcount();
    if (stream.bad() || !stream.eof() || count < 0 ||
        static_cast<std::size_t>(count) > max_bytes) { return std::nullopt; }
    text.resize(static_cast<std::size_t>(count));
    return text;
}
bool complete_text(std::string_view text) {
    return !text.empty() && text.size() <= max_bytes && text.back() == '\n' &&
           text.find('\0') == std::string_view::npos;
}
bool current(const Binding& binding) {
    const auto values = candidates();
    return std::ranges::count(values, binding) == 1;
}
// /proc/net/tcp renders the native-endian IPv4 word as eight hex digits.
std::optional<std::uint32_t> tcp_address(std::string_view endpoint) {
    std::uint32_t address{};
    unsigned int port{};
    if (endpoint.size() != 13 || endpoint[8] != ':' ||
        !number(endpoint.substr(0, 8), address, 16) ||
        !number(endpoint.substr(9), port, 16) || port == 0 || port > 65535U) {
        return std::nullopt;
    }
    return ntohl(address);
}
} // namespace

unsigned int prefix_length(std::uint32_t mask) noexcept {
    return static_cast<unsigned int>(std::popcount(mask));
}
bool valid(const Binding& binding) noexcept {
    const auto prefix = prefix_length(binding.mask);
    if (binding.index == 0 || binding.interface.empty() || binding.interface.size() >= IFNAMSIZ ||
        prefix < 8 || prefix > 30 || binding.mask != (0xffffffffU << (32U - prefix))) { return false; }
    for (const auto character : binding.interface) {
        if (!((character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
              (character >= '0' && character <= '9') || character == '_' || character == '-' || character == '.')) {
            return false;
        }
    }
    const auto network = binding.address & binding.mask;
    return private_segment(network, binding.mask) && binding.address != network &&
           binding.address != (network | ~binding.mask);
}
std::string address_text(std::uint32_t address) {
    const in_addr value{htonl(address)};
    char text[INET_ADDRSTRLEN]{};
    return ::inet_ntop(AF_INET, &value, text, sizeof(text)) != nullptr ? std::string(text) : std::string{};
}
std::vector<Binding> candidates() {
    ifaddrs* raw = nullptr;
    if (::getifaddrs(&raw) != 0 || raw == nullptr) { return {}; }
    const std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> entries(raw, &::freeifaddrs);
    std::vector<Binding> result;
    std::size_t rows = 0;
    for (auto* entry = entries.get(); entry != nullptr; entry = entry->ifa_next) {
        if (++rows > max_rows) { return {}; }
        if (entry->ifa_addr == nullptr || entry->ifa_netmask == nullptr || entry->ifa_name == nullptr ||
            entry->ifa_addr->sa_family != AF_INET || entry->ifa_netmask->sa_family != AF_INET ||
            (entry->ifa_flags & IFF_UP) == 0 || (entry->ifa_flags & IFF_RUNNING) == 0 ||
            (entry->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT)) != 0) { continue; }
        const auto* address = reinterpret_cast<const sockaddr_in*>(entry->ifa_addr);
        const auto* mask = reinterpret_cast<const sockaddr_in*>(entry->ifa_netmask);
        Binding binding{entry->ifa_name, ::if_nametoindex(entry->ifa_name),
                        ntohl(address->sin_addr.s_addr), ntohl(mask->sin_addr.s_addr)};
        if (!valid(binding)) { continue; }
        if (result.size() >= max_bindings || std::ranges::find(result, binding) != result.end()) { return {}; }
        result.push_back(std::move(binding));
    }
    return result;
}
bool observation_current(const Binding& binding, bool addressless) {
    if (!valid(binding)) return false;
    if (!addressless) return current(binding);
    if (binding.index > static_cast<unsigned>(INT32_MAX) || ::if_nametoindex(binding.interface.c_str()) != binding.index)
        return false;
    ifaddrs* raw = nullptr;
    if (::getifaddrs(&raw) != 0 || raw == nullptr) return false;
    const std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> entries(raw, &::freeifaddrs);
    std::size_t rows{};
    bool found = false;
    for (auto* entry = entries.get(); entry != nullptr; entry = entry->ifa_next) {
        if (++rows > max_rows) return false;
        if (entry->ifa_name == nullptr || binding.interface != entry->ifa_name || entry->ifa_addr == nullptr) continue;
        if (entry->ifa_addr->sa_family == AF_INET || entry->ifa_addr->sa_family == AF_INET6) return false;
        if (entry->ifa_addr->sa_family != AF_PACKET) continue;
        const auto* link = reinterpret_cast<const sockaddr_ll*>(entry->ifa_addr);
        if (found || link->sll_ifindex != static_cast<int>(binding.index) || link->sll_hatype != ARPHRD_ETHER ||
            (entry->ifa_flags & (IFF_UP | IFF_RUNNING)) != (IFF_UP | IFF_RUNNING) ||
            (entry->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT)) != 0) return false;
        found = true;
    }
    return found && ::if_nametoindex(binding.interface.c_str()) == binding.index;
}
namespace {
IPv6Address ipv6_words(const in6_addr& address) noexcept {
    IPv6Address words{};
    for (std::size_t i = 0; i < words.size(); ++i)
        for (std::size_t j = 0; j < 4; ++j) words.at(i) = (words.at(i) << 8U) | address.s6_addr[i * 4 + j];
    return words;
}
}
bool ipv6_unicast(const IPv6Address& address) noexcept {
    const auto first = address[0];
    // Exclude multicast, mapped/compatible, unspecified, loopback and
    // transition address ranges. Global, unique-local and link-local only.
    return (((first & 0xe0000000U) == 0x20000000U) || ((first & 0xfe000000U) == 0xfc000000U) ||
        ((first & 0xffc00000U) == 0xfe800000U)) && (first & 0xffff0000U) != 0x20020000U && first != 0x20010000U;
}
std::optional<IPv6Prefix> parse_ipv6_prefix(std::string_view text) noexcept {
    const auto slash = text.find('/');
    if (slash == text.npos || slash == 0 || slash >= INET6_ADDRSTRLEN || text.find('\0') != text.npos) return std::nullopt;
    unsigned bits{};
    const auto suffix = text.substr(slash + 1);
    if (suffix.empty() || suffix.front() == '0' || !number(suffix, bits) || bits < 16 || bits > 128) return std::nullopt;
    std::array<char, INET6_ADDRSTRLEN> value{};
    std::copy_n(text.begin(), slash, value.begin());
    in6_addr address{};
    if (::inet_pton(AF_INET6, value.data(), &address) != 1) return std::nullopt;
    // Single canonical spelling to avoid authority/receipt aliases.
    std::array<char, INET6_ADDRSTRLEN> canonical{};
    if (::inet_ntop(AF_INET6, &address, canonical.data(), canonical.size()) == nullptr ||
        std::string_view(canonical.data()) != text.substr(0, slash)) return std::nullopt;
    IPv6Prefix result{ipv6_words(address), {}};
    if (!ipv6_unicast(result.network)) return std::nullopt;
    for (std::size_t i = 0; i < result.mask.size(); ++i) {
        const unsigned remaining = bits > i * 32U ? bits - static_cast<unsigned>(i * 32U) : 0U;
        result.mask.at(i) = remaining >= 32 ? UINT32_MAX : (remaining == 0 ? 0 : UINT32_MAX << (32U - remaining));
        if ((result.network.at(i) & result.mask.at(i)) != result.network.at(i)) return std::nullopt;
    }
    // Broad 2001::/16 includes Teredo 2001:0000::/32; refuse it.
    if (result.network.at(0) == 0x20010000U) return std::nullopt;
    return result;
}
bool ipv6_contains(const IPv6Prefix& prefix, const IPv6Address& address) noexcept {
    for (std::size_t i = 0; i < address.size(); ++i)
        if ((address.at(i) & prefix.mask.at(i)) != prefix.network.at(i)) return false;
    return true;
}
std::string ipv6_text(const IPv6Address& address) {
    in6_addr value{};
    for (std::size_t i = 0; i < address.size(); ++i) for (std::size_t j = 0; j < 4; ++j)
        value.s6_addr[i * 4 + j] = static_cast<unsigned char>(address.at(i) >> (24U - static_cast<unsigned>(j * 8U)));
    char text[INET6_ADDRSTRLEN]{};
    return ::inet_ntop(AF_INET6, &value, text, sizeof(text)) != nullptr ? std::string(text) : std::string{};
}
std::optional<IPv6Address> parse_ipv6_address(std::string_view text) noexcept {
    if (text.empty() || text.size() >= INET6_ADDRSTRLEN || text.find('\0') != text.npos) return std::nullopt;
    std::array<char, INET6_ADDRSTRLEN> value{}, canonical{};
    std::copy(text.begin(), text.end(), value.begin());
    in6_addr address{};
    if (::inet_pton(AF_INET6, value.data(), &address) != 1 ||
        !::inet_ntop(AF_INET6, &address, canonical.data(), canonical.size()) || text != canonical.data()) return std::nullopt;
    const auto words = ipv6_words(address);
    return ipv6_unicast(words) ? std::optional{words} : std::nullopt;
}
bool ipv6_discovery_current(const Binding& binding, std::string_view text, const IPv6Address& source) {
    const auto prefix = parse_ipv6_prefix(text);
    if (!prefix || !ipv6_unicast(source) || !ipv6_contains(*prefix, source) || source == prefix->network ||
        !observation_current(binding, false)) return false;
    ifaddrs* raw = nullptr;
    if (::getifaddrs(&raw) != 0 || !raw) return false;
    const std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> entries(raw, &::freeifaddrs);
    std::size_t rows{}, matches{};
    for (auto* entry = entries.get(); entry; entry = entry->ifa_next) {
        if (++rows > max_rows) return false;
        if (!entry->ifa_name || binding.interface != entry->ifa_name || !entry->ifa_addr || !entry->ifa_netmask ||
            entry->ifa_addr->sa_family != AF_INET6 || entry->ifa_netmask->sa_family != AF_INET6 ||
            (entry->ifa_flags & (IFF_UP | IFF_RUNNING)) != (IFF_UP | IFF_RUNNING)) continue;
        const auto ip = ipv6_words(reinterpret_cast<const sockaddr_in6*>(entry->ifa_addr)->sin6_addr);
        const auto mask = ipv6_words(reinterpret_cast<const sockaddr_in6*>(entry->ifa_netmask)->sin6_addr);
        if (ip == source && mask == prefix->mask) ++matches;
    }
    return matches == 1 && ::if_nametoindex(binding.interface.c_str()) == binding.index;
}
bool ipv6_observation_current(const Binding& binding, bool addressless, std::string_view text) {
    if (text.empty()) return observation_current(binding, addressless);
    const auto prefix = parse_ipv6_prefix(text);
    if (!prefix || !observation_current(binding, addressless)) return false;
    if (addressless) return true;
    ifaddrs* raw = nullptr;
    if (::getifaddrs(&raw) != 0 || raw == nullptr) return false;
    const std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> entries(raw, &::freeifaddrs);
    std::size_t rows{};
    bool found = false;
    for (auto* entry = entries.get(); entry != nullptr; entry = entry->ifa_next) {
        if (++rows > max_rows) return false;
        if (!entry->ifa_name || binding.interface != entry->ifa_name || !entry->ifa_addr || !entry->ifa_netmask ||
            entry->ifa_addr->sa_family != AF_INET6 || entry->ifa_netmask->sa_family != AF_INET6) continue;
        const auto ip = ipv6_words(reinterpret_cast<const sockaddr_in6*>(entry->ifa_addr)->sin6_addr);
        const auto mask = ipv6_words(reinterpret_cast<const sockaddr_in6*>(entry->ifa_netmask)->sin6_addr);
        if (mask == prefix->mask && ipv6_unicast(ip) && ipv6_contains(*prefix, ip)) found = true;
    }
    return found && ::if_nametoindex(binding.interface.c_str()) == binding.index;
}
std::optional<Counters> parse_counters(std::string_view text, const Binding& binding) {
    if (!valid(binding) || !complete_text(text)) { return std::nullopt; }
    std::istringstream stream{std::string(text)};
    std::string line;
    if (!std::getline(stream, line) || line.find("Receive") == std::string::npos ||
        !std::getline(stream, line) || line.find("bytes") == std::string::npos) { return std::nullopt; }
    std::optional<Counters> result;
    std::size_t rows = 0;
    while (std::getline(stream, line)) {
        if (++rows > max_rows) { return std::nullopt; }
        const auto colon = line.find(':');
        if (colon == std::string::npos) { return std::nullopt; }
        const auto first = line.find_first_not_of(" \t");
        if (first == std::string::npos || first >= colon) { return std::nullopt; }
        const auto last = line.find_last_not_of(" \t", colon - 1);
        if (line.substr(first, last - first + 1) != binding.interface) { continue; }
        if (result) { return std::nullopt; }
        std::istringstream fields(line.substr(colon + 1));
        std::uint64_t values[16]{};
        std::string token;
        for (auto& value : values) {
            if (!(fields >> token) || !number(token, value)) { return std::nullopt; }
        }
        if (fields >> token) { return std::nullopt; }
        result = Counters{values[0], values[8]};
    }
    return result;
}
std::optional<std::vector<std::uint32_t>> parse_neighbors(std::string_view text, const Binding& binding) {
    if (!valid(binding) || !complete_text(text)) { return std::nullopt; }
    std::istringstream stream{std::string(text)};
    std::string line;
    if (!std::getline(stream, line) || !line.starts_with("IP address") ||
        line.find("Device") == std::string::npos) { return std::nullopt; }
    std::vector<std::uint32_t> result;
    std::size_t rows = 0;
    while (std::getline(stream, line)) {
        if (++rows > max_rows) { return std::nullopt; }
        std::istringstream fields(line);
        std::string ip, type, flags, hardware, mask, device, extra;
        if (!(fields >> ip >> type >> flags >> hardware >> mask >> device) || fields >> extra) { return std::nullopt; }
        if (device != binding.interface) { continue; }
        const auto address = numeric_address(ip);
        if (!address) { return std::nullopt; }
        if (type != "0x1" || (flags != "0x2" && flags != "0x6") || !peer_in_scope(*address, binding)) { continue; }
        if (std::ranges::find(result, *address) != result.end()) { continue; }
        if (result.size() >= max_neighbors) { return std::nullopt; }
        result.push_back(*address);
    }
    std::ranges::sort(result);
    return result;
}
std::optional<std::size_t> parse_tcp(std::string_view text, const Binding& binding) {
    if (!valid(binding) || !complete_text(text)) { return std::nullopt; }
    std::istringstream stream{std::string(text)};
    std::string line;
    if (!std::getline(stream, line) || line.find("local_address") == std::string::npos ||
        line.find("rem_address") == std::string::npos) { return std::nullopt; }
    std::size_t rows = 0, count = 0;
    while (std::getline(stream, line)) {
        if (++rows > max_rows) { return std::nullopt; }
        std::istringstream fields(line);
        std::string slot, local, remote, state;
        if (!(fields >> slot >> local >> remote >> state)) { return std::nullopt; }
        if (state != "01") { continue; } // established only; never inspect process/user fields
        const auto source = tcp_address(local);
        const auto peer = tcp_address(remote);
        if (!source || !peer) { return std::nullopt; }
        if (*source == binding.address && peer_in_scope(*peer, binding)) { ++count; }
    }
    return count;
}
std::optional<RelationshipSnapshot> relationships(const Binding& binding,
    const Snapshot& snapshot, bool approved) {
    if (!approved || !valid(binding) || snapshot.neighbors.size() > max_neighbors ||
        snapshot.local_tcp_connections > max_rows || !std::ranges::is_sorted(snapshot.neighbors) ||
        std::adjacent_find(snapshot.neighbors.begin(), snapshot.neighbors.end()) != snapshot.neighbors.end() ||
        !std::ranges::all_of(snapshot.neighbors, [&](std::uint32_t address) { return peer_in_scope(address, binding); })) {
        return std::nullopt;
    }
    return RelationshipSnapshot{binding.address & binding.mask, prefix_length(binding.mask),
        snapshot.neighbors, snapshot.local_tcp_connections};
}
std::optional<Snapshot> sample(const Binding& binding, bool approved) {
    if (!approved || !valid(binding) || !current(binding)) { return std::nullopt; }
    const auto counters_text = bounded_read("/proc/net/dev");
    const auto neighbor_text = bounded_read("/proc/net/arp");
    const auto tcp_text = bounded_read("/proc/net/tcp");
    if (!counters_text || !neighbor_text || !tcp_text) { return std::nullopt; }
    const auto counters = parse_counters(*counters_text, binding);
    auto neighbors = parse_neighbors(*neighbor_text, binding);
    const auto tcp = parse_tcp(*tcp_text, binding);
    if (!counters || !neighbors || !tcp || !current(binding)) { return std::nullopt; }
    return Snapshot{*counters, std::move(*neighbors), *tcp};
}
} // namespace knetsentry::core::live_lan
