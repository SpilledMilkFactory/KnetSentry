// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery_core.hpp"
#include <algorithm>
#include <charconv>
#include <compare>
#include <variant>

namespace ks {
using Ip6 = std::array<std::uint8_t, 16>;
// Preserve existing 32-bit IPv4 identities; IPv6 is never folded into IPv4.
struct Address {
    std::variant<Ip, Ip6> value{Ip{0}};
    Address() = default;
    Address(Ip ip) : value(ip) {}
    Address(Ip6 ip) : value(ip) {}
    auto operator<=>(const Address&) const = default;
    bool operator==(const Address&) const = default;
    explicit operator bool() const { return value != std::variant<Ip,Ip6>{Ip{0}}; }
};
inline std::string ipv6(const Ip6& address) {
    constexpr char hex[] = "0123456789abcdef";
    std::string result; result.reserve(39);
    for (std::size_t i = 0; i < address.size(); ++i) {
        if (i && i % 2 == 0) result += ':';
        result += hex[address[i] >> 4]; result += hex[address[i] & 15];
    }
    return result;
}
inline std::string address_text(const Address& address) {
    if (const auto* v4 = std::get_if<Ip>(&address.value)) return ipv4(*v4);
    return ipv6(std::get<Ip6>(address.value));
}
inline std::optional<Ip6> parse_ipv6(std::string_view text) {
    if (text.empty() || text.size() > 39) return {};
    const auto gap = text.find("::");
    std::vector<unsigned> left, right;
    const auto words = [](std::string_view part, std::vector<unsigned>& out) {
        if (part.empty()) return true;
        for (;;) {
            const auto pos = part.find(':'); const auto word = part.substr(0, pos);
            unsigned value{};
            if (word.empty() || word.size() > 4 || out.size() >= 8) return false;
            const auto parsed = std::from_chars(word.data(), word.data()+word.size(), value, 16);
            if (parsed.ec != std::errc{} || parsed.ptr != word.data()+word.size()) return false;
            out.push_back(value);
            if (pos == std::string_view::npos) return true;
            part.remove_prefix(pos+1);
        }
    };
    if (gap == std::string_view::npos) { if (!words(text,left) || left.size()!=8) return {}; }
    else if (!words(text.substr(0,gap),left) || !words(text.substr(gap+2),right) || left.size()+right.size()>=8) return {};
    Ip6 result{};
    // Emit exactly eight words. The write bound is independent of input lengths;
    // the validated left/right counts select values, never destination offsets.
    constexpr std::size_t word_count=Ip6{}.size()/2;
    for (std::size_t i=0;i<word_count;++i) {
        unsigned value{};
        if (i<left.size()) value=left[i];
        else if (word_count-i<=right.size()) value=right[right.size()-(word_count-i)];
        result[2*i]=static_cast<std::uint8_t>(value>>8);
        result[2*i+1]=static_cast<std::uint8_t>(value);
    }
    return result;
}
inline std::optional<Address> parse_address(std::string_view text) {
    if (auto ip = parse_ipv4(text)) return Address{*ip};
    if (auto ip = parse_ipv6(text)) return Address{*ip};
    return {};
}
// Supported routable IPv6 unicast classes: global and unique-local. No NDP,
// multicast, link-local, IPv4-mapped, unspecified or loopback attribution.
inline bool unicast6(const Ip6& ip) { return (ip[0]&0xe0)==0x20 || (ip[0]&0xfe)==0xfc; }
struct Scope6 {
    Ip6 local{};
    unsigned prefix{};
    bool valid() const { return unicast6(local) && prefix>=48 && prefix<=128; }
    Ip6 network() const {
        auto ip=local;
        for (unsigned i=0;i<128;++i) if (i>=prefix) ip[i/8]&=static_cast<std::uint8_t>(~(0x80u>>(i%8)));
        return ip;
    }
    bool contains(const Ip6& ip) const {
        if (!valid() || !unicast6(ip)) return false;
        for (unsigned i=0;i<prefix;++i) if ((local[i/8]^ip[i/8])&(0x80u>>(i%8))) return false;
        return true;
    }
    auto operator<=>(const Scope6&) const = default;
};
inline constexpr std::size_t max_ipv6_scopes=16;
inline bool valid_scopes6(const std::vector<Scope6>& scopes) {
    return scopes.size()<=max_ipv6_scopes && std::all_of(scopes.begin(),scopes.end(),[](const auto& s){return s.valid();});
}
inline bool local6(const std::vector<Scope6>& scopes,const Ip6& ip) {
    return std::any_of(scopes.begin(),scopes.end(),[&](const auto& s){return s.contains(ip);});
}
inline bool host6(const std::vector<Scope6>& scopes,const Ip6& ip) {
    return std::any_of(scopes.begin(),scopes.end(),[&](const auto& s){return s.local==ip;});
}
// Text includes the local address (not just the prefix), for self exclusion.
inline std::string scopes6_text(const std::vector<Scope6>& scopes) {
    std::string result;
    for (const auto& s:scopes) { if (!result.empty()) result+=';'; result+=ipv6(s.local)+"/"+std::to_string(s.prefix); }
    return result;
}
inline std::optional<std::vector<Scope6>> parse_scopes6(std::string_view text) {
    std::vector<Scope6> result;
    while (!text.empty()) {
        const auto sep=text.find(';'); const auto item=text.substr(0,sep); const auto slash=item.find('/');
        if (slash==std::string_view::npos || result.size()>=max_ipv6_scopes) return {};
        const auto ip=parse_ipv6(item.substr(0,slash)); unsigned prefix{};
        const auto end=item.data()+item.size(); const auto p=std::from_chars(item.data()+slash+1,end,prefix);
        if (!ip || p.ec!=std::errc{} || p.ptr!=end) return {};
        Scope6 scope{*ip,prefix}; if (!scope.valid()) return {}; result.push_back(scope);
        if (sep==std::string_view::npos) break;
        text.remove_prefix(sep+1); if (text.empty()) return {};
    }
    return result;
}
}
