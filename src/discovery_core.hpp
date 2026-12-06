// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <map>
#include <istream>
#include <string>
#include <string_view>
#include <vector>

namespace ks {
using Ip = std::uint32_t;
std::optional<Ip> parse_ipv4(std::string_view text);
std::string ipv4(Ip address);
struct Scope {
    Ip local{};
    Ip network{};
    Ip broadcast{};
    unsigned prefix{};
    static std::optional<Scope> create(Ip local, unsigned prefix);
    bool contains(Ip address) const;
    bool operator==(const Scope&) const = default;
};
struct Target { Ip address; std::uint16_t port; };
inline constexpr std::array<std::uint16_t, 11> ports{22, 80, 443, 445, 631, 9100, 53, 139, 554, 3389, 8080};
std::vector<Target> plan(const Scope& scope);
enum class Outcome { unknown, open, refused };
enum class RefreshMark { normal, added, missing };
RefreshMark refresh_mark(bool refresh, bool existed, bool local, bool tcp, bool cache, bool previously_tcp);
std::optional<std::string> normalize_mac(std::string_view text);
std::optional<std::uint32_t> manufacturer_prefix(std::string_view mac);
// Offline IEEE MA-L text registry. Bounded input; no network requests.
class Manufacturers {
public:
    bool load(std::istream& input);
    std::string lookup(std::string_view mac) const;
    std::size_t size() const { return entries_.size(); }
private:
    std::map<std::uint32_t, std::string> entries_;
};
std::string_view port_hint(std::uint16_t port);
// Read-only selected-interface default route hint. Ambiguous equal-cost routes are unknown.
std::optional<Ip> linux_default_gateway(std::istream& input, std::string_view interface, const Scope& scope);
enum class DeviceKind { unknown, local, gateway, computer, printer, media, mobile, storage, server, single_board };
DeviceKind device_kind(bool local, bool gateway, std::string_view hostname,
                       const std::map<std::uint16_t, Outcome>& observed_ports);
std::string_view device_kind_name(DeviceKind kind);
struct Neighbor { Ip address; std::string mac; };
std::optional<Neighbor> parse_linux_neighbor(std::string_view line, std::string_view interface, const Scope& scope);
}
