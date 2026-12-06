// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstdint>
#include <optional>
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
inline constexpr std::array<std::uint16_t, 6> ports{22, 80, 443, 445, 631, 9100};
std::vector<Target> plan(const Scope& scope);
enum class Outcome { unknown, open, refused };
struct Neighbor { Ip address; std::string mac; };
std::optional<Neighbor> parse_linux_neighbor(std::string_view line, std::string_view interface, const Scope& scope);
}
