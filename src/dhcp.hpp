// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery_core.hpp"
namespace ks::dhcp {
inline constexpr std::size_t max_bytes = 256 * 1024;
struct Lease {
    std::uint64_t expiry{}; // Unix seconds; zero is a server claim of no expiry
    std::string mac, hostname;
    bool operator==(const Lease&) const = default;
    bool active(std::uint64_t now) const { return expiry == 0 || expiry > now; }
};
struct Snapshot {
    std::map<Ip, Lease> leases;
    std::size_t ignored{};
};
// dnsmasq IPv4 lease export: expiry MAC IP hostname client-id; atomic rejection.
std::optional<Snapshot> parse(std::string_view bytes, const Scope& scope, std::uint64_t now);
const Lease* match(const Snapshot& snapshot, Ip ip, std::string_view mac, std::uint64_t now);
}
