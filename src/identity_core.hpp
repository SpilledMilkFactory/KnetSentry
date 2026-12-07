// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery_core.hpp"
#include <string_view>
namespace ks::identity {
struct Product {
    std::string vendor, name, version;
    std::string part{"a"};
    bool operator==(const Product&) const = default;
};
struct Service {
    std::string protocol, evidence;
    std::optional<Product> product;
};
// Only recognized complete protocol responses are evidence; no port-only product inference.
Service identify(std::uint16_t port, std::string_view bytes);
// Call only after authenticated TLS; never interpret plaintext as HTTPS.
Service identify_https(std::string_view bytes);
bool valid_product(const Product& p);
bool valid_hostname(std::string_view name);
// Selected-device, one-shot DNS-SD browse (fixed types only). Responses are claims.
inline constexpr std::array<std::string_view, 10> browse_types{
    "_ipp._tcp.local", "_ipps._tcp.local", "_printer._tcp.local", "_http._tcp.local",
    "_https._tcp.local", "_ssh._tcp.local", "_smb._tcp.local", "_airplay._tcp.local",
    "_googlecast._tcp.local", "_workstation._tcp.local"};
std::string browse_query(std::string_view type, std::uint16_t id);
std::optional<std::vector<std::string>> browse_reply(std::string_view type, std::uint16_t id, std::string_view bytes);
// Resolve only instances of fixed browse types; no advertised target is contacted.
enum class DetailRecord : std::uint16_t { txt=16, srv=33 };
struct ServiceDetails {
    std::vector<std::string> rows; // safe, bounded printable evidence; not product identity
};
std::string detail_query(std::string_view type, std::string_view instance, DetailRecord record, std::uint16_t id);
std::optional<ServiceDetails> detail_reply(std::string_view type, std::string_view instance, DetailRecord record, std::uint16_t id, std::string_view bytes);
// Operator aliases use network/prefix and both normalized MACs, never an IP-only identity.
std::optional<std::string> alias_key(const Scope& scope,std::string_view interface_mac,std::string_view device_mac);
enum class NameProtocol { mdns, netbios };
std::string name_query(NameProtocol protocol, Ip address, std::uint16_t id);
std::optional<std::string> name_reply(NameProtocol protocol, Ip address, std::uint16_t id, std::string_view bytes);
}
