// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery_core.hpp"
#include <string_view>
namespace ks::identity {
struct Product {
    std::string vendor, name, version;
    bool operator==(const Product&) const = default;
};
struct Service {
    std::string protocol, evidence;
    std::optional<Product> product;
};
// Only recognized complete protocol responses are evidence; no port-only product inference.
Service identify(std::uint16_t port, std::string_view bytes);
bool valid_product(const Product& p);
bool valid_hostname(std::string_view name);
enum class NameProtocol { mdns, netbios };
std::string name_query(NameProtocol protocol, Ip address, std::uint16_t id);
std::optional<std::string> name_reply(NameProtocol protocol, Ip address, std::uint16_t id, std::string_view bytes);
}
