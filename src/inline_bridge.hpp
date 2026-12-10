// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>

namespace ks {
// Read-only Linux sysfs topology inspection. Root is injectable for offline fixtures.
inline bool bridge_interface_name(std::string_view name) {
    return !name.empty() && name.size() <= 15 && name != "." && name != ".." &&
        std::all_of(name.begin(), name.end(), [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        });
}
inline bool bridge_attribute_is(const std::filesystem::path& path, std::string_view expected) {
    std::ifstream in(path);
    // Kernel attributes are short text. Fail closed on a missing or malformed read.
    std::array<char, 32> buf{};
    in.getline(buf.data(), static_cast<std::streamsize>(buf.size()));
    return !in.fail() && !in.eof() && in.gcount() == static_cast<std::streamsize>(expected.size() + 1) &&
        std::string_view(buf.data(), expected.size()) == expected;
}
inline std::optional<std::array<std::string, 2>> inline_bridge_ports(
        const std::filesystem::path& root, std::string_view bridge) {
    if (!bridge_interface_name(bridge)) return {};
    const auto base = root / std::string(bridge);
    if (!bridge_attribute_is(base / "bridge/vlan_filtering", "0")) return {};
    std::error_code ec;
    std::filesystem::directory_iterator it(base / "brif", ec), end;
    if (ec) return {};
    std::array<std::string, 2> ports;
    std::size_t count = 0;
    for (; it != end; it.increment(ec)) {
        if (ec || count == ports.size()) return {};
        const auto name = it->path().filename().string();
        if (!bridge_interface_name(name) || name == bridge) return {};
        const auto port = root / name;
        if (!std::filesystem::equivalent(port / "master", base, ec) || ec ||
            !bridge_attribute_is(port / "brport/state", "3") ||
            !bridge_attribute_is(port / "carrier", "1") ||
            !bridge_attribute_is(port / "type", "1")) return {};
        ports[count++] = name;
    }
    if (ec || count != ports.size()) return {};
    std::sort(ports.begin(), ports.end());
    return ports;
}
}
