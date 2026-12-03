// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <string_view>
#include <cstddef>
#include <initializer_list>

namespace knetsentry::storage {
// Metadata screening only. Neither a mount name nor these options authenticate
// a server, prove cross-client locking/durability, or authorize evidence writes.
enum class NetworkProfile { NotNetwork, Unsupported, Unsafe, Nfs3, Nfs4, Smb3 };
[[nodiscard]] constexpr bool network_filesystem(std::string_view name) noexcept {
    return name == "nfs" || name == "nfs4" || name == "cifs" || name == "smb3" || name == "smbfs";
}
namespace network_detail {
inline constexpr std::size_t options_limit = 16384;
inline constexpr std::size_t token_limit = 256;
constexpr std::string_view key(std::string_view token) noexcept { return token.substr(0, token.find('=')); }
constexpr bool valid(std::string_view options) noexcept {
    if (options.empty() || options.size() > options_limit || options.back() == ',') return false;
    std::size_t count = 0;
    for (auto remaining = options; !remaining.empty();) {
        const auto comma = remaining.find(',');
        const auto token = remaining.substr(0, comma);
        const auto name = key(token);
        if (++count > token_limit || name.empty() || token.size() > 4096 || token.back() == '=') return false;
        for (const char c : token) if (c <= ' ' || c > '~') return false;
        // Duplicate keys within a single option field are ambiguous. Per-mount
        // and superblock options are separate and may legitimately repeat rw.
        auto earlier = options.substr(0, options.size() - remaining.size());
        while (!earlier.empty()) {
            const auto end = earlier.find(',');
            if (key(earlier.substr(0, end)) == name) return false;
            if (end == earlier.npos) break;
            earlier.remove_prefix(end + 1);
        }
        if (comma == remaining.npos) break;
        remaining.remove_prefix(comma + 1);
    }
    return true;
}
constexpr bool has(std::string_view options, std::string_view wanted) noexcept {
    while (!options.empty()) {
        const auto comma = options.find(',');
        if (options.substr(0, comma) == wanted) return true;
        if (comma == options.npos) break;
        options.remove_prefix(comma + 1);
    }
    return false;
}
constexpr std::string_view value(std::string_view options, std::string_view wanted) noexcept {
    while (!options.empty()) {
        const auto comma = options.find(',');
        const auto token = options.substr(0, comma);
        if (key(token) == wanted && token.size() > wanted.size()) return token.substr(wanted.size() + 1);
        if (comma == options.npos) break;
        options.remove_prefix(comma + 1);
    }
    return {};
}
} // namespace network_detail
[[nodiscard]] constexpr NetworkProfile network_mount_profile(std::string_view name,
    std::string_view mount, std::string_view super) noexcept {
    using namespace network_detail;
    if (!network_filesystem(name)) return NetworkProfile::NotNetwork;
    if (name == "smbfs") return NetworkProfile::Unsupported;
    if (!valid(mount) || !valid(super)) return NetworkProfile::Unsafe;
    const auto present = [&](std::string_view option) { return has(mount, option) || has(super, option); };
    if (!has(mount, "rw") || !has(super, "rw") || present("ro")) return NetworkProfile::Unsafe;
    // The negotiated/effective protocol is reported in superblock options;
    // refuse conflicting values if they also occur in the per-mount field.
    for (const auto option : {std::string_view("vers"), std::string_view("sec"), std::string_view("proto"),
             std::string_view("local_lock"), std::string_view("cache")}) {
        const auto first = value(mount, option);
        if (!first.empty() && first != value(super, option)) return NetworkProfile::Unsafe;
    }
    const auto version = value(super, "vers");
    const auto security = value(super, "sec");
    if (name == "nfs" || name == "nfs4") {
        if (!has(super, "hard") || present("soft") || present("softerr") || present("softreval") ||
            present("nolock") || value(super, "local_lock") != "none" ||
            (value(super, "proto") != "tcp" && value(super, "proto") != "tcp6") ||
            (security != "sys" && security != "krb5i" && security != "krb5p")) return NetworkProfile::Unsafe;
        if (name == "nfs" && version == "3") return NetworkProfile::Nfs3;
        if (name == "nfs4" && (version == "4.1" || version == "4.2")) return NetworkProfile::Nfs4;
        return NetworkProfile::Unsupported;
    }
    if (version != "3.0" && version != "3.02" && version != "3.1.1") return NetworkProfile::Unsupported;
    if ((value(super, "cache") != "strict" && value(super, "cache") != "none") ||
        !has(super, "serverino") || present("noserverino") || present("nobrl") || present("locallease") ||
        present("noperm") || present("nonstrictsync") || present("guest") || present("multiuser") ||
        present("fsc") || !has(super, "seal") ||
        (security != "ntlmssp" && security != "ntlmsspi" && security != "krb5" && security != "krb5i")) return NetworkProfile::Unsafe;
    return NetworkProfile::Smb3;
}
} // namespace knetsentry::storage
