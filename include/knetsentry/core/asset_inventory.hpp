// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/core/enrollment.hpp>
#include <cstdint>
#include <string_view>

namespace knetsentry::assets {
inline constexpr std::size_t max_interfaces = 8;
inline constexpr unsigned char capability_mask = 0x0f;
// Reported capabilities, not authorization or proof of collection.
inline constexpr unsigned char journal = 1, authentication = 2, audit = 4, integrity = 8;
struct Metadata {
    std::array<char, 64> hostname{}, os_name{}, os_version{};
    std::array<std::array<char, 16>, max_interfaces> interfaces{};
    unsigned char capabilities{};
    bool operator==(const Metadata&) const = default;
};
struct Record {
    enrollment::EndpointId id{};
    Metadata metadata{};
    std::uint64_t sequence{}, received_ms{};
    bool operator==(const Record&) const = default;
};
enum class Status { Ok, Missing, Invalid, Denied, Stale, Busy, Unsafe, Corrupt, Io };
struct Result { Status status{Status::Missing}; std::optional<Record> record{}; };
// Trusted manager adapter only: metadata and sequence must come from the SAME
// authenticated session's decoded report. received_ms is manager-assigned.
// Policy names are per-endpoint administrator-approved interface labels, not
// network permission. No sockets, discovery or implicit enrollment here.
[[nodiscard]] Status admit(int registry_directory, const enrollment::EndpointId& id,
    tls::Session& session, const Metadata& metadata, std::uint64_t sequence,
    std::uint64_t received_ms, std::span<const std::string_view> approved_interfaces,
    unsigned char approved_capabilities) noexcept;
// Trusted local caller only. Current enrollment and pin checked under the
// registry lock. No credential fingerprint returned. Missing differs from zero.
[[nodiscard]] Result inspect(int registry_directory, const enrollment::EndpointId& id) noexcept;
} // namespace knetsentry::assets
