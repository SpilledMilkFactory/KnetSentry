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
// M9.2: optional observation hints, not durable identity keys. Empty fields
// mean not reported; address is a bounded numeric literal, never resolved.
struct Observation {
    std::array<char, 64> hostname{};
    std::array<char, 16> interface{};
    std::string_view address{};
};
enum class Confidence { None, AuthenticatedIdentity };
enum class Agreement { NotCompared, NotReported, Matches, Differs };
struct Correlation {
    Status status{Status::Invalid};
    Confidence confidence{Confidence::None};
    std::optional<enrollment::EndpointId> id{};
    bool inventory_available{};
    Agreement hostname{Agreement::NotCompared}, interface{Agreement::NotCompared};
};
// Passive or unauthenticated observations never identify an enrolled asset.
[[nodiscard]] Correlation correlate(const Observation& observation) noexcept;
// Trusted adapter only: the observation must come from this very session's
// current decoded report, not from another source or historical observation.
// Current enrollment and inventory are read under one lock. No writes, no
// cached grants, no address-to-identity map and no monitoring authorization.
[[nodiscard]] Correlation correlate(int registry_directory, const enrollment::EndpointId& id,
    tls::Session& session, const Observation& observation) noexcept;
} // namespace knetsentry::assets
