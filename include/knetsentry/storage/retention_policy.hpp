// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace knetsentry::storage {
// Explicit same-user operator policy. Zero days disables that trigger. The
// pressure floor is an independent opt-in; pressure alone never permits expiry.
struct OperationalRetentionPolicy {
    std::uint64_t revision{}, raw_days{}, index_days{}, raw_pressure_days{}, index_pressure_days{}, free_percent{};
    bool operator==(const OperationalRetentionPolicy&) const = default;
    [[nodiscard]] bool enabled() const noexcept {
        return raw_days != 0 || index_days != 0 || raw_pressure_days != 0 || index_pressure_days != 0;
    }
};
inline constexpr std::uint64_t retention_day_ms = 86400000;
inline constexpr std::uint64_t retention_max_days = 36500;
inline bool valid_retention_policy(const OperationalRetentionPolicy& p) noexcept {
    return (!p.enabled() || p.revision != 0) && p.raw_days <= retention_max_days && p.index_days <= retention_max_days &&
        p.raw_pressure_days <= retention_max_days && p.index_pressure_days <= retention_max_days && p.free_percent <= 99 &&
        ((p.raw_pressure_days == 0 && p.index_pressure_days == 0) == (p.free_percent == 0)) &&
        (p.raw_days == 0 || p.raw_pressure_days == 0 || p.raw_pressure_days <= p.raw_days) &&
        (p.index_days == 0 || p.index_pressure_days == 0 || p.index_pressure_days <= p.index_days);
}
inline std::string encode_retention_policy(const OperationalRetentionPolicy& p) {
    if (!valid_retention_policy(p)) return {};
    return std::to_string(p.revision) + ':' + std::to_string(p.raw_days) + ':' + std::to_string(p.index_days) + ':' +
        std::to_string(p.raw_pressure_days) + ':' + std::to_string(p.index_pressure_days) + ':' + std::to_string(p.free_percent);
}
inline std::optional<OperationalRetentionPolicy> decode_retention_policy(std::string_view text) noexcept {
    if (text.size() > 64) return {};
    std::array<std::uint64_t, 6> fields{};
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto end = text.find(':');
        if ((end == text.npos) != (i + 1 == fields.size())) return {};
        const auto field = text.substr(0, end);
        if (field.empty() || (field.size() > 1 && field.front() == '0')) return {};
        const auto parsed = std::from_chars(field.data(), field.data() + field.size(), fields[i]);
        if (parsed.ec != std::errc{} || parsed.ptr != field.data() + field.size()) return {};
        if (end != text.npos) text.remove_prefix(end + 1);
    }
    const OperationalRetentionPolicy p{fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]};
    if (!valid_retention_policy(p)) return {};
    return p;
}
} // namespace knetsentry::storage
