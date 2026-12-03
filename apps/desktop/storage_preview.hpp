// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <string>
#include <string_view>
#include <vector>
#include <cstdint>
#include <optional>

namespace knetsentry::desktop::storage_preview {
struct Mount {
    std::uint64_t id{}, parent_id{};
    std::string path, filesystem, source{}, options{}, super_options{};
    bool operator==(const Mount&) const = default;
};
// Desktop-visible metadata only; never an M6.10 LocationApproval.
[[nodiscard]] bool valid_path(std::string_view path, bool allow_root = false);
[[nodiscard]] bool independent(std::string_view raw, std::string_view index);
[[nodiscard]] std::vector<Mount> parse_mounts(std::string_view data);
[[nodiscard]] bool supported(std::string_view filesystem);
[[nodiscard]] bool matches_filesystem(std::string_view name, long type);
[[nodiscard]] bool direct_writer_candidate(std::string_view name, long type, bool private_owner, bool block_source);
[[nodiscard]] Mount select_mount(const std::vector<Mount>& mounts, const std::string& path, bool network_metadata = false);
[[nodiscard]] std::vector<std::string> locations();
[[nodiscard]] std::vector<std::string> children(const std::string& path);
struct Preview {
    std::uint64_t total{}, available{};
    bool writable{}, private_owner{}, free_inode{};
    std::string filesystem;
};
// Read-only capacity response; independent of persistent selection validity.
struct Capacity {
    std::uint64_t total{}, available{};
};
enum class CapacityPressure { Normal, Low, Critical, Full };
[[nodiscard]] std::optional<Capacity> parse_capacity(std::string_view response);
[[nodiscard]] CapacityPressure capacity_pressure(const Capacity& capacity);
[[nodiscard]] Preview inspect(const std::string& path);
int worker(int argc, char* argv[]);
} // namespace knetsentry::desktop::storage_preview
