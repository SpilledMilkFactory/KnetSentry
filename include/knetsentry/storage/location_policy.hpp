// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <linux/magic.h>
#include <string_view>
#include <cstdint>

namespace knetsentry::storage {
inline constexpr long ntfs3_magic = 0x7366746eL;
// Common production filesystem-class policy, not a mount approval. The split
// store retains its independent descriptor, ownership and durability checks.
[[nodiscard]] constexpr bool allowed_storage_filesystem(long type) noexcept {
    return type == EXT4_SUPER_MAGIC || type == XFS_SUPER_MAGIC ||
        type == BTRFS_SUPER_MAGIC || type == F2FS_SUPER_MAGIC || type == ntfs3_magic;
}
[[nodiscard]] constexpr bool allowed_storage_filesystem(std::string_view name) noexcept {
    return name == "ext4" || name == "xfs" || name == "btrfs" || name == "f2fs" || name == "ntfs3";
}
// Btrfs allocates inodes dynamically and reports an absent fixed inode
// inventory as all zero. This is not evidence of available allocation space;
// the caller must still check byte capacity and actual publication results.
[[nodiscard]] constexpr bool inode_capacity_possible(std::uint64_t type,
    std::uint64_t total, std::uint64_t free, std::uint64_t available) noexcept {
    return available > 0 || (type == static_cast<std::uint64_t>(BTRFS_SUPER_MAGIC) &&
        total == 0 && free == 0 && available == 0);
}
} // namespace knetsentry::storage
