// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <linux/magic.h>
#include <string_view>

namespace knetsentry::storage {
// Common production filesystem-class policy, not a mount approval. The split
// store retains its independent descriptor, ownership and durability checks.
[[nodiscard]] constexpr bool allowed_storage_filesystem(long type) noexcept {
    return type == EXT4_SUPER_MAGIC || type == XFS_SUPER_MAGIC ||
        type == BTRFS_SUPER_MAGIC || type == F2FS_SUPER_MAGIC;
}
[[nodiscard]] constexpr bool allowed_storage_filesystem(std::string_view name) noexcept {
    return name == "ext4" || name == "xfs" || name == "btrfs" || name == "f2fs";
}
} // namespace knetsentry::storage
