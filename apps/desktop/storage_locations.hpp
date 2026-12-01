// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage_preview.hpp"
#include <knetsentry/desktop/workspace_preferences.hpp>
#include <string>

namespace knetsentry::desktop {
// Personal storage locations, written atomically by the desktop user.
struct StorageLocations {
    std::string raw, index;
    bool operator==(const StorageLocations&) const = default;
};
inline constexpr auto locations_file = "locations.v1";
inline constexpr auto locations_directory = "knetsentry-storage";
inline constexpr std::size_t locations_limit = 8197;
inline bool valid_locations(std::string_view raw, std::string_view index) {
    return (raw.empty() || storage_preview::valid_path(raw)) &&
        (index.empty() || storage_preview::valid_path(index)) &&
        (raw.empty() || index.empty() || storage_preview::independent(raw, index));
}
inline std::optional<StorageLocations> decode_locations(std::string_view bytes) {
    if (!bytes.starts_with("KSP1\n") || bytes.size() > locations_limit || !bytes.ends_with('\n')) { return std::nullopt; }
    bytes.remove_prefix(5);
    const auto split = bytes.find('\n');
    if (split == std::string_view::npos || split + 1 >= bytes.size()) { return std::nullopt; }
    const auto raw = bytes.substr(0, split);
    const auto index = bytes.substr(split + 1, bytes.size() - split - 2);
    if (!valid_locations(raw, index)) { return std::nullopt; }
    return StorageLocations{std::string(raw), std::string(index)};
}
inline int open_locations_directory(const char* root, bool create) noexcept {
    const WorkspaceFd base(::open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    struct stat state{};
    if (base.get() < 0 || ::fstat(base.get(), &state) != 0 || state.st_uid != ::geteuid() ||
        (state.st_mode & 0022) != 0) { return -1; }
    if (create) {
        if (::mkdirat(base.get(), locations_directory, 0700) == 0) {
            if (::fsync(base.get()) != 0) { return -1; }
        } else if (errno != EEXIST) { return -1; }
    }
    const int fd = ::openat(base.get(), locations_directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (!private_workspace_directory(fd)) { if (fd >= 0) { (void)::close(fd); } return -1; }
    return fd;
}
inline std::optional<StorageLocations> load_locations(const char* root) {
    const WorkspaceFd directory(open_locations_directory(root, false));
    if (directory.get() < 0) { return std::nullopt; }
    struct stat observed{};
    if (::fstatat(directory.get(), locations_file, &observed, AT_SYMLINK_NOFOLLOW) != 0 ||
        !private_workspace_file(observed) || observed.st_size <= 0 ||
        observed.st_size > static_cast<off_t>(locations_limit)) { return std::nullopt; }
    const WorkspaceFd file(::openat(directory.get(), locations_file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat state{};
    if (file.get() < 0 || ::fstat(file.get(), &state) != 0 || !private_workspace_file(state) ||
        state.st_size != observed.st_size || state.st_dev != observed.st_dev || state.st_ino != observed.st_ino) { return std::nullopt; }
    std::array<char, locations_limit + 1> bytes{};
    const auto count = ::read(file.get(), bytes.data(), bytes.size());
    if (count != state.st_size) { return std::nullopt; }
    return decode_locations(std::string_view(bytes.data(), static_cast<std::size_t>(count)));
}
inline bool save_locations(const char* root, const StorageLocations& value) {
    if (!valid_locations(value.raw, value.index)) { return false; }
    const WorkspaceFd directory(open_locations_directory(root, true));
    if (directory.get() < 0) { return false; }
    struct stat state{};
    if (::fstatat(directory.get(), locations_file, &state, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!private_workspace_file(state)) { return false; }
    } else if (errno != ENOENT) { return false; }
    const std::string bytes = "KSP1\n" + value.raw + '\n' + value.index + '\n';
    for (int attempt = 0; attempt < 16; ++attempt) {
        std::array<char, 64> name{};
        const int length = std::snprintf(name.data(), name.size(), ".locations-%ld-%d", static_cast<long>(::getpid()), attempt);
        if (length < 0 || static_cast<std::size_t>(length) >= name.size()) { return false; }
        const WorkspaceFd file(::openat(directory.get(), name.data(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (file.get() < 0) { if (errno == EEXIST) { continue; } return false; }
        const bool written = ::fchmod(file.get(), 0600) == 0 &&
            ::write(file.get(), bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()) && ::fsync(file.get()) == 0;
        const bool replaced = written && ::renameat(directory.get(), name.data(), directory.get(), locations_file) == 0;
        if (!replaced) { (void)::unlinkat(directory.get(), name.data(), 0); return false; }
        return ::fsync(directory.get()) == 0;
    }
    return false;
}
} // namespace knetsentry::desktop
