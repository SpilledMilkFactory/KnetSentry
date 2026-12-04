// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage_preview.hpp"
#include <knetsentry/desktop/workspace_preferences.hpp>
#include <knetsentry/storage/retention_policy.hpp>
#include <string>
#include <charconv>
#include <vector>

namespace knetsentry::desktop {
// Personal storage locations, written atomically by the desktop user.
struct StorageLocations {
    std::string raw, index;
    std::vector<std::string> raw_overflow{}, index_overflow{};
    std::size_t raw_primary{0}, index_primary{0};
    storage::OperationalRetentionPolicy retention{};
    bool operator==(const StorageLocations&) const = default;
};
inline constexpr auto locations_file = "locations.v1";
inline constexpr auto locations_directory = "knetsentry-storage";
// Bound memory, parsing work and widget creation; indices are never renumbered.
inline constexpr std::size_t storage_slot_limit = 128;
inline constexpr std::size_t locations_limit = 2 * storage_slot_limit * 4096 + 160;
inline bool valid_locations(std::string_view raw, std::string_view index) {
    return (raw.empty() || storage_preview::valid_path(raw)) &&
        (index.empty() || storage_preview::valid_path(index)) &&
        (raw.empty() || index.empty() || storage_preview::independent(raw, index));
}
inline bool valid_locations(const StorageLocations& value) {
    if (!storage::valid_retention_policy(value.retention)) return false;
    if (value.raw_overflow.size() >= storage_slot_limit || value.index_overflow.size() >= storage_slot_limit) { return false; }
    if (value.raw_primary > value.raw_overflow.size() || value.index_primary > value.index_overflow.size()) { return false; }
    if ((value.raw_primary != 0 && value.raw_overflow[value.raw_primary - 1].empty()) ||
        (value.index_primary != 0 && value.index_overflow[value.index_primary - 1].empty())) { return false; }
    std::vector<std::string_view> used;
    const auto add = [&used](std::string_view path) {
        if (path.empty()) { return true; }
        if (!storage_preview::valid_path(path)) { return false; }
        for (const auto other : used) {
            if (!storage_preview::independent(path, other)) { return false; }
        }
        used.push_back(path);
        return true;
    };
    if (!add(value.raw) || !add(value.index)) { return false; }
    for (const auto& path : value.raw_overflow) { if (!add(path)) { return false; } }
    for (const auto& path : value.index_overflow) { if (!add(path)) { return false; } }
    return true;
}
inline std::optional<StorageLocations> decode_locations(std::string_view bytes) {
    if (bytes.size() > locations_limit || !bytes.ends_with('\n')) { return std::nullopt; }
    if (bytes.starts_with("KSP1\n")) {
        bytes.remove_prefix(5);
        const auto split = bytes.find('\n');
        if (split == std::string_view::npos || split + 1 >= bytes.size()) { return std::nullopt; }
        const auto raw = bytes.substr(0, split);
        const auto index = bytes.substr(split + 1, bytes.size() - split - 2);
        if (!valid_locations(raw, index)) { return std::nullopt; }
        return StorageLocations{std::string(raw), std::string(index)};
    }
    const bool with_retention = bytes.starts_with("KSP3\n");
    if (!with_retention && !bytes.starts_with("KSP2\n")) { return std::nullopt; }
    bytes.remove_prefix(5);
    const auto line = [&bytes]() -> std::optional<std::string_view> {
        const auto end = bytes.find('\n');
        if (end == std::string_view::npos) { return std::nullopt; }
        const auto result = bytes.substr(0, end);
        bytes.remove_prefix(end + 1);
        return result;
    };
    const auto read_role = [&line](std::string& primary, std::vector<std::string>& overflow) {
        const auto count = line();
        if (!count || count->empty() || count->size() > 3 || count->front() == '0') { return false; }
        std::size_t n{};
        const auto parsed = std::from_chars(count->data(), count->data() + count->size(), n);
        if (parsed.ec != std::errc{} || parsed.ptr != count->data() + count->size() || n == 0 || n > storage_slot_limit) { return false; }
        for (std::size_t i = 0; i < n; ++i) {
            const auto path = line();
            if (!path || (!path->empty() && !storage_preview::valid_path(*path))) { return false; }
            if (i == 0) { primary = *path; }
            else { overflow.emplace_back(*path); }
        }
        return true;
    };
    StorageLocations result;
    if (!read_role(result.raw, result.raw_overflow) || !read_role(result.index, result.index_overflow)) { return std::nullopt; }
    const auto read_primary = [&line](std::size_t& value) {
        const auto field = line();
        if (!field || field->empty() || field->size() > 3 || (field->size() > 1 && field->front() == '0')) { return false; }
        const auto parsed = std::from_chars(field->data(), field->data() + field->size(), value);
        return parsed.ec == std::errc{} && parsed.ptr == field->data() + field->size() && value < storage_slot_limit;
    };
    if (!read_primary(result.raw_primary) || !read_primary(result.index_primary)) { return std::nullopt; }
    if (with_retention) {
        const auto field = line();
        const auto retention = field ? storage::decode_retention_policy(*field) : std::nullopt;
        if (!retention || retention->revision == 0) return std::nullopt;
        result.retention = *retention;
    }
    if (!bytes.empty() || !valid_locations(result)) { return std::nullopt; }
    return result;
}
inline std::string encode_locations(const StorageLocations& value) {
    if (!valid_locations(value)) { return {}; }
    if (value.retention.revision == 0 && value.raw_overflow.empty() && value.index_overflow.empty()) {
        return "KSP1\n" + value.raw + '\n' + value.index + '\n';
    }
    std::string bytes = value.retention.revision != 0 ? "KSP3\n" : "KSP2\n";
    const auto append = [&bytes](const std::string& primary, const std::vector<std::string>& overflow) {
        bytes += std::to_string(overflow.size() + 1) + '\n' + primary + '\n';
        for (const auto& path : overflow) { bytes += path + '\n'; }
    };
    append(value.raw, value.raw_overflow);
    append(value.index, value.index_overflow);
    bytes += std::to_string(value.raw_primary) + '\n' + std::to_string(value.index_primary) + '\n';
    if (value.retention.revision != 0) bytes += storage::encode_retention_policy(value.retention) + '\n';
    return bytes;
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
    std::string bytes(static_cast<std::size_t>(state.st_size), '\0');
    std::size_t offset{};
    while (offset < bytes.size()) {
        const auto count = ::read(file.get(), bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) { continue; }
        if (count <= 0) { return std::nullopt; }
        offset += static_cast<std::size_t>(count);
    }
    char extra{};
    if (::read(file.get(), &extra, 1) != 0) { return std::nullopt; }
    return decode_locations(bytes);
}
inline bool save_locations(const char* root, const StorageLocations& value) {
    const auto bytes = encode_locations(value);
    if (bytes.empty()) { return false; }
    const WorkspaceFd directory(open_locations_directory(root, true));
    if (directory.get() < 0) { return false; }
    struct stat state{};
    if (::fstatat(directory.get(), locations_file, &state, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!private_workspace_file(state)) { return false; }
    } else if (errno != ENOENT) { return false; }
    for (int attempt = 0; attempt < 16; ++attempt) {
        std::array<char, 64> name{};
        const int length = std::snprintf(name.data(), name.size(), ".locations-%ld-%d", static_cast<long>(::getpid()), attempt);
        if (length < 0 || static_cast<std::size_t>(length) >= name.size()) { return false; }
        const WorkspaceFd file(::openat(directory.get(), name.data(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
        if (file.get() < 0) { if (errno == EEXIST) { continue; } return false; }
        bool written = ::fchmod(file.get(), 0600) == 0;
        std::size_t offset{};
        while (written && offset < bytes.size()) {
            const auto count = ::write(file.get(), bytes.data() + offset, bytes.size() - offset);
            if (count < 0 && errno == EINTR) { continue; }
            if (count <= 0) { written = false; break; }
            offset += static_cast<std::size_t>(count);
        }
        written = written && ::fsync(file.get()) == 0;
        const bool replaced = written && ::renameat(directory.get(), name.data(), directory.get(), locations_file) == 0;
        if (!replaced) { (void)::unlinkat(directory.get(), name.data(), 0); return false; }
        return ::fsync(directory.get()) == 0;
    }
    return false;
}
} // namespace knetsentry::desktop
