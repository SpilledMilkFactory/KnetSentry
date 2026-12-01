// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/storage/split_event_store.hpp>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <locale>
#include <optional>
#include <sstream>
#include <string>

namespace knetsentry::storage {
// Root-published approval, distinct from desktop KSP1. KSA1 is boot-bound;
// KSA2 pins an existing pair and permits verified cross-boot rebinding.
inline constexpr std::size_t approval_limit = 16384;
inline bool independent_locations(const std::string& a, const std::string& b) {
    return agent::valid_journal_directory(a) && agent::valid_journal_directory(b) &&
        a != b && !a.starts_with(b + '/') && !b.starts_with(a + '/');
}
inline std::string encode_approval(const SplitStorageConfig& config) {
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << (config.expected_pair.empty() ? "KSA1\n" : "KSA2\n");
    for (const auto* loc : {&config.raw, &config.index}) {
        out << loc->path << '\n' << loc->boot_id << '\n' << loc->mount_id << ' '
            << loc->device << ' ' << loc->inode << ' ' << loc->filesystem_type << ' '
            << loc->filesystem_id[0] << ' ' << loc->filesystem_id[1] << '\n';
    }
    if (!config.expected_pair.empty()) out << config.expected_pair << '\n';
    return out.str();
}
inline std::optional<SplitStorageConfig> decode_approval(const std::string& bytes) {
    const bool existing = bytes.starts_with("KSA2\n");
    if (bytes.size() > approval_limit || (!existing && !bytes.starts_with("KSA1\n"))) return std::nullopt;
    std::istringstream in(bytes);
    in.imbue(std::locale::classic());
    std::string line;
    std::getline(in, line);
    SplitStorageConfig result{};
    for (auto* loc : {&result.raw, &result.index}) {
        if (!std::getline(in, loc->path) || !std::getline(in, loc->boot_id) || !std::getline(in, line) ||
            !agent::valid_journal_directory(loc->path) || loc->boot_id.size() != 36) return std::nullopt;
        for (std::size_t i = 0; i < loc->boot_id.size(); ++i) {
            const char c = loc->boot_id[i];
            if ((i == 8 || i == 13 || i == 18 || i == 23) ? c != '-' :
                !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return std::nullopt;
        }
        std::istringstream fields(line);
        fields.imbue(std::locale::classic());
        if (!(fields >> loc->mount_id >> loc->device >> loc->inode >> loc->filesystem_type >>
              loc->filesystem_id[0] >> loc->filesystem_id[1]) || loc->mount_id == 0 || loc->inode == 0) return std::nullopt;
    }
    if (existing) {
        if (!std::getline(in, result.expected_pair) || result.expected_pair.size() != 32 ||
            !std::ranges::all_of(result.expected_pair, [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            })) return std::nullopt;
    }
    if (!independent_locations(result.raw.path, result.index.path) ||
        (result.raw.device == result.index.device && result.raw.inode == result.index.inode) ||
        result.raw.boot_id != result.index.boot_id || encode_approval(result) != bytes) return std::nullopt;
    return result;
}
// A different boot invalidates mount IDs and device numbers. Retain the
// approved filesystem identity and directory inode; the native store must
// additionally match the root-pinned pair before recovery or any query.
// If approval and current boot match, mount/device IDs must also match.
// In later boots each open rebinds a fresh snapshot; the live Location checks
// enforce that snapshot for the lifetime of the store.
inline std::optional<SplitStorageConfig> rebind_existing_approval(
    const SplitStorageConfig& approved, const LocationApproval& raw, const LocationApproval& index) {
    if (approved.expected_pair.empty()) return approved;
    const auto matches = [](const LocationApproval& old, const LocationApproval& current) {
        if (old.boot_id == current.boot_id) return old == current;
        return !old.development_overlay && !current.development_overlay &&
            old.path == current.path && old.inode == current.inode &&
            old.filesystem_type == current.filesystem_type && old.filesystem_id == current.filesystem_id &&
            old.filesystem_id != std::array<int, 2>{};
    };
    if (raw.boot_id != index.boot_id || !matches(approved.raw, raw) || !matches(approved.index, index))
        return std::nullopt;
    auto result = approved; result.raw = raw; result.index = index;
    return result;
}
inline std::optional<SplitStorageConfig> resolve_existing_approval(const SplitStorageConfig& approved) {
    if (approved.expected_pair.empty()) return approved;
    return rebind_existing_approval(approved, inspect_storage_location(approved.raw.path),
        inspect_storage_location(approved.index.path));
}
class ApprovalFd final {
public:
    explicit ApprovalFd(int fd) : fd_(fd) {}
    ~ApprovalFd() { if (fd_ >= 0) static_cast<void>(::close(fd_)); }
    ApprovalFd(const ApprovalFd&) = delete;
    ApprovalFd& operator=(const ApprovalFd&) = delete;
    [[nodiscard]] int get() const { return fd_; }
    void reset(int fd) { if (fd_ >= 0) static_cast<void>(::close(fd_)); fd_ = fd; }
private:
    int fd_;
};
inline bool trusted_approval_directory(int fd) {
    struct stat st{};
    return fd >= 0 && ::fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == 0 && (st.st_mode & 0022) == 0;
}
inline std::optional<SplitStorageConfig> load_approval(const std::string& path) {
    if (!agent::valid_journal_directory(path)) return std::nullopt;
    ApprovalFd parent(::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!trusted_approval_directory(parent.get())) return std::nullopt;
    std::size_t begin = 1;
    auto end = path.find('/', begin);
    while (end != std::string::npos) {
        const auto part = path.substr(begin, end - begin);
        parent.reset(::openat(parent.get(), part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (!trusted_approval_directory(parent.get())) return std::nullopt;
        begin = end + 1;
        end = path.find('/', begin);
    }
    const ApprovalFd fd(::openat(parent.get(), path.substr(begin).c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    struct stat before{}, after{};
    if (fd.get() < 0 || ::fstat(fd.get(), &before) != 0 || !S_ISREG(before.st_mode) || before.st_uid != 0 ||
        before.st_nlink != 1 || ((before.st_mode & 07777) != 0640 && (before.st_mode & 07777) != 0440) ||
        before.st_size <= 0 || before.st_size > static_cast<off_t>(approval_limit)) return std::nullopt;
    std::array<char, approval_limit + 1> buffer{};
    std::size_t total = 0;
    while (total < buffer.size()) {
        const auto n = ::read(fd.get(), buffer.data() + total, buffer.size() - total);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return std::nullopt;
        if (n == 0) break;
        total += static_cast<std::size_t>(n);
    }
    if (::fstat(fd.get(), &after) != 0 || after.st_size != before.st_size || after.st_mode != before.st_mode ||
        after.st_uid != before.st_uid || after.st_nlink != 1 ||
        after.st_mtim.tv_sec != before.st_mtim.tv_sec || after.st_mtim.tv_nsec != before.st_mtim.tv_nsec ||
        after.st_ctim.tv_sec != before.st_ctim.tv_sec || after.st_ctim.tv_nsec != before.st_ctim.tv_nsec ||
        total != static_cast<std::size_t>(before.st_size)) return std::nullopt;
    return decode_approval(std::string(buffer.data(), total));
}
} // namespace knetsentry::storage
