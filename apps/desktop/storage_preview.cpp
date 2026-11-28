// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage_preview.hpp"
#include <knetsentry/storage/location_policy.hpp>
#include <algorithm>
#include <charconv>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <limits>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace knetsentry::desktop::storage_preview {
namespace {
constexpr std::size_t max_mount_bytes = 1024U * 1024U;
constexpr std::size_t max_mounts = 4096;
constexpr std::size_t max_choices = 64;
constexpr std::size_t max_scan = 4096;
void require(bool value) { if (!value) { throw std::runtime_error("storage preview unavailable"); } }
class Descriptor final {
public:
    explicit Descriptor(int descriptor) : fd_(descriptor) { require(fd_ >= 0); }
    ~Descriptor() { static_cast<void>(close(fd_)); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    [[nodiscard]] int get() const { return fd_; }
private:
    int fd_;
};
std::string decode(std::string_view value) {
    std::string out;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '\\') { out += value[i]; continue; }
        require(i + 3 < value.size());
        const auto code = value.substr(i + 1, 3);
        if (code == "040") { out += ' '; }
        else if (code == "134") { out += '\\'; }
        else if (code == "011") { out += '\t'; }
        else if (code == "012") { out += '\n'; }
        else { require(false); }
        i += 3;
    }
    return out;
}
bool below(std::string_view parent, std::string_view path) {
    return parent == path || parent == "/" || (path.starts_with(parent) && path.size() > parent.size() && path[parent.size()] == '/');
}
std::vector<Mount> read_mounts() {
    std::ifstream input("/proc/self/mountinfo", std::ios::binary);
    require(input.is_open());
    std::string data(max_mount_bytes + 1, '\0');
    input.read(data.data(), static_cast<std::streamsize>(data.size()));
    require(input.eof() && !input.bad() && input.gcount() > 0);
    data.resize(static_cast<std::size_t>(input.gcount()));
    return parse_mounts(data);
}
Mount choose(const std::vector<Mount>& mounts, const std::string& path) {
    const Mount* found = nullptr;
    bool ambiguous = false;
    for (const auto& mount : mounts) {
        if (!below(mount.path, path)) { continue; }
        if (!found || mount.path.size() > found->path.size()) { found = &mount; ambiguous = false; }
        else if (mount.path.size() == found->path.size()) { ambiguous = true; }
    }
    require(found && !ambiguous && supported(found->filesystem));
    // Avoid traversing known remote/automount ancestors. Root overlay is
    // common in CI but is never itself a supported candidate volume.
    for (const auto& mount : mounts) {
        if (mount.path != found->path && below(mount.path, found->path)) {
            require(supported(mount.filesystem) || (mount.path == "/" && mount.filesystem == "overlay"));
        }
    }
    return *found;
}
int open_directory(int parent, const std::string& path, bool same_mount) {
    struct open_how how{};
    how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    if (same_mount) { how.resolve |= RESOLVE_NO_XDEV | RESOLVE_BENEATH; }
    return static_cast<int>(syscall(SYS_openat2, parent, path.c_str(), &how, sizeof(how)));
}
void verify_mount(int fd, const Mount& expected) {
    struct statx sx{};
    struct statfs fs{};
    require(statx(fd, "", AT_EMPTY_PATH | AT_STATX_DONT_SYNC, STATX_MNT_ID, &sx) == 0 &&
        (sx.stx_mask & STATX_MNT_ID) != 0 && sx.stx_mnt_id == expected.id && fstatfs(fd, &fs) == 0);
    const auto type = fs.f_type;
    require((expected.filesystem == "ext4" && type == EXT4_SUPER_MAGIC) ||
        (expected.filesystem == "xfs" && type == XFS_SUPER_MAGIC) ||
        (expected.filesystem == "btrfs" && type == BTRFS_SUPER_MAGIC) ||
        (expected.filesystem == "f2fs" && type == F2FS_SUPER_MAGIC));
}
int open_selected(int root, const Mount& mount, const std::string& path) {
    verify_mount(root, mount);
    return open_directory(root, path == mount.path ? "." :
        path.substr(mount.path == "/" ? 1 : mount.path.size() + 1), true);
}
class Selected final {
public:
    explicit Selected(const std::string& path) : mount_(choose(read_mounts(), path)),
        root_(open_directory(AT_FDCWD, mount_.path, false)),
        dir_(open_selected(root_.get(), mount_, path)) {
        verify(path);
    }
    [[nodiscard]] int fd() const { return dir_.get(); }
    void verify(const std::string& path) const {
        require(choose(read_mounts(), path) == mount_);
        verify_mount(dir_.get(), mount_);
        const Descriptor current(open_directory(AT_FDCWD, path, false));
        verify_mount(current.get(), mount_);
        struct stat before{}, now{};
        require(fstat(dir_.get(), &before) == 0 && fstat(current.get(), &now) == 0 &&
            before.st_dev == now.st_dev && before.st_ino == now.st_ino);
    }
private:
    Mount mount_;
    Descriptor root_, dir_;
};
std::uint64_t bytes(std::uint64_t blocks, std::uint64_t size) {
    require(size > 0 && blocks <= std::numeric_limits<std::uint64_t>::max() / size);
    return blocks * size;
}
} // namespace
bool valid_path(std::string_view path, bool allow_root) {
    if (path == "/") { return allow_root; }
    if (path.size() < 2 || path.size() > 4095 || path.front() != '/' || path.back() == '/') { return false; }
    path.remove_prefix(1);
    while (!path.empty()) {
        const auto slash = path.find('/');
        const auto part = path.substr(0, slash);
        if (part.empty() || part == "." || part == ".." ||
            !std::ranges::all_of(part, [](char c) { return c >= ' ' && c <= '~' && c != '<' && c != '>' && c != '&'; })) { return false; }
        if (slash == path.npos) { return true; }
        path.remove_prefix(slash + 1);
    }
    return false;
}
bool independent(std::string_view raw, std::string_view index) {
    return valid_path(raw) && valid_path(index) && !below(raw, index) && !below(index, raw);
}
bool supported(std::string_view filesystem) {
    return knetsentry::storage::allowed_storage_filesystem(filesystem);
}
std::vector<Mount> parse_mounts(std::string_view data) {
    require(!data.empty() && data.size() <= max_mount_bytes && data.back() == '\n');
    std::istringstream input{std::string(data)};
    std::vector<Mount> result;
    for (std::string line; std::getline(input, line);) {
        require(result.size() < max_mounts);
        std::istringstream row(line);
        std::string id, parent, device, root, path, options, field, filesystem, source, super;
        require(static_cast<bool>(row >> id >> parent >> device >> root >> path >> options));
        while (row >> field && field != "-") {}
        require(field == "-" && static_cast<bool>(row >> filesystem >> source >> super));
        std::uint64_t number{};
        const auto [end, error] = std::from_chars(id.data(), id.data() + id.size(), number);
        require(error == std::errc{} && end == id.data() + id.size() && number != 0);
        // Keep unsupported mounts in the table to detect nested mount boundaries.
        const auto decoded = decode(path);
        require(!decoded.empty() && decoded.front() == '/');
        result.push_back({number, decoded, filesystem});
    }
    return result;
}
std::vector<std::string> locations() {
    const auto mounts = read_mounts();
    std::vector<std::string> result;
    for (const auto& mount : mounts) {
        if (!supported(mount.filesystem) || !valid_path(mount.path, true)) { continue; }
        try {
            if (choose(mounts, mount.path) != mount) { continue; }
        } catch (const std::runtime_error&) { continue; }
        require(result.size() < max_choices);
        result.push_back(mount.path);
    }
    std::sort(result.begin(), result.end());
    return result;
}
std::vector<std::string> children(const std::string& path) {
    require(valid_path(path, true));
    const Selected selected(path);
    const auto close_directory = [](DIR* directory) { static_cast<void>(closedir(directory)); };
    const auto duplicate = fcntl(selected.fd(), F_DUPFD_CLOEXEC, 0);
    require(duplicate >= 0);
    auto* stream = fdopendir(duplicate);
    if (!stream) { static_cast<void>(close(duplicate)); require(false); }
    const std::unique_ptr<DIR, decltype(close_directory)> entries(stream, close_directory);
    std::vector<std::string> result;
    std::size_t scanned = 0;
    const auto mounts = read_mounts();
    while (true) {
        errno = 0;
        const auto* entry = readdir(entries.get());
        if (!entry) { require(errno == 0); break; }
        require(++scanned <= max_scan);
        const std::string_view name(entry->d_name);
        if (entry->d_type != DT_DIR || name == "." || name == "..") { continue; }
        const auto child = (path == "/" ? path : path + '/') + std::string(name);
        if (!valid_path(child) || std::ranges::any_of(mounts, [&](const Mount& mount) { return mount.path == child; })) { continue; }
        require(result.size() < max_choices);
        result.push_back(child);
    }
    selected.verify(path);
    std::sort(result.begin(), result.end());
    return result;
}
Preview inspect(const std::string& path) {
    require(valid_path(path));
    const Selected selected(path);
    struct stat st{};
    struct statvfs space{};
    require(fstat(selected.fd(), &st) == 0 && fstatvfs(selected.fd(), &space) == 0 && space.f_bavail <= space.f_blocks);
    const Preview result{bytes(space.f_blocks, space.f_frsize), bytes(space.f_bavail, space.f_frsize),
        (space.f_flag & ST_RDONLY) == 0, st.st_uid == geteuid() && (st.st_mode & 07777U) == 0700U, space.f_favail > 0};
    selected.verify(path);
    return result;
}
int worker(int argc, char* argv[]) try {
    require(geteuid() != 0 && argc >= 3);
    const std::string_view operation(argv[2]);
    require(argc == 3);
    std::string path;
    if (operation == "browse" || operation == "inspect") {
        // Private paths travel over the child stdin pipe, not argv or logs.
        path.resize(4096);
        std::cin.read(path.data(), static_cast<std::streamsize>(path.size()));
        require(std::cin.eof() && !std::cin.bad() && std::cin.gcount() > 0);
        path.resize(static_cast<std::size_t>(std::cin.gcount()));
    }
    if (operation == "list" || operation == "browse") {
        const auto paths = operation == "list" ? locations() : children(path);
        std::cout << "OK\n";
        for (const auto& choice : paths) { std::cout << choice << '\n'; }
        return 0;
    }
    if (operation == "inspect") {
        const auto preview = inspect(path);
        std::cout << "OK\n" << preview.total << '\n' << preview.available << '\n'
            << preview.writable << '\n' << preview.private_owner << '\n' << preview.free_inode << '\n';
        return 0;
    }
    return 2;
} catch (...) { return 1; }
} // namespace knetsentry::desktop::storage_preview
