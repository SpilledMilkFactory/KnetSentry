// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage_preview.hpp"
#include <knetsentry/storage/location_policy.hpp>
#include <knetsentry/storage/network_mount_policy.hpp>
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
#include <set>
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
} // namespace
Mount select_mount(const std::vector<Mount>& mounts, const std::string& path, bool network_metadata) {
    const auto eligible_stack = [network_metadata](std::string_view name) {
        return knetsentry::storage::allowed_storage_filesystem(name) ||
            (network_metadata && knetsentry::storage::network_filesystem(name));
    };
    require(valid_path(path, true));
    const Mount* found = nullptr;
    std::vector<const Mount*> deepest;
    for (const auto& mount : mounts) {
        if (!below(mount.path, path)) continue;
        if (deepest.empty() || mount.path.size() > deepest.front()->path.size()) {
            deepest.clear(); deepest.push_back(&mount);
        } else if (mount.path.size() == deepest.front()->path.size()) {
            deepest.push_back(&mount);
        }
    }
    if (deepest.empty()) throw std::runtime_error("storage preview unavailable");
    if (deepest.size() == 1) {
        found = deepest.front();
    } else {
        // Only resolve a single, explicitly stacked eligible mount over autofs.
        // Remote leaves are recognized solely by the metadata-only mode.
        if (deepest.size() != 2) throw std::runtime_error("storage preview unavailable");
        const auto* first = deepest.front();
        const auto* second = deepest.back();
        if (first->filesystem == "autofs" && second->parent_id == first->id &&
            eligible_stack(second->filesystem)) found = second;
        else if (second->filesystem == "autofs" && first->parent_id == second->id &&
            eligible_stack(first->filesystem)) found = first;
    }
    if (!found || !supported(found->filesystem)) throw std::runtime_error("storage preview unavailable");
    // A mounted native descendant can be inspected, but an unresolved autofs
    // trigger is never a destination. Verify the mount-ID ancestry, not just
    // string prefixes, before permitting an autofs ancestor.
    const auto ancestor = [&](std::uint64_t id) {
        auto parent = found->parent_id;
        for (std::size_t depth = 0; depth < mounts.size(); ++depth) {
            if (parent == id) return true;
            const auto it = std::ranges::find_if(mounts, [parent](const Mount& m) { return m.id == parent; });
            if (it == mounts.end() || it->parent_id == parent) return false;
            parent = it->parent_id;
        }
        return false;
    };
    for (const auto& mount : mounts) {
        if (mount.id == found->id || !below(mount.path, found->path)) continue;
        if (mount.filesystem == "autofs") {
            require(eligible_stack(found->filesystem) && ancestor(mount.id));
        } else {
            require(mount.path != found->path && (knetsentry::storage::allowed_storage_filesystem(mount.filesystem) ||
                mount.filesystem == "tmpfs" || (mount.path == "/" && mount.filesystem == "overlay")));
        }
    }
    return *found;
}
namespace {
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
    require(matches_filesystem(expected.filesystem, fs.f_type));
}
int open_selected(int root, const Mount& mount, const std::string& path) {
    verify_mount(root, mount);
    return open_directory(root, path == mount.path ? "." :
        path.substr(mount.path == "/" ? 1 : mount.path.size() + 1), true);
}
class Selected final {
public:
    explicit Selected(const std::string& path, bool writer = false) : mount_(select_mount(read_mounts(), path)),
        root_(open_root(mount_, writer)),
        dir_(open_selected(root_.get(), mount_, path)) {
        verify(path);
    }
    [[nodiscard]] int fd() const { return dir_.get(); }
    [[nodiscard]] const std::string& filesystem() const { return mount_.filesystem; }
    [[nodiscard]] bool block_source() const {
        struct stat st{};
        return mount_.source.starts_with("/dev/") && mount_.source.find('\\') == std::string::npos &&
            stat(mount_.source.c_str(), &st) == 0 && S_ISBLK(st.st_mode) && st.st_uid == 0;
    }
    void verify(const std::string& path) const {
        require(select_mount(read_mounts(), path) == mount_);
        verify_mount(dir_.get(), mount_);
        const Descriptor current(open_directory(AT_FDCWD, path, false));
        verify_mount(current.get(), mount_);
        struct stat before{}, now{};
        require(fstat(dir_.get(), &before) == 0 && fstat(current.get(), &now) == 0 &&
            before.st_dev == now.st_dev && before.st_ino == now.st_ino);
    }
private:
    static int open_root(const Mount& mount, bool writer) {
        // Remote writers remain disabled. Refuse from mount metadata before
        // open/statfs can enter a potentially blocked network filesystem.
        require(!writer || !knetsentry::storage::network_filesystem(mount.filesystem));
        return open_directory(AT_FDCWD, mount.path, false);
    }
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
    // Preview eligibility only. Never extend the production writer policy here.
    return knetsentry::storage::allowed_storage_filesystem(filesystem) ||
        filesystem == "ntfs" || filesystem == "ntfs3" || filesystem == "fuseblk" ||
        filesystem == "vfat" || filesystem == "msdos" || filesystem == "exfat" ||
        filesystem == "nfs" || filesystem == "nfs4" || filesystem == "cifs" ||
        filesystem == "smb3" || filesystem == "smbfs";
}
bool matches_filesystem(std::string_view name, long type) {
    // The original NTFS and NTFS3 magic values differ; Linux 7.0 can also
    // expose NTFS3 as a read-only ntfs alias. fuseblk is generic,
    // not proof of NTFS-3G or any specific underlying filesystem.
    constexpr long ntfs_magic = 0x5346544eL;
    constexpr long ntfs3_magic = 0x7366746eL;
    return (name == "ext4" && type == EXT4_SUPER_MAGIC) ||
        (name == "xfs" && type == XFS_SUPER_MAGIC) ||
        (name == "btrfs" && type == BTRFS_SUPER_MAGIC) ||
        (name == "f2fs" && type == F2FS_SUPER_MAGIC) ||
        (name == "ntfs" && (type == ntfs_magic || type == ntfs3_magic)) ||
        (name == "ntfs3" && type == ntfs3_magic) ||
        (name == "fuseblk" && type == FUSE_SUPER_MAGIC) ||
        ((name == "vfat" || name == "msdos") && type == MSDOS_SUPER_MAGIC) ||
        (name == "exfat" && type == EXFAT_SUPER_MAGIC) ||
        ((name == "nfs" || name == "nfs4") && type == NFS_SUPER_MAGIC) ||
        ((name == "cifs" || name == "smb3") && (type == CIFS_SUPER_MAGIC || type == SMB2_SUPER_MAGIC)) ||
        (name == "smbfs" && type == SMB_SUPER_MAGIC);
}
bool direct_writer_candidate(std::string_view name, long type, bool private_owner, bool block_source) {
    return private_owner && ((name == "vfat" && type == MSDOS_SUPER_MAGIC) ||
        (name == "exfat" && type == EXFAT_SUPER_MAGIC) ||
        (name == "fuseblk" && type == FUSE_SUPER_MAGIC && block_source));
}
std::vector<Mount> parse_mounts(std::string_view data) {
    require(!data.empty() && data.size() <= max_mount_bytes && data.back() == '\n');
    std::istringstream input{std::string(data)};
    std::vector<Mount> result;
    std::set<std::uint64_t> seen_ids;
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
        std::uint64_t parent_number{};
        const auto [parent_end, parent_error] = std::from_chars(parent.data(), parent.data() + parent.size(), parent_number);
        require(parent_error == std::errc{} && parent_end == parent.data() + parent.size() && parent_number != 0 &&
            seen_ids.insert(number).second);
        // Keep unsupported mounts in the table to detect nested mount boundaries.
        const auto decoded = decode(path);
        require(!decoded.empty() && decoded.front() == '/');
        result.push_back({number, parent_number, decoded, filesystem, source, options, super});
    }
    return result;
}
std::vector<std::string> locations() {
    const auto mounts = read_mounts();
    std::vector<std::string> result;
    for (const auto& mount : mounts) {
        if (!supported(mount.filesystem) || !valid_path(mount.path, true)) { continue; }
        try {
            if (select_mount(mounts, mount.path) != mount) { continue; }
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
        if ((entry->d_type != DT_DIR && entry->d_type != DT_UNKNOWN) || name == "." || name == "..") { continue; }
        const auto child = (path == "/" ? path : path + '/') + std::string(name);
        if (!valid_path(child) || std::ranges::any_of(mounts, [&](const Mount& mount) { return mount.path == child; })) { continue; }
        // Some network/removable filesystems do not supply d_type. Inspect
        // metadata only, without following links or activating automounts.
        if (entry->d_type == DT_UNKNOWN) {
            struct stat child_stat{};
            require(fstatat(selected.fd(), entry->d_name, &child_stat, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT) == 0);
            if (!S_ISDIR(child_stat.st_mode)) { continue; }
        }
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
    struct statfs fs{};
    struct statvfs space{};
    require(fstat(selected.fd(), &st) == 0 && fstatfs(selected.fd(), &fs) == 0 && fstatvfs(selected.fd(), &space) == 0 && space.f_bavail <= space.f_blocks);
    const Preview result{bytes(space.f_blocks, space.f_frsize), bytes(space.f_bavail, space.f_frsize),
        (space.f_flag & ST_RDONLY) == 0, st.st_uid == geteuid() && (st.st_mode & 07777U) == 0700U, knetsentry::storage::inode_capacity_possible(static_cast<std::uint64_t>(fs.f_type),
            space.f_files, space.f_ffree, space.f_favail), selected.filesystem()};
    selected.verify(path);
    return result;
}
std::optional<Capacity> parse_capacity(std::string_view response) {
    if (response.size() > 64 || !response.starts_with("OK\n")) { return std::nullopt; }
    response.remove_prefix(3);
    Capacity capacity;
    const auto number = [&response](std::uint64_t& value) {
        const auto end = response.find('\n');
        if (end == std::string_view::npos || end == 0) { return false; }
        const auto parsed = std::from_chars(response.data(), response.data() + end, value);
        if (parsed.ec != std::errc{} || parsed.ptr != response.data() + end) { return false; }
        response.remove_prefix(end + 1);
        return true;
    };
    if (!number(capacity.total) || !number(capacity.available) || !response.empty() ||
        capacity.total == 0 || capacity.available > capacity.total) { return std::nullopt; }
    return capacity;
}
CapacityPressure capacity_pressure(const Capacity& capacity) {
    if (capacity.available == 0) { return CapacityPressure::Full; }
    if (capacity.available <= 100'000'000ULL || capacity.available <= capacity.total / 100U) { return CapacityPressure::Critical; }
    if (capacity.available <= 1'000'000'000ULL || capacity.available <= capacity.total / 10U) { return CapacityPressure::Low; }
    return CapacityPressure::Normal;
}
int worker(int argc, char* argv[]) try {
    require(geteuid() != 0 && argc >= 3);
    const std::string_view operation(argv[2]);
    require(argc == 3);
    std::string path;
    if (operation == "browse" || operation == "inspect" || operation == "validate" || operation == "capacity" || operation == "network-profile") {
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
    if (operation == "network-profile") {
        // Metadata only: do not open the remote path, trigger an automount,
        // resolve a hostname, or return source/options (which can be private).
        require(valid_path(path));
        const auto mount = select_mount(read_mounts(), path, true);
        using knetsentry::storage::NetworkProfile;
        const auto profile = knetsentry::storage::network_mount_profile(mount.filesystem, mount.options, mount.super_options);
        const char* label = "UNSAFE";
        switch (profile) {
        case NetworkProfile::NotNetwork: label = "NOT_NETWORK"; break;
        case NetworkProfile::Unsupported: label = "UNSUPPORTED"; break;
        case NetworkProfile::Unsafe: break;
        case NetworkProfile::Nfs3: label = "NFS3_CANDIDATE"; break;
        case NetworkProfile::Nfs4: label = "NFS4_CANDIDATE"; break;
        case NetworkProfile::Smb3: label = "SMB3_CANDIDATE"; break;
        }
        std::cout << "OK\n" << label << '\n' << mount.id << '\n';
        return 0;
    }
    if (operation == "validate" || operation == "capacity") {
        require(valid_path(path));
        const Selected selected(path, true);
        struct statfs fs{};
        struct statvfs space{};
        struct stat st{};
        require(fstatfs(selected.fd(), &fs) == 0 && fstat(selected.fd(), &st) == 0);
        const bool native = knetsentry::storage::allowed_storage_filesystem(selected.filesystem()) &&
            knetsentry::storage::allowed_storage_filesystem(fs.f_type);
        const bool direct = direct_writer_candidate(selected.filesystem(), fs.f_type,
            st.st_uid == geteuid() && (st.st_mode & 07777) == 0700, selected.filesystem() == "fuseblk" && selected.block_source());
        require((native || direct) && fstatvfs(selected.fd(), &space) == 0 && (space.f_flag & ST_RDONLY) == 0 &&
            faccessat(selected.fd(), ".", R_OK | W_OK | X_OK, AT_EACCESS) == 0);
        selected.verify(path);
        if (operation == "capacity") {
            require(space.f_bavail <= space.f_blocks && space.f_blocks > 0 && space.f_frsize > 0);
            const auto total = bytes(space.f_blocks, space.f_frsize);
            const auto available = bytes(space.f_bavail, space.f_frsize);
            std::cout << "OK\n" << total << '\n' << available << '\n';
        } else {
            std::cout << "OK\n";
        }
        return 0;
    }
    if (operation == "inspect") {
        const auto preview = inspect(path);
        std::cout << "OK\n" << preview.total << '\n' << preview.available << '\n'
            << preview.writable << '\n' << preview.private_owner << '\n' << preview.free_inode << '\n'
            << preview.filesystem << '\n';
        return 0;
    }
    return 2;
} catch (...) { return 1; }
} // namespace knetsentry::desktop::storage_preview
