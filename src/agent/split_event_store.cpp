// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/storage/split_event_store.hpp>
#include <knetsentry/storage/direct_object_store.hpp>
#include <knetsentry/storage/location_policy.hpp>
#include <sqlite3.h>
#include <openssl/evp.h>
#include <linux/openat2.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/file.h>
#include <sys/random.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <algorithm>
#include <charconv>
#include <cerrno>
#include <memory>
#include <limits>
#include <map>
#include <stdexcept>
#include <utility>

namespace knetsentry::storage {
namespace {
struct Failure { StoreStatus status; const char* operation{"storage operation"}; };
void require(bool ok, StoreStatus status = StoreStatus::IntegrityFailure,
    const char* operation = "storage operation") {
    if (!ok) { throw Failure{status, operation}; }
}
// Only fixed operation/status labels reach activation diagnostics; no paths,
// evidence or receipt identities are included.
const char* activation_status(StoreStatus status) noexcept {
    switch (status) {
    case StoreStatus::Capacity: return "capacity";
    case StoreStatus::Unavailable: return "unavailable";
    case StoreStatus::IoError: return "I/O error";
    case StoreStatus::IntegrityFailure: return "integrity failure";
    case StoreStatus::Invalid: return "invalid configuration";
    default: return "refused";
    }
}
class Fd final {
public:
    explicit Fd(int fd) : fd_(fd) {
        if (fd_ < 0) throw Failure{StoreStatus::Unavailable};
    }
    ~Fd() { if (fd_ >= 0) close(fd_); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd(Fd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) { if (fd_ >= 0) close(fd_); fd_ = std::exchange(other.fd_, -1); }
        return *this;
    }
    [[nodiscard]] int get() const { return fd_; }
private:
    int fd_;
};
int directory_fd(const std::string& path) {
    require(agent::valid_journal_directory(path), StoreStatus::Invalid);
    struct open_how how{};
    how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    return static_cast<int>(syscall(SYS_openat2, AT_FDCWD, path.c_str(), &how, sizeof(how)));
}
std::string boot_identity() {
    const Fd fd(open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    std::array<char, 37> bytes{};
    require(read(fd.get(), bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()) && bytes.back() == '\n', StoreStatus::Unavailable);
    return {bytes.data(), bytes.size() - 1};
}
LocationApproval identify(int fd, const std::string& path, bool overlay, bool direct = false) {
    struct stat st{};
    struct statx sx{};
    struct statfs fs{};
    require(fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0700 && fstatfs(fd, &fs) == 0 &&
        statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID_UNIQUE, &sx) == 0 &&
        (sx.stx_mask & STATX_MNT_ID_UNIQUE) != 0 && sx.stx_mnt_id != 0, StoreStatus::Unavailable);
    require((!direct && allowed_storage_filesystem(fs.f_type)) ||
        (direct && (fs.f_type == FUSE_SUPER_MAGIC || fs.f_type == MSDOS_SUPER_MAGIC || fs.f_type == EXFAT_SUPER_MAGIC)) ||
        (overlay && fs.f_type == OVERLAYFS_SUPER_MAGIC), StoreStatus::Unavailable);
    return {path, boot_identity(), sx.stx_mnt_id, static_cast<std::uint64_t>(st.st_dev),
        static_cast<std::uint64_t>(st.st_ino), static_cast<std::uint64_t>(fs.f_type),
        {fs.f_fsid.__val[0], fs.f_fsid.__val[1]}, overlay};
}
// The explicit direct-pair caller must authorize the provisioned driver.
// Mount classification excludes ordinary FUSE and checks a block source for
// fuseblk; this does not authenticate a particular userspace daemon.
void verify_direct_mount_class(int fd, const LocationApproval& approval) {
    if (approval.development_overlay && approval.filesystem_type == OVERLAYFS_SUPER_MAGIC) return;
    struct statx sx{};
    require(statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &sx) == 0 &&
        (sx.stx_mask & STATX_MNT_ID) != 0, StoreStatus::Unavailable);
    const Fd info(open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    constexpr std::size_t cap = 1024 * 1024;
    std::string bytes; std::array<char, 4096> buffer{};
    for (;;) {
        const auto n = read(info.get(), buffer.data(), buffer.size());
        if (n < 0 && errno == EINTR) continue;
        require(n >= 0, StoreStatus::Unavailable);
        if (n == 0) break;
        require(static_cast<std::size_t>(n) <= cap - bytes.size(), StoreStatus::Unavailable);
        bytes.append(buffer.data(), static_cast<std::size_t>(n));
    }
    const auto id = std::to_string(sx.stx_mnt_id) + ' ';
    std::string_view rows(bytes); bool found = false;
    while (!rows.empty()) {
        const auto end = rows.find('\n'); require(end != rows.npos, StoreStatus::Unavailable);
        auto row = rows.substr(0, end); rows.remove_prefix(end + 1);
        if (!row.starts_with(id)) continue;
        require(!found, StoreStatus::Unavailable);
        const auto split = row.find(" - "); require(split != row.npos, StoreStatus::Unavailable);
        row.remove_prefix(split + 3);
        const auto first = row.find(' '); require(first != row.npos, StoreStatus::Unavailable);
        const auto type = row.substr(0, first); row.remove_prefix(first + 1);
        const auto second = row.find(' '); require(second != row.npos, StoreStatus::Unavailable);
        const auto source = row.substr(0, second);
        const auto magic = approval.filesystem_type;
        require((magic == MSDOS_SUPER_MAGIC && type == "vfat") ||
            (magic == EXFAT_SUPER_MAGIC && type == "exfat") ||
            (magic == FUSE_SUPER_MAGIC && type == "fuseblk"), StoreStatus::Unavailable);
        if (magic == FUSE_SUPER_MAGIC) {
            require(source.starts_with("/dev/") && source.find('\\') == source.npos, StoreStatus::Unavailable);
            struct stat block{};
            require(stat(std::string(source).c_str(), &block) == 0 && S_ISBLK(block.st_mode) && block.st_uid == 0, StoreStatus::Unavailable);
        }
        found = true;
    }
    require(found, StoreStatus::Unavailable);
}
bool same_storage(const LocationApproval& a, const LocationApproval& b) {
    return a.path == b.path && a.inode == b.inode && a.filesystem_type == b.filesystem_type &&
        a.filesystem_id == b.filesystem_id && a.development_overlay == b.development_overlay;
}
std::string direct_role_binding(const LocationApproval&, const DirectObjectAuthority&);
DirectMountIdentity mount_identity(const LocationApproval& a) { return {a.device, a.inode, a.mount_id, a.filesystem_type}; }
class Location final {
public:
    explicit Location(const LocationApproval& approval, const std::string& authority = {}, bool initialize = false, bool raw_role = false, bool sealed = false, const std::string& binding = {}, bool marker_only = false)
        : approval_(approval), fd_(directory_fd(approval.path)), direct_(!authority.empty()), authority_path_(authority), raw_role_(raw_role), sealed_(sealed) {
        if (direct_) {
            require(identify(fd(), approval_.path, approval_.development_overlay, true) == approval_, StoreStatus::Unavailable);
            verify_direct_mount_class(fd(), approval_);
            direct_authority_ = std::make_unique<DirectObjectAuthority>(authority, approval.path, initialize, approval_.development_overlay, raw_role, !sealed_, mount_identity(approval_), binding, marker_only);
            direct_binding_ = direct_role_binding(approval_, *direct_authority_);
        } else require(flock(fd(), LOCK_EX | LOCK_NB) == 0, StoreStatus::Unavailable);
        locked_ = true; verify();
    }
    [[nodiscard]] bool direct() const { return direct_; }
    [[nodiscard]] DirectObjectAuthority& authority() const {
        if (!direct_authority_) throw Failure{StoreStatus::Invalid};
        return *direct_authority_;
    }
    [[nodiscard]] const std::string& direct_binding() const { return direct_binding_; }
    [[nodiscard]] int fd() const { return fd_.get(); }
    [[nodiscard]] bool named_publication() const {
        return approval_.filesystem_type == static_cast<std::uint64_t>(ntfs3_magic);
    }
    void verify_file_mount(int file) const {
        struct statx sx{};
        require(statx(file, "", AT_EMPTY_PATH, STATX_MNT_ID_UNIQUE, &sx) == 0 &&
            (sx.stx_mask & STATX_MNT_ID_UNIQUE) != 0 && sx.stx_mnt_id == approval_.mount_id, StoreStatus::Unavailable);
    }
    void verify() const {
        require(locked_, StoreStatus::Unavailable);
        const Fd current(directory_fd(approval_.path));
        require(identify(fd(), approval_.path, approval_.development_overlay, direct_) == approval_ &&
            identify(current.get(), approval_.path, approval_.development_overlay, direct_) == approval_, StoreStatus::Unavailable);
    }
    // Only the manifest owner calls this. A new mount identity is allowed
    // only for the same filesystem and directory inode. Never use an unlocked FD.
    void rebind() {
        if (direct_) {
            Fd current(directory_fd(approval_.path));
            const auto actual = identify(current.get(), approval_.path, approval_.development_overlay, true);
            verify_direct_mount_class(current.get(), actual);
            require(actual.filesystem_type == approval_.filesystem_type, StoreStatus::Unavailable);
            if (locked_ && actual == approval_ && direct_authority_ &&
                direct_authority_->keys().status == StoreStatus::Ok) { verify(); return; }
            // The native marker, not an unstable FAT/FUSE inode number, binds
            // original media across remounts. Keep the pair's observed prefixes.
            locked_ = false;
            direct_authority_.reset();
            auto replacement = std::make_unique<DirectObjectAuthority>(authority_path_, approval_.path,
                false, approval_.development_overlay, raw_role_, !sealed_, mount_identity(actual), direct_binding_);
            require(direct_role_binding(actual, *replacement) == direct_binding_, StoreStatus::Unavailable);
            fd_ = std::move(current); approval_ = actual;
            direct_authority_ = std::move(replacement); locked_ = true; verify(); return;
        }
        Fd current(directory_fd(approval_.path));
        const auto actual = identify(current.get(), approval_.path, approval_.development_overlay);
        require(same_storage(approval_, actual), StoreStatus::Unavailable);
        if (locked_ && actual == approval_) { verify(); return; }
        // Release the old open-description lock before taking the new one.
        // If another owner wins, all access remains refused until exclusive reacquisition.
        locked_ = false;
        fd_ = std::move(current);
        require(flock(fd(), LOCK_EX | LOCK_NB) == 0, StoreStatus::Unavailable);
        locked_ = true; approval_ = actual; verify();
    }
    [[nodiscard]] bool writable() const {
        verify(); struct statvfs fs{};
        require(fstatvfs(fd(), &fs) == 0, StoreStatus::Unavailable);
        return (fs.f_flag & ST_RDONLY) == 0;
    }
    void space(std::uint64_t reserve, std::size_t bytes) const {
        verify(); struct statvfs fs{};
        if (fstatvfs(fd(), &fs) != 0 || fs.f_frsize == 0 || (fs.f_flag & ST_RDONLY) != 0)
            throw Failure{StoreStatus::Unavailable};
        const auto required = reserve + bytes;
        const auto blocks = required / fs.f_frsize + (required % fs.f_frsize != 0 ? 1U : 0U);
        require(fs.f_bavail >= blocks, StoreStatus::Capacity, "available byte capacity");
        require(inode_capacity_possible(approval_.filesystem_type,
            fs.f_files, fs.f_ffree, fs.f_favail) ||
            (direct_ && fs.f_files == 0 && fs.f_ffree == 0 && fs.f_favail == 0), StoreStatus::Capacity, "reported inode capacity");
    }
private:
    LocationApproval approval_;
    Fd fd_;
    bool locked_{};
    bool direct_{};
    std::string authority_path_, direct_binding_;
    bool raw_role_{}, sealed_{};
    std::unique_ptr<DirectObjectAuthority> direct_authority_;
};
bool generation_name(std::string_view name) {
    constexpr std::string_view prefix = ".knetsentry-generation-";
    return name.starts_with(prefix) && name.size() == prefix.size() + 32 &&
        name.substr(prefix.size()).find_first_not_of("0123456789abcdef") == name.npos;
}
constexpr char staging_name[] = ".knetsentry-stage";
int open_regular(const Location& loc, const char* name);
void verify_stage(const Location& loc, int fd);
std::vector<std::string> names(const Location& loc, bool generation_children = false) {
    loc.verify();
    if (loc.direct()) {
        require(!generation_children, StoreStatus::Invalid);
        auto keys = loc.authority().keys();
        require(keys.status == StoreStatus::Ok && keys.value.has_value(), keys.status);
        return std::move(keys.value.value());
    }
    const int fd = openat(loc.fd(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) { throw Failure{StoreStatus::Unavailable}; }
    auto* stream = fdopendir(fd);
    if (!stream) { close(fd); throw Failure{StoreStatus::IoError}; }
    const auto close_dir = [](DIR* value) { closedir(value); };
    const std::unique_ptr<DIR, decltype(close_dir)> dir(stream, close_dir);
    std::vector<std::string> result;
    while (true) {
        errno = 0; const auto* entry = readdir(dir.get());
        if (!entry) { require(errno == 0, StoreStatus::IoError); break; }
        const std::string_view name(entry->d_name);
        if (name == "." || name == "..") { continue; }
        // A staging inode is never an authoritative record or pending head.
        if (loc.named_publication() && name == staging_name) {
            const Fd stage(open_regular(loc, staging_name));
            verify_stage(loc, stage.get());
            continue;
        }
        if (generation_children && generation_name(name)) {
            struct open_how how{};
            how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
            how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
            const Fd child(static_cast<int>(syscall(SYS_openat2, loc.fd(), entry->d_name, &how, sizeof(how))));
            struct stat st{};
            require(fstat(child.get(), &st) == 0 && st.st_uid == geteuid() && (st.st_mode & 07777) == 0700);
            loc.verify_file_mount(child.get());
            continue;
        }
        require(result.size() < StoragePolicy::record_ceiling + 4);
        result.emplace_back(name);
    }
    return result;
}
int open_regular(const Location& loc, const char* name) {
    require(!loc.direct(), StoreStatus::Invalid);
    loc.verify();
    struct stat prior{};
    require(fstatat(loc.fd(), name, &prior, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(prior.st_mode) &&
        prior.st_uid == geteuid() && (prior.st_mode & 07777) == 0600 && prior.st_nlink == 1);
    struct open_how how{};
    how.flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
    return static_cast<int>(syscall(SYS_openat2, loc.fd(), name, &how, sizeof(how)));
}
std::string read_file(const Location& loc, const char* name, std::size_t cap) {
    if (loc.direct()) {
        loc.verify(); auto bytes = loc.authority().read(name);
        require(bytes.status == StoreStatus::Ok && bytes.value.has_value(), bytes.status);
        require(bytes.value.value().size() <= cap); return std::move(bytes.value.value());
    }
    const Fd fd(open_regular(loc, name));
    loc.verify_file_mount(fd.get());
    struct stat st{};
    require(fstat(fd.get(), &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0600 && st.st_nlink == 1 && st.st_size > 0 &&
        static_cast<std::uint64_t>(st.st_size) <= cap);
    std::string data(static_cast<std::size_t>(st.st_size), '\0');
    std::size_t offset{};
    while (offset < data.size()) {
        const auto n = read(fd.get(), data.data() + offset, data.size() - offset);
        if (n < 0 && errno == EINTR) { continue; }
        require(n > 0, StoreStatus::IoError); offset += static_cast<std::size_t>(n);
    }
    char extra{}; require(read(fd.get(), &extra, 1) == 0); loc.verify(); return data;
}
// Anonymous temporary inode: no abandoned partially written raw filename.
// Only the approved directory descriptor is used for publication.
StoreStatus publication_error(int error) {
    return error == ENOSPC || error == EDQUOT ? StoreStatus::Capacity : StoreStatus::IoError;
}
// Named staging is confined to verified private directories and NTFS3.
// It is not a fallback after uncertain publication. A reserved stage is never
// a committed filename; only the exact private single-link inode may be removed.
void verify_stage(const Location& loc, int fd) {
    loc.verify(); loc.verify_file_mount(fd);
    struct stat opened{}, current{};
    require(fstat(fd, &opened) == 0 && fstatat(loc.fd(), staging_name, &current, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISREG(opened.st_mode) && opened.st_uid == geteuid() && (opened.st_mode & 07777) == 0600 &&
        opened.st_nlink == 1 && opened.st_dev == current.st_dev && opened.st_ino == current.st_ino &&
        opened.st_mode == current.st_mode && current.st_nlink == 1);
}
void discard_stage(const Location& loc) {
    loc.verify(); struct stat st{};
    if (fstatat(loc.fd(), staging_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        require(errno == ENOENT, StoreStatus::Unavailable); return;
    }
    const Fd stage(open_regular(loc, staging_name));
    verify_stage(loc, stage.get());
    require(unlinkat(loc.fd(), staging_name, 0) == 0 && fsync(loc.fd()) == 0, StoreStatus::IoError);
    loc.verify();
}
template<class Prepare>
void publish_named(const Location& loc, const char* target, std::uint64_t reserve,
    std::size_t bytes, Prepare prepare) {
    discard_stage(loc);
    loc.space(reserve, bytes);
    const int temporary = openat(loc.fd(), staging_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (temporary < 0) throw Failure{publication_error(errno), "named staging create or sync"};
    const Fd fd(temporary);
    try {
        require(fchmod(fd.get(), 0600) == 0, StoreStatus::IoError, "named staging chmod");
        verify_stage(loc, fd.get());
        prepare(fd.get());
        if (fsync(fd.get()) != 0) throw Failure{publication_error(errno), "named staging create or sync"};
        verify_stage(loc, fd.get());
    } catch (const Failure&) {
        // No authoritative name has been published. Cleanup must itself succeed
        // before an allocation failure may be treated as a safe retry signal.
        verify_stage(loc, fd.get());
        discard_stage(loc);
        throw;
    }
    // Never overwrite an existing committed or pending object. A failed rename
    // or synchronization after this point is uncertain and not a capacity retry.
    require(syscall(SYS_renameat2, loc.fd(), staging_name, loc.fd(), target, RENAME_NOREPLACE) == 0,
        StoreStatus::IoError, "named staging non-replacing rename");
    const auto published_fd = open_regular(loc, target);
    if (published_fd < 0) throw Failure{StoreStatus::Unavailable};
    const Fd published(published_fd);
    loc.verify_file_mount(published.get());
    struct stat before{}, after{};
    require(fstat(fd.get(), &before) == 0 && fstat(published.get(), &after) == 0 &&
        before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
        S_ISREG(after.st_mode) && after.st_uid == geteuid() && (after.st_mode & 07777) == 0600 && after.st_nlink == 1);
    require(fsync(loc.fd()) == 0, StoreStatus::IoError, "named publication directory sync"); loc.verify();
}
void write_publication(int fd, std::string_view bytes) {
    std::size_t offset{};
    while (offset < bytes.size()) {
        const auto n = write(fd, bytes.data() + offset, bytes.size() - offset);
        if (n < 0 && errno == EINTR) { continue; }
        if (n <= 0) throw Failure{n < 0 ? publication_error(errno) : StoreStatus::IoError};
        offset += static_cast<std::size_t>(n);
    }
}
void publish(const Location& loc, const char* name, std::string_view bytes,
    std::uint64_t reserve, bool replace = false) {
    if (loc.direct()) {
        loc.space(reserve, bytes.size());
        const auto existing = loc.authority().read(name);
        require(existing.status == (replace ? StoreStatus::Ok : StoreStatus::NotFound),
            existing.status == StoreStatus::Ok || existing.status == StoreStatus::NotFound ? StoreStatus::IntegrityFailure : existing.status);
        const auto result = loc.authority().put(name, bytes, loc.authority().revision());
        require(result.status == StoreStatus::Ok && result.value.has_value(), result.status);
        loc.verify(); return;
    }
    if (loc.named_publication()) {
        const auto pending = std::string(name) + ".pending";
        const char* target = replace ? pending.c_str() : name;
        publish_named(loc, target, reserve, bytes.size(), [&](int fd) { write_publication(fd, bytes); });
        if (replace) {
            require(renameat(loc.fd(), target, loc.fd(), name) == 0 && fsync(loc.fd()) == 0, StoreStatus::IoError);
            loc.verify();
        }
        return;
    }
    loc.space(reserve, bytes.size());
    const auto temporary = openat(loc.fd(), ".", O_WRONLY | O_TMPFILE | O_CLOEXEC, 0600);
    if (temporary < 0) throw Failure{publication_error(errno)};
    const Fd fd(temporary);
    loc.verify_file_mount(fd.get());
    require(fchmod(fd.get(), 0600) == 0, StoreStatus::IoError);
    write_publication(fd.get(), bytes);
    if (fsync(fd.get()) != 0) throw Failure{publication_error(errno)};
    loc.verify();
    const auto source = "/proc/self/fd/" + std::to_string(fd.get());
    const auto pending = std::string(name) + ".pending";
    const char* target = replace ? pending.c_str() : name;
    if (linkat(AT_FDCWD, source.c_str(), loc.fd(), target, AT_SYMLINK_FOLLOW) != 0)
        throw Failure{publication_error(errno)};
    // Once a name exists, failure is uncertain, never an overflow retry signal.
    if (replace && renameat(loc.fd(), target, loc.fd(), name) != 0) {
        // Leave the unexpected pending file for explicit recovery, not deletion.
        throw Failure{StoreStatus::IoError};
    }
    require(fsync(loc.fd()) == 0, StoreStatus::IoError); loc.verify();
}
void synchronize_file(const Location& loc, const char* name) {
    if (loc.direct()) {
        loc.verify(); const auto result = loc.authority().synchronize(name);
        require(result == StoreStatus::Ok, result); loc.verify(); return;
    }
    const Fd fd(open_regular(loc, name)); loc.verify_file_mount(fd.get());
    require(fsync(fd.get()) == 0 && fsync(loc.fd()) == 0, StoreStatus::IoError); loc.verify();
}
// A physically allocated emergency extent is dedicated to an already published
// raw commitment. It is not evidence and is never used for ordinary admission.
constexpr char head_reserve_name[] = ".knetsentry-head-reserve";
constexpr std::size_t head_reserve_size = 64 * 1024;
bool has_head_reserve(const Location& loc) {
    loc.verify();
    struct stat st{};
    if (fstatat(loc.fd(), head_reserve_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        require(errno == ENOENT, StoreStatus::Unavailable); return false;
    }
    const Fd fd(open_regular(loc, head_reserve_name));
    loc.verify_file_mount(fd.get());
    require(fstat(fd.get(), &st) == 0 && st.st_size == static_cast<off_t>(head_reserve_size) &&
        st.st_blocks >= static_cast<blkcnt_t>(head_reserve_size / 512));
    return true;
}
void ensure_head_reserve(const Location& loc, std::uint64_t reserve) {
    if (has_head_reserve(loc)) return;
    if (loc.named_publication()) {
        publish_named(loc, head_reserve_name, reserve, head_reserve_size, [](int fd) {
            const int allocated = posix_fallocate(fd, 0, static_cast<off_t>(head_reserve_size));
            require(allocated == 0, publication_error(allocated));
            struct stat st{};
            require(fstat(fd, &st) == 0 && st.st_size == static_cast<off_t>(head_reserve_size) &&
                st.st_blocks >= static_cast<blkcnt_t>(head_reserve_size / 512), StoreStatus::Capacity);
        });
        require(has_head_reserve(loc), StoreStatus::IoError);
        return;
    }
    loc.space(reserve, head_reserve_size);
    const int temporary = openat(loc.fd(), ".", O_WRONLY | O_TMPFILE | O_CLOEXEC, 0600);
    if (temporary < 0) throw Failure{publication_error(errno)};
    const Fd fd(temporary);
    loc.verify_file_mount(fd.get());
    const int allocated = posix_fallocate(fd.get(), 0, static_cast<off_t>(head_reserve_size));
    require(allocated == 0, publication_error(allocated));
    require(fchmod(fd.get(), 0600) == 0 && fsync(fd.get()) == 0, StoreStatus::IoError);
    loc.verify();
    const auto source = "/proc/self/fd/" + std::to_string(fd.get());
    if (linkat(AT_FDCWD, source.c_str(), loc.fd(), head_reserve_name, AT_SYMLINK_FOLLOW) != 0)
        throw Failure{publication_error(errno)};
    require(fsync(loc.fd()) == 0 && has_head_reserve(loc), StoreStatus::IoError);
}
void release_head_reserve(const Location& loc) {
    require(has_head_reserve(loc), StoreStatus::Capacity);
    require(unlinkat(loc.fd(), head_reserve_name, 0) == 0 && fsync(loc.fd()) == 0, StoreStatus::IoError);
    loc.verify();
}
// Complete only an already validated replacement; never delete an ambiguous candidate.
void finish_pending(const Location& loc, const char* pending, const char* target,
    std::string_view previous, std::string_view candidate, std::size_t cap) {
    const Fd fd(open_regular(loc, pending));
    loc.verify_file_mount(fd.get());
    require(read_file(loc, target, cap) == previous && read_file(loc, pending, cap) == candidate);
    require(fsync(fd.get()) == 0, StoreStatus::IoError);
    loc.verify();
    require(renameat(loc.fd(), pending, loc.fd(), target) == 0 && fsync(loc.fd()) == 0, StoreStatus::IoError);
    loc.verify();
}
std::string hex(const unsigned char* data, std::size_t size) {
    constexpr std::string_view digits{"0123456789abcdef"}; std::string result;
    for (std::size_t i = 0; i < size; ++i) {
        result.push_back(digits[data[i] >> 4U]); result.push_back(digits[data[i] & 15U]);
    }
    return result;
}
std::string digest(std::string_view data) {
    std::array<unsigned char, 32> out{}; std::size_t size{};
    require(EVP_Q_digest(nullptr, "SHA256", nullptr, data.data(), data.size(), out.data(), &size) == 1 &&
        size == out.size(), StoreStatus::IoError);
    return hex(out.data(), out.size());
}
// statx mount IDs and device numbers can change across reconnect/boot.
// The filesystem ID, type and directory inode must remain the same.
std::string storage_binding(const LocationApproval& a) {
    return digest(std::to_string(a.filesystem_type) + ":" + std::to_string(a.filesystem_id[0]) + ":" +
        std::to_string(a.filesystem_id[1]) + ":" + std::to_string(a.inode));
}
bool direct_pin(std::string_view value) { return value.starts_with("d:"); }
bool valid_binding(std::string_view value) {
    if (direct_pin(value)) value.remove_prefix(2);
    return value.size() == 64 && value.find_first_not_of("0123456789abcdef") == value.npos;
}
std::string direct_role_binding(const LocationApproval& a, const DirectObjectAuthority& authority) {
    const auto marker = authority.media_binding();
    require(marker.status == StoreStatus::Ok && marker.value.has_value(), marker.status);
    return "d:" + digest("KNETSENTRY-DIRECT-BINDING-1\n" + std::to_string(a.filesystem_type) + '\n' + a.path + '\n' + marker.value.value());
}
std::string role_binding(const Location& loc, const LocationApproval& approval) {
    return loc.direct() ? loc.direct_binding() : storage_binding(approval);
}
std::string token() {
    std::array<unsigned char, 16> bytes{};
    require(getrandom(bytes.data(), bytes.size(), 0) == static_cast<ssize_t>(bytes.size()), StoreStatus::IoError);
    return hex(bytes.data(), bytes.size());
}
bool is_hex(std::string_view value, std::size_t size) {
    return value.size() == size && value.find_first_not_of("0123456789abcdef") == value.npos;
}
std::uint64_t number(std::string_view value) {
    std::uint64_t n{}; const auto result = std::from_chars(value.data(), value.data() + value.size(), n);
    require(result.ec == std::errc{} && result.ptr == value.data() + value.size() && std::to_string(n) == value);
    return n;
}
std::string take(std::string_view& view) {
    const auto pos = view.find('\n'); require(pos != view.npos);
    std::string result(view.substr(0, pos)); view.remove_prefix(pos + 1); return result;
}
std::string raw_name(EventId id) { return "event-" + std::to_string(id) + ".raw"; }
std::string encode(const RawInput& input, EventId id, const std::string& pair) {
    const auto body = std::string(input.mode == agent::JournalMode::NetworkObservation ?
        "KNETSENTRY-RAW-LIVE8-V1\n" : "KNETSENTRY-RAW-M610-V1\n") + pair + '\n' + std::to_string(id) + '\n' +
        std::to_string(input.received_ms) + '\n' + std::to_string(static_cast<unsigned>(input.mode)) + '\n' +
        std::string(input.binding) + '\n' + std::string(input.unit) + '\n' + std::string(input.canonical_row);
    return digest(body) + '\n' + body;
}
struct RawSet {
    explicit RawSet(const StoragePolicy& policy) : reference(policy) {}
    MemoryEventStore reference;
    std::vector<RawEvidence> records;
    std::size_t committed{};
    bool head_pending{};
};
std::string head_value(const std::string& pair, const std::vector<RawEvidence>& records, std::size_t count) {
    auto input = "KNETSENTRY-RAW-HEAD-V1\n" + pair + '\n';
    for (std::size_t i = 0; i < count; ++i) { input += records.at(i).integrity.value().sha256; }
    return std::to_string(count) + '\n' + digest(input);
}
std::unique_ptr<RawSet> load_raw(const Location& loc, const StoragePolicy& policy, const std::string& pair, bool generation_children = false, bool emergency_reserve = false) {
    auto files = names(loc, generation_children);
    if (emergency_reserve && std::erase(files, head_reserve_name) == 1) require(has_head_reserve(loc));
    const bool pending = std::erase(files, "head.pending") == 1;
    require(std::ranges::find(files, "store.id") != files.end() && std::ranges::find(files, "head") != files.end() && files.size() >= 2 && files.size() <= policy.record_limit + 2);
    require(read_file(loc, "store.id", 32) == pair);
    auto result = std::make_unique<RawSet>(policy);
    for (EventId id = 1; id <= files.size() - 2; ++id) {
        const auto name = raw_name(id);
        require(std::ranges::find(files, name) != files.end());
        const auto bytes = read_file(loc, name.c_str(), 4096);
        std::string_view view(bytes); const auto sha = take(view);
        require(is_hex(sha, 64) && digest(view) == sha);
        const auto format = take(view);
        require((format == "KNETSENTRY-RAW-M610-V1" || format == "KNETSENTRY-RAW-LIVE8-V1") && take(view) == pair);
        require(number(take(view)) == id); const auto received = number(take(view));
        const auto mode_number = number(take(view));
        require(format == "KNETSENTRY-RAW-LIVE8-V1" ? mode_number == 4 : mode_number <= 2);
        const auto mode = agent::decode_evidence_mode(static_cast<std::int64_t>(mode_number));
        const auto binding = take(view); const auto unit = take(view);
        const auto admission = result->reference.append({binding, unit, view, mode, received});
        require(admission.status == StoreStatus::Ok && admission.id == id);
        auto raw = result->reference.raw(id).value.value();
        raw.integrity = EvidenceIntegrity{sha, IntegrityOrigin::Admission};
        result->records.push_back(std::move(raw));
    }
    const auto head = read_file(loc, "head", 80);
    std::string_view head_view(head); const auto count = number(take(head_view));
    require(count <= result->records.size() && result->records.size() - count <= 1 &&
        head == head_value(pair, result->records, static_cast<std::size_t>(count)));
    result->committed = static_cast<std::size_t>(count);
    if (pending) {
        require(result->records.size() == result->committed + 1 &&
            read_file(loc, "head.pending", 80) == head_value(pair, result->records, result->records.size()));
        result->head_pending = true;
    }
    loc.verify(); return result;
}
constexpr char schema[] = "CREATE TABLE projection(id INTEGER PRIMARY KEY,sha TEXT NOT NULL,unit TEXT NOT NULL,mode INTEGER NOT NULL,received INTEGER NOT NULL,time_ms INTEGER NOT NULL,class_uid INTEGER NOT NULL,status_id INTEGER NOT NULL,activity_id INTEGER NOT NULL,mapping INTEGER NOT NULL) STRICT";
constexpr char network_schema[] = "CREATE TABLE network_observation(id INTEGER PRIMARY KEY,wire TEXT NOT NULL) STRICT";
constexpr char meta[] = "CREATE TABLE pairing(id TEXT PRIMARY KEY) STRICT";
constexpr char index_sql[] = "CREATE INDEX projection_search ON projection(unit,mode,status_id,time_ms,id)";
void sqlcheck(int rc) { require(rc == SQLITE_OK, rc == SQLITE_FULL ? StoreStatus::Capacity : StoreStatus::IntegrityFailure); }
class Db final {
public:
    explicit Db(bool scratch = false) {
        // An empty SQLite filename is a disposable private database. Only
        // domain-separated digests enter the startup uniqueness index.
        require(!scratch || sqlite3_compileoption_used("TEMP_STORE=3") == 0, StoreStatus::Unavailable);
        const auto rc = sqlite3_open_v2(scratch ? "" : ":memory:", &db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE, nullptr);
        if (rc != SQLITE_OK) { sqlite3_close(db); throw Failure{StoreStatus::IoError}; }
        try {
            sqlcheck(sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr));
            sqlcheck(sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr));
            sqlcheck(sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, nullptr));
            sqlite3_limit(db, SQLITE_LIMIT_ATTACHED, 0);
            sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 16384);
            sqlcheck(sqlite3_exec(db, scratch ?
                "PRAGMA temp_store=FILE; PRAGMA cache_size=-256; PRAGMA mmap_size=0; PRAGMA journal_mode=MEMORY; PRAGMA synchronous=OFF" :
                "PRAGMA temp_store=MEMORY", nullptr, nullptr, nullptr));
        } catch (...) { sqlite3_close(db); throw; }
    }
    ~Db() { sqlite3_close(db); }
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
    void exec(const char* text) const { sqlcheck(sqlite3_exec(db, text, nullptr, nullptr, nullptr)); }
    sqlite3* db{};
};
class Statement final {
public:
    Statement(const Db& db, const char* sql) {
        const auto rc = sqlite3_prepare_v2(db.db, sql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) { sqlite3_finalize(stmt); sqlcheck(rc); }
    }
    ~Statement() { sqlite3_finalize(stmt); }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    void text(int i, std::string_view s) const { sqlcheck(sqlite3_bind_text(stmt, i, s.data(), static_cast<int>(s.size()), SQLITE_TRANSIENT)); }
    void num(int i, std::uint64_t n) const { sqlcheck(sqlite3_bind_int64(stmt, i, static_cast<sqlite3_int64>(n))); }
    bool row() const { const auto rc = sqlite3_step(stmt); if (rc == SQLITE_ROW) { return true; } if (rc != SQLITE_DONE) { sqlcheck(rc); } return false; }
    std::string text(int i) const {
        require(sqlite3_column_type(stmt, i) == SQLITE_TEXT); const auto* p = sqlite3_column_text(stmt, i);
        const auto len = sqlite3_column_bytes(stmt, i); require(p && len >= 0 && len <= 2048);
        return {reinterpret_cast<const char*>(p), static_cast<std::size_t>(len)};
    }
    std::uint64_t num(int i) const {
        require(sqlite3_column_type(stmt, i) == SQLITE_INTEGER && sqlite3_column_int64(stmt, i) >= 0);
        return static_cast<std::uint64_t>(sqlite3_column_int64(stmt, i));
    }
private:
    sqlite3_stmt* stmt{};
};
std::array<std::uint64_t, 7> projection(const RawEvidence& raw) {
    const auto event = agent::normalize_event(raw.canonical_row, raw.binding, raw.unit, raw.mode);
    require(event.has_value());
    return {static_cast<std::uint64_t>(raw.mode), raw.received_ms, event->time_ms,
        static_cast<std::uint64_t>(event->class_uid), static_cast<std::uint64_t>(event->status_id),
        static_cast<std::uint64_t>(event->activity_id), static_cast<std::uint64_t>(event->mapping)};
}
constexpr char index_name[] = "projection.sqlite3";
constexpr char snapshot_name[] = "retention-index.v1";
constexpr std::size_t snapshot_cap = 128 * 1024;
struct IndexedRow { EventSummary summary; std::string binding_hash; };
std::vector<EventId> decode_index(std::string bytes, const std::string& pair, const RawSet& raw);
std::string index_binding_hash(std::string_view binding) {
    return digest("KNETSENTRY-INDEX-BINDING-1\n" + std::string(binding));
}
std::string snapshot_bytes(const RawSet& raw, const std::string& pair, const std::string& seal,
    std::string_view index_bytes) {
    require(raw.committed == raw.records.size() && !raw.head_pending && is_hex(seal, 64));
    require(decode_index(std::string(index_bytes), pair, raw).size() == raw.committed);
    const bool network = std::ranges::any_of(raw.records, [](const RawEvidence& record) {
        return record.mode == agent::JournalMode::NetworkObservation;
    });
    auto bytes = std::string(network ? "KNETSENTRY-SEALED-INDEX-2\n" : "KNETSENTRY-SEALED-INDEX-1\n") + pair + '\n' + seal + '\n' +
        digest(index_bytes) + '\n' + std::to_string(raw.committed) + '\n';
    const auto add = [&](std::uint64_t n) { bytes += std::to_string(n) + '\n'; };
    for (const auto& record : raw.records) {
        const auto normalized = agent::normalize_event(record.canonical_row, record.binding, record.unit, record.mode);
        require(normalized.has_value());
        const auto row = summarize_event(record, *normalized);
        add(row.id); add(row.time_ms); add(row.received_ms);
        add(static_cast<unsigned>(row.class_uid)); add(static_cast<unsigned>(row.activity_id));
        add(static_cast<unsigned>(row.status_id)); add(static_cast<unsigned>(row.mapping));
        add(static_cast<unsigned>(row.category)); add(static_cast<unsigned>(row.severity));
        add(static_cast<unsigned>(row.source_mode)); add(row.audit_type);
        bytes += row.source_unit + '\n' + index_binding_hash(record.binding) + '\n';
        if (network && row.source_mode == agent::JournalMode::NetworkObservation) {
            add(record.canonical_row.size()); bytes += record.canonical_row;
        }
    }
    require(bytes.size() <= snapshot_cap, StoreStatus::Capacity);
    return bytes;
}
// Decode only named wire values. Never construct an enum from untrusted
// integers, even temporarily: the different enum domains are not contiguous.
template <typename Enum, typename... Others>
Enum snapshot_enum(std::string_view& bytes, Enum first, Others... rest) {
    const auto value = number(take(bytes));
    for (const Enum allowed : {first, rest...}) {
        if (value == static_cast<std::uint64_t>(allowed)) return allowed;
    }
    throw Failure{StoreStatus::IntegrityFailure};
}
std::vector<IndexedRow> decode_snapshot(std::string_view bytes, const std::string& pair,
    const std::string& seal, std::string_view index_bytes, std::size_t limit) {
    const auto format = take(bytes);
    const bool network = format == "KNETSENTRY-SEALED-INDEX-2";
    require((network || format == "KNETSENTRY-SEALED-INDEX-1") && take(bytes) == pair && take(bytes) == seal &&
        take(bytes) == digest(index_bytes));
    const auto count = number(take(bytes)); require(count <= limit);
    std::vector<IndexedRow> rows;
    for (EventId id = 1; id <= count; ++id) {
        EventSummary row; row.id = number(take(bytes)); require(row.id == id);
        row.time_ms = number(take(bytes)); row.received_ms = number(take(bytes));
        require(row.received_ms != 0 && row.received_ms <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()));
        using C = agent::OcsfClass;
        using A = agent::OcsfActivity;
        using S = agent::OcsfStatus;
        using M = agent::MappingResult;
        using G = agent::OcsfCategory;
        using V = agent::OcsfSeverity;
        using J = agent::JournalMode;
        row.class_uid = snapshot_enum(bytes, C::Base, C::Authentication);
        row.activity_id = snapshot_enum(bytes, A::Unknown, A::Logon, A::Logoff);
        row.status_id = snapshot_enum(bytes, S::Unknown, S::Success, S::Failure);
        row.mapping = snapshot_enum(bytes, M::Classified, M::MetadataOnly, M::AuditTypeUnmapped, M::Redacted, M::Unclassified);
        row.category = snapshot_enum(bytes, G::Unknown, G::IdentityAndAccessManagement);
        row.severity = snapshot_enum(bytes, V::Unknown, V::Informational, V::Low, V::Medium, V::High, V::Critical, V::Fatal, V::Other);
        row.source_mode = network ? snapshot_enum(bytes, J::Metadata, J::Authentication, J::Audit, J::NetworkObservation) :
            snapshot_enum(bytes, J::Metadata, J::Authentication, J::Audit);
        row.audit_type = number(take(bytes)); row.source_unit = take(bytes);
        const auto binding_hash = take(bytes);
        if (row.source_mode == J::NetworkObservation) {
            const auto length = number(take(bytes));
            require(length > 0 && length <= 512 && length <= bytes.size());
            row.network = agent::parse_network_evidence(bytes.substr(0, static_cast<std::size_t>(length)));
            bytes.remove_prefix(static_cast<std::size_t>(length));
            require(row.network.has_value() && row.network->packet.observed_ms == row.time_ms &&
                row.source_unit == agent::network_source && row.class_uid == C::Base && row.activity_id == A::Unknown &&
                row.status_id == S::Unknown && row.mapping == M::MetadataOnly && row.category == G::Unknown &&
                row.severity == V::Unknown && row.audit_type == 0);
        }
        SearchQuery shape; shape.class_uid = row.class_uid; shape.activity = row.activity_id;
        shape.status_id = row.status_id; shape.mapping = row.mapping; shape.category = row.category;
        shape.severity = row.severity; shape.source_mode = row.source_mode; shape.source_unit = row.source_unit;
        require(valid_search_query(shape) && is_hex(binding_hash, 64) && !row.source_unit.empty());
        rows.push_back({std::move(row), binding_hash});
    }
    require(bytes.empty() && network == std::ranges::any_of(rows, [](const IndexedRow& row) {
        return row.summary.source_mode == agent::JournalMode::NetworkObservation;
    })); return rows;
}
bool snapshot_matches(const SearchQuery& q, const IndexedRow& row, const std::string& binding_hash) {
    const auto& e = row.summary;
    return (q.descending ? (q.after == 0 || e.id < q.after) : e.id > q.after) &&
        e.time_ms >= q.from_ms && e.time_ms <= q.through_ms &&
        e.received_ms >= q.received_from_ms && e.received_ms <= q.received_through_ms &&
        (binding_hash.empty() || row.binding_hash == binding_hash) &&
        (q.source_unit.empty() || q.source_unit == e.source_unit) &&
        (!q.source_mode || *q.source_mode == e.source_mode) && (!q.category || *q.category == e.category) &&
        (!q.severity || *q.severity == e.severity) && (!q.activity || *q.activity == e.activity_id) &&
        (!q.mapping || *q.mapping == e.mapping) && (!q.class_uid || *q.class_uid == e.class_uid) &&
        (!q.status_id || *q.status_id == e.status_id) && matches_network_filter(q.network, e.network);
}
SearchPage snapshot_search(const std::vector<IndexedRow>& rows, const SearchQuery& query,
    std::uint64_t revision) {
    SearchPage page; page.revision = revision;
    if (query.revision && *query.revision != revision) { page.status = StoreStatus::Stale; return page; }
    page.status = StoreStatus::Ok;
    const auto binding_hash = query.binding.empty() ? std::string{} : index_binding_hash(query.binding);
    for (std::size_t k = 0; k < rows.size(); ++k) {
        const auto& row = rows.at(query.descending ? rows.size() - 1 - k : k);
        if (!snapshot_matches(query, row, binding_hash)) continue;
        if (page.events.size() == query.limit) { page.more = true; break; }
        page.events.push_back(row.summary);
    }
    return page;
}
bool snapshot_shape(const DirectObjectReference& ref, bool direct) {
    if (ref.name.empty()) return ref.sha256.empty() && ref.bytes == 0;
    return is_hex(ref.sha256, 64) && ref.bytes > 0 && ref.bytes <= snapshot_cap &&
        (direct ? ref.name.starts_with("ks-object-") && is_hex(std::string_view(ref.name).substr(10), 32) : ref.name == snapshot_name);
}
std::string read_snapshot(const Location& loc, const DirectObjectReference& ref) {
    require(!ref.name.empty() && snapshot_shape(ref, loc.direct()));
    std::string bytes;
    if (loc.direct()) {
        auto result = loc.authority().read_index_snapshot(ref);
        require(result.status == StoreStatus::Ok && result.value.has_value(), result.status);
        bytes = std::move(*result.value);
    } else bytes = read_file(loc, ref.name.c_str(), snapshot_cap);
    require(bytes.size() == ref.bytes && digest(bytes) == ref.sha256);
    loc.verify(); return bytes;
}

std::size_t index_cap(const StoragePolicy& policy) { return policy.database_page_limit * StoragePolicy::page_bytes; }
void save_index(const Location& loc, const StoragePolicy& policy, std::uint64_t reserve,
    const std::string& pair, const RawSet& raw, const std::vector<EventId>& ids, bool replace) {
    Db db; db.exec("PRAGMA page_size=4096; PRAGMA temp_store=MEMORY");
    const auto cap = "PRAGMA max_page_count=" + std::to_string(policy.database_page_limit);
    db.exec(cap.c_str()); db.exec("BEGIN"); db.exec(schema); db.exec(meta); db.exec(index_sql);
    const bool network = std::ranges::any_of(ids, [&](EventId id) {
        return raw.records.at(static_cast<std::size_t>(id - 1)).mode == agent::JournalMode::NetworkObservation;
    });
    if (network) db.exec(network_schema);
    { Statement s(db, "INSERT INTO pairing VALUES(?1)"); s.text(1, pair); require(!s.row()); }
    for (const auto id : ids) {
        const auto& record = raw.records.at(static_cast<std::size_t>(id - 1));
        Statement s(db, "INSERT INTO projection VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)");
        s.num(1, id); s.text(2, record.integrity.value().sha256); s.text(3, record.unit);
        const auto values = projection(record);
        for (std::size_t i = 0; i < values.size(); ++i) { s.num(static_cast<int>(i) + 4, values[i]); }
        require(!s.row());
        if (record.mode == agent::JournalMode::NetworkObservation) {
            Statement n(db, "INSERT INTO network_observation VALUES(?1,?2)");
            n.num(1, id); n.text(2, record.canonical_row); require(!n.row());
        }
    }
    db.exec("COMMIT"); sqlite3_int64 length{};
    const std::unique_ptr<unsigned char, decltype(&sqlite3_free)> bytes(sqlite3_serialize(db.db, "main", &length, 0), sqlite3_free);
    require(bytes && length > 0 && static_cast<std::uint64_t>(length) <= index_cap(policy), StoreStatus::Capacity);
    publish(loc, index_name, {reinterpret_cast<const char*>(bytes.get()), static_cast<std::size_t>(length)}, reserve, replace);
}
std::vector<EventId> decode_index(std::string bytes, const std::string& pair, const RawSet& raw) {
    Db db; // Buffer outlives db. No SQLite filesystem pathname or sidecar access.
    sqlcheck(sqlite3_deserialize(db.db, "main", reinterpret_cast<unsigned char*>(bytes.data()),
        static_cast<sqlite3_int64>(bytes.size()), static_cast<sqlite3_int64>(bytes.size()), SQLITE_DESERIALIZE_READONLY));
    bool network = false;
    { Statement s(db, "SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name");
      require(s.row()); auto first = s.text(0);
      if (first == network_schema) { network = true; require(s.row()); first = s.text(0); }
      require(first == meta && s.row() && s.text(0) == schema && s.row() && s.text(0) == index_sql && !s.row()); }
    { Statement s(db, "PRAGMA integrity_check(1)"); require(s.row() && s.text(0) == "ok" && !s.row()); }
    { Statement s(db, "SELECT id FROM pairing"); require(s.row() && s.text(0) == pair && !s.row()); }
    std::vector<EventId> ids;
    Statement s(db, "SELECT id,sha,unit,mode,received,time_ms,class_uid,status_id,activity_id,mapping FROM projection ORDER BY id");
    while (s.row()) {
        const auto id = s.num(0); require(id > 0 && id <= raw.committed && (ids.empty() || ids.back() < id));
        const auto& record = raw.records.at(static_cast<std::size_t>(id - 1));
        require(s.text(1) == record.integrity.value().sha256 && s.text(2) == record.unit);
        const auto values = projection(record);
        for (std::size_t i = 0; i < values.size(); ++i) { require(s.num(static_cast<int>(i) + 3) == values[i]); }
        ids.push_back(id);
    }
    std::vector<EventId> network_ids;
    for (const auto id : ids) if (raw.records.at(static_cast<std::size_t>(id - 1)).mode == agent::JournalMode::NetworkObservation)
        network_ids.push_back(id);
    require(network == !network_ids.empty());
    if (network) {
        Statement rows(db, "SELECT id,wire FROM network_observation ORDER BY id");
        for (const auto id : network_ids) {
            require(rows.row() && rows.num(0) == id && rows.text(1) == raw.records.at(static_cast<std::size_t>(id - 1)).canonical_row);
        }
        require(!rows.row());
    }
    return ids;
}
void apply_index(RawSet& raw, const std::vector<EventId>& ids) {
    for (const auto id : ids) require(raw.reference.index(id).status == StoreStatus::Ok);
}
std::vector<EventId> load_index(const Location& loc, const StoragePolicy& policy, const std::string& pair, RawSet& raw, bool generation_children = false, bool sealed = false) {
    auto files = names(loc, generation_children);
    if (sealed && !loc.direct()) std::erase(files, snapshot_name);
    require(files == std::vector<std::string>{index_name});
    auto ids = decode_index(read_file(loc, index_name, index_cap(policy)), pair, raw);
    apply_index(raw, ids);
    loc.verify(); return ids;
}
// Finish only the original linked commitment, using its verified canonical head.
void recover_raw_head(const Location& loc, const std::string& pair, RawSet& raw, bool recover, bool emergency_reserve) {
    if (raw.committed != raw.records.size()) {
        require(!loc.direct(), StoreStatus::IntegrityFailure);
        require(recover, StoreStatus::Unavailable);
        const auto name = raw_name(raw.records.back().id);
        const Fd fd(open_regular(loc, name.c_str()));
        loc.verify_file_mount(fd.get());
        require(fsync(fd.get()) == 0 && fsync(loc.fd()) == 0, StoreStatus::IoError);
        const auto candidate = head_value(pair, raw.records, raw.records.size());
        if (raw.head_pending) {
            finish_pending(loc, "head.pending", "head",
                head_value(pair, raw.records, raw.committed), candidate, 80);
        } else {
            // Use the reserved space only to finish an existing raw commitment,
            // not for admission of any new evidence record.
            try { publish(loc, "head", candidate, 0, true); }
            catch (const Failure& error) {
                if (error.status != StoreStatus::Capacity || !emergency_reserve) throw;
                release_head_reserve(loc);
                publish(loc, "head", candidate, 0, true);
            }
        }
        raw.committed = raw.records.size();
    }
}
} // namespace
LocationApproval inspect_storage_location(const std::string& path, bool overlay) try {
    const Fd fd(directory_fd(path)); return identify(fd.get(), path, overlay);
} catch (const Failure&) { throw std::runtime_error("storage location rejected"); }
LocationApproval inspect_direct_storage_location(const std::string& path, bool overlay) try {
    const Fd fd(directory_fd(path)); const auto result = identify(fd.get(), path, overlay, true);
    verify_direct_mount_class(fd.get(), result); return result;
} catch (const Failure&) { throw std::runtime_error("direct storage location rejected"); }
SplitStorageConfig personal_storage_locations(const std::string& raw, const std::string& index, bool overlay) try {
    require(geteuid() != 0 && raw != index && !raw.starts_with(index + '/') &&
        !index.starts_with(raw + '/'), StoreStatus::Invalid);
    const Fd raw_fd(directory_fd(raw)), index_fd(directory_fd(index));
    const auto check = [overlay](const Fd& fd) {
        struct stat st{};
        struct statfs fs{};
        struct statvfs space{};
        require(fstat(fd.get(), &st) == 0 && S_ISDIR(st.st_mode) && fstatfs(fd.get(), &fs) == 0 &&
            (allowed_storage_filesystem(fs.f_type) || (overlay && fs.f_type == OVERLAYFS_SUPER_MAGIC)) &&
            fstatvfs(fd.get(), &space) == 0 && (space.f_flag & ST_RDONLY) == 0 &&
            faccessat(fd.get(), ".", R_OK | W_OK | X_OK, AT_EACCESS) == 0, StoreStatus::Unavailable);
        return st;
    };
    const auto r = check(raw_fd), i = check(index_fd);
    require(r.st_dev != i.st_dev || r.st_ino != i.st_ino, StoreStatus::Invalid);
    const auto present = [](const Fd& fd, const char* name) {
        struct stat st{};
        if (fstatat(fd.get(), name, &st, AT_SYMLINK_NOFOLLOW) == 0) return true;
        require(errno == ENOENT, StoreStatus::Unavailable);
        return false;
    };
    // If any legacy store marker exists, never fall back to a new child pair.
    if (present(raw_fd, "store.id") || present(raw_fd, "head") || present(index_fd, index_name)) {
        return {inspect_storage_location(raw, overlay), inspect_storage_location(index, overlay)};
    }
    const auto child = [overlay](const Fd& parent, const std::string& path, const char* name) {
        const auto full = path + '/' + name;
        require(agent::valid_journal_directory(full), StoreStatus::Invalid);
        if (mkdirat(parent.get(), name, 0700) == 0) {
            require(fsync(parent.get()) == 0, StoreStatus::IoError);
        } else { require(errno == EEXIST, StoreStatus::Unavailable); }
        struct open_how how{};
        how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
        how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
        const Fd fd(static_cast<int>(syscall(SYS_openat2, parent.get(), name, &how, sizeof(how))));
        const auto observed = identify(fd.get(), full, overlay);
        require(inspect_storage_location(full, overlay) == observed, StoreStatus::Unavailable);
        return observed;
    };
    return {child(raw_fd, raw, ".knetsentry-raw"), child(index_fd, index, ".knetsentry-index")};
} catch (const Failure&) { throw std::runtime_error("personal storage location unavailable"); }
namespace {
constexpr char direct_state_name[] = "direct.v1";
constexpr char direct_pending_name[] = "direct.v1.pending";
constexpr std::size_t direct_state_cap = 64 * 1024;
struct DirectState {
    bool atomic_raw_role{};
    std::uint64_t revision{};
    std::string predecessor, path_digest;
    DirectObjectReference marker;
    std::map<std::string, DirectObjectReference> entries;
};
bool logical_name(std::string_view name) {
    return !name.empty() && name.size() <= 64 && name != "." && name != ".." &&
        name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789._-") == name.npos;
}
bool direct_record_name(std::string_view name) {
    constexpr std::string_view prefix = "event-", suffix = ".raw";
    if (!name.starts_with(prefix) || !name.ends_with(suffix) || name.size() <= prefix.size() + suffix.size()) return false;
    const auto digits = name.substr(prefix.size(), name.size() - prefix.size() - suffix.size());
    return digits.size() <= 3 && digits.front() != '0' && digits.find_first_not_of("0123456789") == digits.npos &&
        number(std::string(digits)) <= StoragePolicy::record_ceiling;
}
std::string encode_ref(const DirectObjectReference& ref) {
    return ref.name + '\n' + ref.sha256 + '\n' + std::to_string(ref.bytes) + '\n';
}
DirectObjectReference decode_ref(std::string_view& body) {
    DirectObjectReference ref;
    ref.name = take(body); ref.sha256 = take(body); const auto size = number(take(body));
    require(ref.name.starts_with("ks-object-") && is_hex(std::string_view(ref.name).substr(10), 32) &&
        is_hex(ref.sha256, 64) && size > 0 && size <= DirectObjectDirectory::object_cap);
    ref.bytes = static_cast<std::size_t>(size); return ref;
}
std::string encode_direct_state(const DirectState& state) {
    auto body = std::string(state.atomic_raw_role ? "KNETSENTRY-DIRECT-RAW-V2\n" : "KNETSENTRY-DIRECT-V1\n") + std::to_string(state.revision) + '\n' + state.predecessor + '\n' +
        state.path_digest + '\n' + encode_ref(state.marker) + std::to_string(state.entries.size()) + '\n';
    for (const auto& [key, ref] : state.entries) body += key + '\n' + encode_ref(ref);
    return digest(body) + '\n' + body;
}
DirectState decode_direct_state(const std::string& bytes) {
    std::string_view body(bytes); const auto sha = take(body);
    require(is_hex(sha, 64) && digest(body) == sha);
    const auto format = take(body);
    require(format == "KNETSENTRY-DIRECT-V1" || format == "KNETSENTRY-DIRECT-RAW-V2");
    DirectState state; state.atomic_raw_role = format == "KNETSENTRY-DIRECT-RAW-V2"; state.revision = number(take(body)); state.predecessor = take(body); state.path_digest = take(body);
    require((state.revision == 0 ? state.predecessor == "-" : is_hex(state.predecessor, 64)) && is_hex(state.path_digest, 64));
    state.marker = decode_ref(body); const auto count = number(take(body));
    require(count <= DirectObjectAuthority::entry_limit && count <= state.revision && (!state.atomic_raw_role || count == state.revision));
    std::vector<std::string> objects{state.marker.name};
    for (std::uint64_t i = 0; i < count; ++i) {
        const auto key = take(body); require(logical_name(key));
        auto ref = decode_ref(body);
        require(std::ranges::find(objects, ref.name) == objects.end());
        objects.push_back(ref.name);
        require(state.entries.emplace(key, std::move(ref)).second);
    }
    if (state.atomic_raw_role) {
        require(count <= StoragePolicy::record_ceiling + 2);
        if (count >= 1) require(state.entries.contains("store.id"));
        if (count >= 2) require(state.entries.contains("head"));
        for (EventId id = 1; count >= 2 && id <= count - 2; ++id) require(state.entries.contains(raw_name(id)));
    }
    require(body.empty() && encode_direct_state(state) == bytes);
    return state;
}
LocationApproval direct_control(const std::string& state_path, const std::string& media_path, bool overlay) {
    require(state_path != media_path && !state_path.starts_with(media_path + '/') &&
        !media_path.starts_with(state_path + '/'), StoreStatus::Invalid);
    const auto result = inspect_storage_location(state_path, overlay);
    // The authority itself must use the accepted native atomic publication path.
    require(result.filesystem_type != static_cast<std::uint64_t>(ntfs3_magic), StoreStatus::Invalid);
    return result;
}
} // namespace
struct DirectObjectAuthority::Impl {
    Location control;
    DirectObjectDirectory media;
    DirectState state;
    std::string committed;
    bool poisoned{}, marker_only{};
    explicit Impl(const std::string& local, const std::string& remote, bool initialize, bool overlay, bool atomic_raw_role, bool recover_pending, std::optional<DirectMountIdentity> expected, const std::string& expected_binding, bool marker_only_mode)
        : control(direct_control(local, remote, overlay)), media(remote, expected), marker_only(marker_only_mode) {
        require(!marker_only || (!initialize && !recover_pending && !expected_binding.empty()), StoreStatus::Invalid);
        const auto files = names(control);
        if (initialize) {
            require(expected_binding.empty(), StoreStatus::Invalid);
            require(files.empty(), StoreStatus::Invalid);
            const auto marker = media.prepare("KNETSENTRY-DIRECT-MEDIA-V1\n" + token());
            require(marker.status == StoreStatus::Ok && marker.value.has_value(), marker.status);
            state.atomic_raw_role = atomic_raw_role; state.path_digest = digest(remote); state.predecessor = "-"; state.marker = marker.value.value();
            committed = encode_direct_state(state);
            publish(control, direct_state_name, committed, 0);
        } else {
            require(files.size() == 1 || files.size() == 2);
            require(std::ranges::find(files, direct_state_name) != files.end());
            committed = read_file(control, direct_state_name, direct_state_cap);
            state = decode_direct_state(committed);
            require(state.path_digest == digest(remote) && state.atomic_raw_role == atomic_raw_role, StoreStatus::Unavailable);
            if (!expected_binding.empty()) {
                if (!expected) throw Failure{StoreStatus::Invalid};
                require(expected_binding == "d:" + digest("KNETSENTRY-DIRECT-BINDING-1\n" + std::to_string(expected->filesystem_type) + '\n' + remote + '\n' + digest(encode_ref(state.marker))), StoreStatus::Unavailable);
            }
            if (marker_only) { require(files.size() == 1); verify_marker(state); }
            else verify_media(state);
            if (files.size() == 2) {
                require(recover_pending, StoreStatus::Unavailable);
                require(std::ranges::find(files, direct_pending_name) != files.end());
                const auto candidate = read_file(control, direct_pending_name, direct_state_cap);
                const auto decoded = decode_direct_state(candidate);
                require(state.revision != std::numeric_limits<std::uint64_t>::max() && decoded.revision == state.revision + 1 &&
                    decoded.predecessor == digest(committed) && decoded.path_digest == state.path_digest && decoded.marker == state.marker &&
                    decoded.atomic_raw_role == state.atomic_raw_role);
                // One ordinary replacement, or one new raw record together
                // with its replacement head. No removed entries are allowed.
                std::vector<std::string> changed, added;
                for (const auto& [key, ref] : state.entries) {
                    const auto found = decoded.entries.find(key);
                    require(found != decoded.entries.end());
                    if (found->second != ref) changed.push_back(key);
                }
                for (const auto& [key, ref] : decoded.entries) {
                    static_cast<void>(ref);
                    if (!state.entries.contains(key)) added.push_back(key);
                }
                if (state.atomic_raw_role) {
                    if (state.revision < 2) {
                        require(changed.empty() && added == std::vector<std::string>{state.revision == 0 ? "store.id" : "head"});
                    } else {
                        require(changed == std::vector<std::string>{"head"} && added == std::vector<std::string>{raw_name(state.revision - 1)});
                    }
                } else require(changed.size() + added.size() == 1);
                verify_media(decoded);
                finish_pending(control, direct_pending_name, direct_state_name, committed, candidate, direct_state_cap);
                state = decoded; committed = candidate;
            }
        }
        verify_control();
        if (marker_only) verify_marker(state); else verify_media(state);
        // If rename succeeded but its directory synchronization failed, an
        // explicit reopen must establish durability before exposing the head.
        const Fd head(open_regular(control, direct_state_name));
        control.verify_file_mount(head.get());
        require(fsync(head.get()) == 0 && fsync(control.fd()) == 0, StoreStatus::IoError);
        verify_control();
    }
    std::uint64_t commit(DirectState candidate) {
        ++candidate.revision; candidate.predecessor = digest(committed);
        const auto bytes = encode_direct_state(candidate); require(bytes.size() <= direct_state_cap, StoreStatus::Capacity);
        verify_control(); verify_media(candidate);
        poisoned = true;
        try { publish(control, direct_state_name, bytes, 0, true); }
        catch (const Failure& e) { throw Failure{e.status == StoreStatus::Capacity ? StoreStatus::IoError : e.status}; }
        state = std::move(candidate); committed = bytes;
        verify_control(true); verify_media(state); poisoned = false;
        return state.revision;
    }
    void verify_control(bool after_publish = false) const {
        require(!poisoned || after_publish, StoreStatus::Unavailable);
        const auto files = names(control);
        require(files == std::vector<std::string>{direct_state_name} &&
            read_file(control, direct_state_name, direct_state_cap) == committed);
    }
    void verify_marker(const DirectState& value) const {
        const auto marker = media.read(value.marker);
        require(marker.status == StoreStatus::Ok && marker.value.has_value(), marker.status);
        const std::string_view text = marker.value.value();
        constexpr std::string_view tag = "KNETSENTRY-DIRECT-MEDIA-V1\n";
        require(text.starts_with(tag) && is_hex(text.substr(tag.size()), 32));
    }
    void verify_media(const DirectState& value) const {
        require(!marker_only, StoreStatus::Unavailable);
        verify_marker(value);
        for (const auto& [key, ref] : value.entries) {
            static_cast<void>(key);
            const auto object = media.read(ref);
            require(object.status == StoreStatus::Ok && object.value.has_value(), object.status);
        }
    }
};
DirectObjectAuthority::DirectObjectAuthority(const std::string& state_path, const std::string& media_path,
    bool initialize, bool overlay, bool atomic_raw_role, bool recover_pending, std::optional<DirectMountIdentity> expected, std::string expected_binding, bool marker_only) try
    : impl_(std::make_unique<Impl>(state_path, media_path, initialize, overlay, atomic_raw_role, recover_pending, expected, expected_binding, marker_only)) {}
catch (const Failure& e) { throw std::runtime_error(std::string("direct object authority rejected: ") + activation_status(e.status)); }
DirectObjectAuthority::~DirectObjectAuthority() = default;
std::uint64_t DirectObjectAuthority::revision() const { return impl_->state.revision; }
ReadResult<std::string> DirectObjectAuthority::media_binding() const try {
    impl_->verify_control();
    const auto marker = impl_->media.read(impl_->state.marker);
    require(marker.status == StoreStatus::Ok && marker.value.has_value(), marker.status);
    return {StoreStatus::Ok, digest(encode_ref(impl_->state.marker))};
} catch (const Failure& e) { return {e.status, std::nullopt}; }
ReadResult<std::string> DirectObjectAuthority::retention_marker() const try {
    impl_->verify_control(); impl_->verify_marker(impl_->state);
    return {StoreStatus::Ok, impl_->state.marker.name};
} catch (const Failure& e) { return {e.status, std::nullopt}; }
ReadResult<std::uint64_t> DirectObjectAuthority::put(std::string_view logical, std::string_view data,
    std::uint64_t expected_revision) try {
    require(logical_name(logical) && !data.empty() && data.size() <= DirectObjectDirectory::object_cap, StoreStatus::Invalid);
    impl_->verify_control();
    require(expected_revision == impl_->state.revision, StoreStatus::Stale);
    require(impl_->state.revision < std::numeric_limits<std::uint64_t>::max(), StoreStatus::Exhausted);
    const std::string key(logical);
    if (impl_->state.atomic_raw_role) require((impl_->state.revision == 0 && key == "store.id") ||
        (impl_->state.revision == 1 && key == "head"), StoreStatus::Invalid);
    require(impl_->state.entries.contains(key) || impl_->state.entries.size() < entry_limit, StoreStatus::Capacity);
    impl_->verify_media(impl_->state);
    const auto object = impl_->media.prepare(data);
    require(object.status == StoreStatus::Ok && object.value.has_value(), object.status);
    auto candidate = impl_->state; candidate.entries.insert_or_assign(key, object.value.value());
    return {StoreStatus::Ok, impl_->commit(std::move(candidate))};
} catch (const Failure& e) { return {e.status, std::nullopt}; }
ReadResult<std::string> DirectObjectAuthority::read(std::string_view logical) const try {
    require(logical_name(logical), StoreStatus::Invalid);
    impl_->verify_control(); impl_->verify_media(impl_->state);
    const auto found = impl_->state.entries.find(std::string(logical));
    if (found == impl_->state.entries.end()) return {StoreStatus::NotFound, std::nullopt};
    return impl_->media.read(found->second);
} catch (const Failure& e) { return {e.status, std::nullopt}; }
ReadResult<std::vector<std::string>> DirectObjectAuthority::keys() const try {
    impl_->verify_control(); impl_->verify_media(impl_->state);
    std::vector<std::string> result;
    for (const auto& [key, ref] : impl_->state.entries) { static_cast<void>(ref); result.push_back(key); }
    return {StoreStatus::Ok, std::move(result)};
} catch (const Failure& e) { return {e.status, std::nullopt}; }
StoreStatus DirectObjectAuthority::synchronize(std::string_view logical) const try {
    impl_->verify_control(); impl_->verify_media(impl_->state);
    const auto found = impl_->state.entries.find(std::string(logical));
    require(found != impl_->state.entries.end(), StoreStatus::NotFound);
    const auto status = impl_->media.synchronize(found->second); require(status == StoreStatus::Ok, status);
    const auto marker = impl_->media.synchronize(impl_->state.marker); require(marker == StoreStatus::Ok, marker);
    const Fd head(open_regular(impl_->control, direct_state_name));
    impl_->control.verify_file_mount(head.get());
    require(fsync(head.get()) == 0 && fsync(impl_->control.fd()) == 0, StoreStatus::IoError);
    impl_->verify_control(); impl_->verify_media(impl_->state); return StoreStatus::Ok;
} catch (const Failure& e) { return e.status; }
ReadResult<DirectObjectReference> DirectObjectAuthority::prepare_index_snapshot(std::string_view data) try {
    require(!impl_->state.atomic_raw_role && !data.empty() && data.size() <= snapshot_cap, StoreStatus::Invalid);
    impl_->verify_control(); impl_->verify_media(impl_->state);
    auto result = impl_->media.prepare(data);
    impl_->verify_control(); impl_->verify_media(impl_->state); return result;
} catch (const Failure& e) { return {e.status, std::nullopt}; }
ReadResult<std::string> DirectObjectAuthority::read_index_snapshot(const DirectObjectReference& ref) const try {
    require(!impl_->state.atomic_raw_role && snapshot_shape(ref, true), StoreStatus::Invalid);
    impl_->verify_control(); impl_->verify_media(impl_->state);
    auto result = impl_->media.read(ref);
    impl_->verify_control(); return result;
} catch (const Failure& e) { return {e.status, std::nullopt}; }
StoreStatus DirectObjectAuthority::synchronize_index_snapshot(const DirectObjectReference& ref) const try {
    require(!impl_->state.atomic_raw_role && snapshot_shape(ref, true), StoreStatus::Invalid);
    impl_->verify_control(); impl_->verify_media(impl_->state);
    const auto result = impl_->media.synchronize(ref);
    impl_->verify_control(); return result;
} catch (const Failure& e) { return e.status; }
ReadResult<std::uint64_t> DirectObjectAuthority::put_raw(std::string_view record,
    std::string_view data, std::string_view head, std::uint64_t expected_revision) try {
    require(direct_record_name(record) && !data.empty() && data.size() <= 4096 && !head.empty() && head.size() <= 80, StoreStatus::Invalid);
    impl_->verify_control();
    require(expected_revision == impl_->state.revision, StoreStatus::Stale);
    require(impl_->state.revision < std::numeric_limits<std::uint64_t>::max(), StoreStatus::Exhausted);
    const std::string key(record);
    require(impl_->state.atomic_raw_role && impl_->state.revision >= 2 &&
        key == raw_name(impl_->state.revision - 1) && !impl_->state.entries.contains(key) &&
        impl_->state.entries.contains("head"), StoreStatus::Invalid);
    require(impl_->state.entries.size() < entry_limit, StoreStatus::Capacity);
    impl_->verify_media(impl_->state);
    const auto object = impl_->media.prepare(data);
    require(object.status == StoreStatus::Ok && object.value.has_value(), object.status);
    const auto next_head = impl_->media.prepare(head);
    require(next_head.status == StoreStatus::Ok && next_head.value.has_value(), next_head.status);
    auto candidate = impl_->state;
    candidate.entries.emplace(key, object.value.value());
    candidate.entries.insert_or_assign("head", next_head.value.value());
    return {StoreStatus::Ok, impl_->commit(std::move(candidate))};
} catch (const Failure& e) { return {e.status, std::nullopt}; }
namespace {
SplitStorageConfig validate_direct_pair(const SplitStorageConfig& c, SplitOpenMode mode) {
    if (c.raw_authority.empty() && c.index_authority.empty()) return c;
    require((mode == SplitOpenMode::CreateNew || mode == SplitOpenMode::Existing) &&
        (c.raw_authority.empty() || (!c.head_reserve && !c.raw_generation_children)) &&
        (c.index_authority.empty() || !c.index_generation_children) &&
        (c.expected_seal.empty() || mode == SplitOpenMode::Existing) &&
        valid_storage_policy(c.policy) && c.policy.retention_ms == 0 && c.reserve_bytes <= (std::uint64_t{1} << 50U) &&
        !(c.raw.device == c.index.device && c.raw.inode == c.index.inode) &&
        (mode != SplitOpenMode::CreateNew || c.expected_pair.empty()), StoreStatus::Invalid);
    std::vector<std::string> paths{c.raw.path, c.index.path};
    for (const auto& control : {c.raw_authority, c.index_authority}) if (!control.empty()) paths.push_back(control);
    for (std::size_t i = 0; i < paths.size(); ++i) for (std::size_t j = i + 1; j < paths.size(); ++j) {
        require(paths[i] != paths[j] && !paths[i].starts_with(paths[j] + '/') && !paths[j].starts_with(paths[i] + '/'), StoreStatus::Invalid);
    }
    // Detect aliasing by actual inode/device before either role initializes.
    std::vector<std::pair<std::uint64_t, std::uint64_t>> identities;
    for (const auto& path : paths) {
        const Fd fd(directory_fd(path)); struct stat st{};
        require(fstat(fd.get(), &st) == 0 && S_ISDIR(st.st_mode), StoreStatus::Unavailable);
        const auto identity = std::pair{static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino)};
        require(std::ranges::find(identities, identity) == identities.end(), StoreStatus::Invalid);
        identities.push_back(identity);
    }
    for (const auto& control : {c.raw_authority, c.index_authority}) if (!control.empty()) {
        const auto approval = inspect_storage_location(control, c.raw.development_overlay && c.index.development_overlay);
        require(approval.filesystem_type != static_cast<std::uint64_t>(ntfs3_magic), StoreStatus::Invalid);
    }
    return c;
}
} // namespace
struct SplitEventStore::Impl {
    SplitStorageConfig config;
    Location raw_location;
    std::unique_ptr<Location> index_location;
    std::string pair;
    mutable std::vector<std::string> observed;
    mutable std::vector<EventId> observed_index;
    explicit Impl(const SplitStorageConfig& c, SplitOpenMode mode) : config(validate_direct_pair(c, mode)),
        raw_location(c.raw, c.raw_authority, mode == SplitOpenMode::CreateNew, true, !c.expected_seal.empty(), c.raw_authority.empty() ? std::string{} : c.raw_media_binding),
        index_location(std::make_unique<Location>(c.index, c.index_authority, mode == SplitOpenMode::CreateNew, false, !c.expected_seal.empty(), c.index_authority.empty() ? std::string{} : c.index_media_binding)) {
        require((c.raw_media_binding.empty() || role_binding(raw_location, c.raw) == c.raw_media_binding) &&
            (c.index_media_binding.empty() || role_binding(*index_location, c.index) == c.index_media_binding), StoreStatus::Unavailable);
        require(valid_storage_policy(c.policy) && c.policy.retention_ms == 0 && c.reserve_bytes <= (std::uint64_t{1} << 50U) &&
            !(c.raw.device == c.index.device && c.raw.inode == c.index.inode) &&
            !c.raw.path.starts_with(c.index.path + '/') && !c.index.path.starts_with(c.raw.path + '/'), StoreStatus::Invalid);
        require(c.expected_seal.empty() || (mode == SplitOpenMode::Existing && is_hex(c.expected_seal, 64)), StoreStatus::Invalid);
        require(snapshot_shape(c.index_snapshot, index_location->direct()) &&
            (c.index_snapshot.name.empty() || !c.expected_seal.empty()), StoreStatus::Invalid);
        if (mode == SplitOpenMode::OpenOrCreate) {
            require(c.expected_pair.empty(), StoreStatus::Invalid);
            mode = names(raw_location).empty() && names(*index_location).empty()
                ? SplitOpenMode::CreateNew : SplitOpenMode::Existing;
        }
        if (mode == SplitOpenMode::ResumeInitial) {
            // Only a manifest-bound, never-admitted pair may be completed.
            require(is_hex(c.expected_pair, 32), StoreStatus::Invalid);
            pair = c.expected_pair;
            auto raw_files = names(raw_location); std::ranges::sort(raw_files);
            const auto index_files = names(*index_location);
            require(raw_files.empty() || raw_files == std::vector<std::string>{"store.id"} ||
                raw_files == std::vector<std::string>{"head", "store.id"});
            require(index_files.empty() || (raw_files.size() == 2 && index_files == std::vector<std::string>{index_name}));
            const RawSet empty(c.policy);
            const auto head = head_value(pair, empty.records, 0);
            if (raw_files.empty()) publish(raw_location, "store.id", pair, c.reserve_bytes);
            else require(read_file(raw_location, "store.id", 32) == pair);
            if (raw_files.size() < 2) publish(raw_location, "head", head, c.reserve_bytes);
            else require(read_file(raw_location, "head", 80) == head);
            if (index_files.empty()) save_index(*index_location, c.policy, c.reserve_bytes, pair, empty, {}, false);
            else require(decode_index(read_file(*index_location, index_name, index_cap(c.policy)), pair, empty).empty());
            mode = SplitOpenMode::Existing;
        }
        if (mode == SplitOpenMode::CreateNew) {
            require(c.expected_pair.empty() && names(raw_location).empty() && names(*index_location).empty(), StoreStatus::Invalid);
            raw_location.space(c.reserve_bytes, 32); index_location->space(c.reserve_bytes, index_cap(c.policy));
            pair = token(); publish(raw_location, "store.id", pair, c.reserve_bytes);
            const RawSet raw(c.policy); publish(raw_location, "head", head_value(pair, raw.records, 0), c.reserve_bytes);
            save_index(*index_location, c.policy, c.reserve_bytes, pair, raw, {}, false);
        } else {
            require(mode == SplitOpenMode::Existing, StoreStatus::Invalid);
            pair = read_file(raw_location, "store.id", 32); require(is_hex(pair, 32));
            require(c.expected_pair.empty() || c.expected_pair == pair);
        }
        if (!config.expected_seal.empty()) {
            require(mode == SplitOpenMode::Existing && is_hex(config.expected_seal, 64));
            require(seal() == config.expected_seal);
        } else {
            auto raw = load_raw(raw_location, config.policy, pair, config.raw_generation_children, config.head_reserve);
            static_cast<void>(read_index(*raw, true));
            static_cast<void>(load(true));
        }
    }
    [[nodiscard]] std::string seal_value(const RawSet& raw) const {
        require(raw.committed == raw.records.size() && !raw.head_pending);
        return digest("KNETSENTRY-SEALED-PAIR-1\n" + pair + '\n' + role_binding(raw_location, config.raw) + '\n' +
            role_binding(*index_location, config.index) + '\n' + head_value(pair, raw.records, raw.committed));
    }
    [[nodiscard]] std::string seal() const {
        auto raw = load();
        const auto ids = read_index(*raw);
        require(ids.size() == raw->committed, StoreStatus::IndexPending);
        return seal_value(*raw);
    }
    [[nodiscard]] std::vector<EventId> read_index(RawSet& raw, bool recover = false) const {
        if (!config.expected_seal.empty()) recover = false;
        auto files = names(*index_location, config.index_generation_children);
        std::ranges::sort(files);
        auto ids = std::vector<EventId>{};
        if (recover && files == std::vector<std::string>{index_name, "projection.sqlite3.pending"}) {
            const auto cap = index_cap(config.policy);
            const auto previous = read_file(*index_location, index_name, cap);
            const auto candidate = read_file(*index_location, "projection.sqlite3.pending", cap);
            const auto old_ids = decode_index(previous, pair, raw);
            ids = decode_index(candidate, pair, raw);
            require(std::includes(old_ids.begin(), old_ids.end(), observed_index.begin(), observed_index.end()) &&
                ids.size() == old_ids.size() + 1 && std::includes(ids.begin(), ids.end(), old_ids.begin(), old_ids.end()));
            finish_pending(*index_location, "projection.sqlite3.pending", index_name, previous, candidate, cap);
            apply_index(raw, ids);
        } else {
            ids = load_index(*index_location, config.policy, pair, raw, config.index_generation_children, !config.expected_seal.empty());
        }
        require(std::includes(ids.begin(), ids.end(), observed_index.begin(), observed_index.end()));
        if (!config.expected_seal.empty()) {
            require(seal_value(raw) == config.expected_seal && ids.size() == raw.committed);
            const bool orphan = !index_location->direct() && std::ranges::find(files, snapshot_name) != files.end();
            if (!config.index_snapshot.name.empty() || orphan) {
                const auto expected = snapshot_bytes(raw, pair, config.expected_seal,
                    read_file(*index_location, index_name, index_cap(config.policy)));
                if (!config.index_snapshot.name.empty()) require(read_snapshot(*index_location, config.index_snapshot) == expected);
                else require(read_file(*index_location, snapshot_name, snapshot_cap) == expected);
            }
        }
        observed_index = ids; return ids;
    }
    [[nodiscard]] std::unique_ptr<RawSet> load(bool recover = false) const {
        auto raw = load_raw(raw_location, config.policy, pair, config.raw_generation_children, config.head_reserve);
        require(raw->records.size() >= observed.size());
        std::vector<std::string> digests;
        for (const auto& record : raw->records) { digests.push_back(record.integrity.value().sha256); }
        require(std::equal(observed.begin(), observed.end(), digests.begin()));
        if (!config.expected_seal.empty()) {
            require(seal_value(*raw) == config.expected_seal);
            recover = false;
        }
        recover_raw_head(raw_location, pair, *raw, recover, config.head_reserve);
        observed = std::move(digests); return raw;
    }
};
SplitEventStore::SplitEventStore(const SplitStorageConfig& config, SplitOpenMode mode) try
    : impl_(std::make_unique<Impl>(config, mode)) {} catch (const Failure& error) {
        throw std::runtime_error(std::string("split storage activation rejected: ") +
            activation_status(error.status) + " (" + error.operation + ')');
    }
SplitEventStore::~SplitEventStore() = default;
void SplitEventStore::relocate_projection(const LocationApproval& destination, bool create, bool missing_index,
    const std::string& authority, const std::string& binding) {
    auto raw = impl_->load(missing_index);
    if (!missing_index) {
        const auto previous = impl_->read_index(*raw);
        require(previous.size() < raw->committed, StoreStatus::Invalid);
    }

    auto updated = destination;
    auto replacement = std::make_unique<Location>(destination, authority, create, false, false, authority.empty() ? std::string{} : binding);
    require(binding.empty() || role_binding(*replacement, destination) == binding, StoreStatus::Unavailable);
    std::vector<EventId> ids;
    for (EventId id = 1; id <= raw->committed; ++id) ids.push_back(id);
    if (create) {
        require(names(*replacement).empty(), StoreStatus::Invalid);
        replacement->space(impl_->config.reserve_bytes, index_cap(impl_->config.policy));
        save_index(*replacement, impl_->config.policy, impl_->config.reserve_bytes, impl_->pair, *raw, ids, false);
    }
    // Read through the normal projection verifier, with a fresh raw reference.
    auto verified = impl_->load();
    require(load_index(*replacement, impl_->config.policy, impl_->pair, *verified) == ids);
    synchronize_file(*replacement, index_name);
    replacement->verify(); impl_->raw_location.verify();
    impl_->config.index = std::move(updated);
    impl_->config.index_authority = authority;
    impl_->config.index_media_binding = role_binding(*replacement, destination);
    impl_->config.index_generation_children = false;
    impl_->observed_index = std::move(ids);
    impl_->index_location = std::move(replacement);
}

std::string SplitEventStore::pair_id() const { return impl_->pair; }
ReadResult<SplitCapacity> SplitEventStore::capacity() const try {
    auto raw = impl_->load(true);
    static_cast<void>(impl_->read_index(*raw, true));
    const auto usage = raw->reference.usage();
    require(usage.status == StoreStatus::Ok && usage.value.has_value());
    const auto& policy = impl_->config.policy;
    const auto available = [&](const Location& loc, std::size_t bytes) {
        try { if (!loc.writable()) { require(impl_->config.head_reserve || loc.direct(), StoreStatus::Unavailable); return false; } loc.space(impl_->config.reserve_bytes, bytes); return true; }
        catch (const Failure& e) { if (e.status == StoreStatus::Capacity) return false; throw; }
    };
    // Conservative publication-space check; index replacement must fit alongside the old file.
    const bool raw_space = available(impl_->raw_location, 0);
    const bool index_space = available(*impl_->index_location, index_cap(policy));
    return {StoreStatus::Ok, SplitCapacity{*usage.value, raw_space, index_space,
        usage.value->records >= policy.record_limit || usage.value->wire_bytes >= policy.wire_byte_limit}};
} catch (const Failure& e) { return {e.status, std::nullopt}; }
AppendResult SplitEventStore::append(const RawInput& input) try {
    auto raw = impl_->load(true); const auto result = raw->reference.append(input);
    if (result.status == StoreStatus::ExactRetry) {
        // Retry must not claim durability if a previous directory sync failed.
        const auto name = raw_name(result.id);
        synchronize_file(impl_->raw_location, name.c_str());
        if (impl_->raw_location.direct()) synchronize_file(impl_->raw_location, "head");
        return {result.status, result.id, Durability::Durable};
    }
    if (result.status != StoreStatus::Ok) { return result; }
    require(impl_->config.expected_seal.empty(), StoreStatus::Unavailable);
    if (impl_->config.head_reserve) ensure_head_reserve(impl_->raw_location, impl_->config.reserve_bytes);
    const auto bytes = encode(input, result.id, impl_->pair); const auto name = raw_name(result.id);
    if (!impl_->raw_location.direct()) publish(impl_->raw_location, name.c_str(), bytes, impl_->config.reserve_bytes);
    auto record = raw->reference.raw(result.id).value.value();
    record.integrity = EvidenceIntegrity{bytes.substr(0, 64), IntegrityOrigin::Admission};
    raw->records.push_back(std::move(record));
    const auto head = head_value(impl_->pair, raw->records, raw->records.size());
    if (impl_->raw_location.direct()) {
        impl_->raw_location.space(impl_->config.reserve_bytes, bytes.size() + head.size());
        auto& authority = impl_->raw_location.authority();
        const auto committed = authority.put_raw(name, bytes, head, authority.revision());
        require(committed.status == StoreStatus::Ok && committed.value.has_value(), committed.status);
        impl_->raw_location.verify();
    } else publish(impl_->raw_location, "head", head, impl_->config.reserve_bytes, true);
    impl_->observed.push_back(bytes.substr(0, 64));
    return {StoreStatus::Ok, result.id, Durability::Durable};
} catch (const Failure& e) { return {e.status, 0, Durability::None}; }
AppendResult SplitEventStore::probe_receipt(const RawInput& input) try {
    auto raw = impl_->load(true);
    const auto result = raw->reference.append(input);
    if (result.status == StoreStatus::Ok || result.status == StoreStatus::Capacity ||
        result.status == StoreStatus::Exhausted) return {StoreStatus::NotFound, 0, Durability::None};
    return {result.status, result.id, Durability::None};
} catch (const Failure& e) { return {e.status, 0, Durability::None}; }
IndexResult SplitEventStore::index(EventId id) try {
    auto raw = impl_->load(true); auto ids = impl_->read_index(*raw, true);
    if (id == 0 || id > raw->records.size()) { return {StoreStatus::NotFound, Durability::None}; }
    const auto raw_file = raw_name(id);
    synchronize_file(impl_->raw_location, raw_file.c_str());
    if (std::ranges::find(ids, id) != ids.end()) {
        synchronize_file(*impl_->index_location, index_name); return {StoreStatus::ExactRetry, Durability::Durable};
    }
    require(impl_->config.expected_seal.empty(), StoreStatus::Unavailable);
    ids.push_back(id); std::ranges::sort(ids);
    save_index(*impl_->index_location, impl_->config.policy, impl_->config.reserve_bytes, impl_->pair, *raw, ids, true);
    impl_->raw_location.verify();
    impl_->observed_index = std::move(ids);
    return {StoreStatus::Ok, Durability::Durable};
} catch (const Failure& e) { return {e.status, Durability::None}; }
ReadResult<RawEvidence> SplitEventStore::raw(EventId id) const try {
    const auto raw = impl_->load(); if (id == 0 || id > raw->records.size()) { return {}; }
    return {StoreStatus::Ok, raw->records.at(static_cast<std::size_t>(id - 1))};
} catch (const Failure& e) { return {e.status, std::nullopt}; }
SearchPage SplitEventStore::search(const SearchQuery& query) const try {
    auto raw = impl_->load(); static_cast<void>(impl_->read_index(*raw));
    impl_->raw_location.verify(); return raw->reference.search(query);
} catch (const Failure& e) { SearchPage result; result.status = e.status; return result; }
CatalogDelta SplitEventStore::catalog_delta(EventId after) const try {
    auto raw = impl_->load(); const auto ids = impl_->read_index(*raw);
    impl_->raw_location.verify();
    CatalogDelta out;
    out.pending = ids.size() != raw->records.size();
    if (out.pending) { out.page.status = StoreStatus::IndexPending; return out; }
    SearchQuery query;
    query.source_mode = agent::JournalMode::NetworkObservation;
    query.source_unit = agent::network_source;
    query.after = after; query.limit = EventStore::max_page;
    query.revision = std::uint64_t{1} + raw->records.size() + ids.size();
    out.page = raw->reference.search(query);
    return out;
} catch (const Failure& e) { CatalogDelta out; out.page.status = e.status; return out; }
PendingPage SplitEventStore::pending(EventId after, std::optional<std::uint64_t> revision, std::size_t limit) const try {
    auto raw = impl_->load(); static_cast<void>(impl_->read_index(*raw));
    impl_->raw_location.verify(); return raw->reference.pending(after, revision, limit);
} catch (const Failure& e) { PendingPage result; result.status = e.status; return result; }
namespace {
constexpr char volume_manifest[] = "volumes.v1";
constexpr std::size_t manifest_cap = 2 * 1024 * 1024;
constexpr EventId volume_stride = StoragePolicy::record_ceiling;
// The protocol uses signed 64-bit event IDs and revisions. Each generation
// contributes at most 2*record_ceiling+2 to a merged query revision.
constexpr auto generation_max = static_cast<std::size_t>(std::numeric_limits<std::int64_t>::max() / (2 * volume_stride + 2));
constexpr std::size_t legacy_generation_limit = 128;
bool overlaps(const std::string& a, const std::string& b) {
    return a == b || a.starts_with(b + '/') || b.starts_with(a + '/');
}
std::string policy_line(const StoragePolicy& p, std::uint64_t reserve) {
    return std::to_string(p.record_limit) + ':' + std::to_string(p.wire_byte_limit) + ':' +
        std::to_string(p.database_page_limit) + ':' + std::to_string(p.warning_percent) + ':' +
        std::to_string(p.retention_ms) + ':' + std::to_string(p.cleanup_batch) + ':' + std::to_string(reserve);
}
using PoolPins = std::map<std::string, std::string>;
// Immutable, content-addressed radix pages. The committed manifest authenticates
// the root; an interrupted publication can leave unreferenced pages but cannot
// change the committed prefix. No history page is overwritten or reclaimed here.
struct JournalRef {
    std::size_t count{};
    std::string root;
    bool operator==(const JournalRef&) const = default;
};
constexpr char history_directory[] = "transition-history";
constexpr char direct_directory[] = "direct-authorities";
constexpr std::size_t history_fanout = 32;
constexpr std::size_t history_page_cap = 2200;
constexpr auto history_max = static_cast<std::size_t>(std::numeric_limits<std::int64_t>::max());
unsigned history_level(std::size_t count) {
    require(count > 0 && count <= history_max);
    unsigned level{};
    for (auto index = count - 1; index >= history_fanout; index /= history_fanout) ++level;
    return level;
}
std::size_t history_span(unsigned level) {
    require(level <= history_level(history_max));
    return std::size_t{1} << (level * 5U);
}
std::string transition_line(VolumeTransition event) {
    require(event.raw < 128 && event.index < 128);
    return std::to_string(event.raw) + ':' + std::to_string(event.index);
}
VolumeTransition parse_transition(std::string_view value) {
    const auto colon = value.find(':'); require(colon != value.npos);
    const auto raw = number(value.substr(0, colon)), index = number(value.substr(colon + 1));
    require(raw < 128 && index < 128);
    return {static_cast<std::size_t>(raw), static_cast<std::size_t>(index)};
}
enum class PageKind { Transition, Catalog };
std::string_view page_domain(PageKind kind) {
    return kind == PageKind::Transition ? "KNETSENTRY-TRANSITIONS-1" : "KNETSENTRY-GENERATION-CATALOG-1";
}
std::string history_bytes(unsigned level, std::size_t offset, const std::vector<std::string>& lines, PageKind kind) {
    require(!lines.empty() && lines.size() <= history_fanout);
    auto bytes = std::string(page_domain(kind)) + '\n' + std::to_string(level) + '\n' + std::to_string(offset) + '\n';
    for (const auto& line : lines) bytes += line + '\n';
    require(bytes.size() <= history_page_cap);
    return bytes;
}
std::vector<std::string> history_read(const Location& loc, const std::string& hash, unsigned level, std::size_t offset, std::size_t count, PageKind kind = PageKind::Transition) {
    require(is_hex(hash, 64) && count > 0);
    const auto bytes = read_file(loc, hash.c_str(), history_page_cap);
    require(digest(bytes) == hash);
    std::string_view input(bytes);
    require(take(input) == page_domain(kind) && number(take(input)) == level && number(take(input)) == offset);
    const auto expected = (count - 1) / history_span(level) + 1;
    require(expected <= history_fanout);
    std::vector<std::string> lines;
    for (std::size_t n = 0; n < expected; ++n) {
        auto line = take(input);
        if (level == 0 && kind == PageKind::Transition) static_cast<void>(parse_transition(line));
        else require(is_hex(line, 64));
        lines.push_back(std::move(line));
    }
    require(input.empty());
    return lines;
}
std::string history_write(const Location& loc, unsigned level, std::size_t offset, const std::vector<std::string>& lines, bool persist, PageKind kind = PageKind::Transition) {
    const auto bytes = history_bytes(level, offset, lines, kind);
    const auto hash = digest(bytes);
    if (!persist) return hash;
    struct stat st{};
    loc.verify();
    if (fstatat(loc.fd(), hash.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
        require(read_file(loc, hash.c_str(), history_page_cap) == bytes);
        const Fd fd(open_regular(loc, hash.c_str())); loc.verify_file_mount(fd.get());
        require(fsync(fd.get()) == 0 && fsync(loc.fd()) == 0, StoreStatus::IoError);
    } else {
        require(errno == ENOENT, StoreStatus::Unavailable);
        publish(loc, hash.c_str(), bytes, 0);
    }
    return hash;
}
std::string history_extend(const Location& loc, const std::string& root, unsigned level, std::size_t offset, std::size_t count,
    VolumeTransition event, bool persist) {
    auto lines = count == 0 ? std::vector<std::string>{} : history_read(loc, root, level, offset, count);
    if (level == 0) lines.push_back(transition_line(event));
    else {
        const auto span = history_span(level);
        const auto remainder = count % span;
        if (remainder == 0) lines.push_back(history_extend(loc, {}, level - 1, offset + count, 0, event, persist));
        else lines.back() = history_extend(loc, lines.back(), level - 1, offset + count - remainder, remainder, event, persist);
    }
    return history_write(loc, level, offset, lines, persist);
}
JournalRef history_append(const Location& loc, const JournalRef& prior, VolumeTransition event, bool persist = true) {
    require(prior.count < history_max, StoreStatus::Exhausted);
    const auto count = prior.count + 1;
    const auto level = history_level(count);
    if (prior.count != 0 && level != history_level(prior.count)) {
        return {count, history_write(loc, level, 0, {prior.root,
            history_extend(loc, {}, level - 1, prior.count, 0, event, persist)}, persist)};
    }
    return {count, history_extend(loc, prior.root, level, 0, prior.count, event, persist)};
}
std::string history_import(const Location& loc, const std::vector<VolumeTransition>& events,
    unsigned level, std::size_t offset, std::size_t count) {
    std::vector<std::string> lines;
    const auto span = history_span(level);
    for (std::size_t n = 0; n < count;) {
        const auto batch = std::min(span, count - n);
        lines.push_back(level == 0 ? transition_line(events.at(offset + n)) :
            history_import(loc, events, level - 1, offset + n, batch));
        n += batch;
    }
    return history_write(loc, level, offset, lines, true);
}
VolumeTransition history_at(const Location& loc, const JournalRef& ref, std::size_t index) {
    require(index < ref.count);
    auto level = history_level(ref.count);
    auto count = ref.count;
    auto hash = ref.root;
    std::size_t offset{};
    while (true) {
        const auto lines = history_read(loc, hash, level, offset, count);
        if (level == 0) return parse_transition(lines.at(index));
        const auto span = history_span(level);
        const auto child = index / span;
        hash = lines.at(child);
        offset += child * span;
        count = std::min(span, count - child * span);
        index %= span;
        --level;
    }
}
void history_audit(const Location& loc, const std::string& root, unsigned level, std::size_t offset, std::size_t count) {
    const auto lines = history_read(loc, root, level, offset, count);
    if (level == 0) return;
    const auto span = history_span(level);
    for (std::size_t n = 0; n < lines.size(); ++n)
        history_audit(loc, lines[n], level - 1, offset + n * span, std::min(span, count - n * span));
}

// Generation records have their own digest domain, ordinal and canonical encoding.
// The current owner still holds its bounded legacy vector; G.2 replaces that
// ownership model. Ordinary catalog updates touch only the last radix path.
// Immutable compressed hexadecimal radix tree over the endpoint/cursor receipt key.
// Branches carry their common prefix, leaves carry the complete key and global ID.
// The committed historical catalog record is the authority for its cumulative root.
constexpr std::size_t receipt_node_cap = 1200;
constexpr std::string_view receipt_digits = "0123456789abcdef";
std::string receipt_key(const RawInput& input) {
    require(agent::valid_delivery_binding(input.binding), StoreStatus::Invalid);
    const auto parsed = agent::evidence_cursor(input.canonical_row, input.unit, input.mode);
    require(parsed.has_value(), StoreStatus::Invalid);
    const auto domain = input.mode == agent::JournalMode::NetworkObservation ?
        "KNETSENTRY-NETWORK-KEY-1\n" : "KNETSENTRY-RECEIPT-KEY-1\n";
    return digest(domain + std::string(input.binding.substr(0, 32)) + '\n' + *parsed);
}
// Match exactly the existing receipt conflict semantics. Receiver time is
// intentionally excluded: a legitimate retry can arrive at a different time.
std::string receipt_commitment(const RawInput& input) {
    const auto frame = [](std::string_view value) { return std::to_string(value.size()) + ':' + std::string(value); };
    return digest("KNETSENTRY-RECEIPT-COMMITMENT-1\n" + frame(input.binding) + frame(input.unit) +
        frame(std::to_string(static_cast<unsigned>(input.mode))) + frame(input.canonical_row));
}
struct ReceiptNode {
    std::string prefix;
    EventId id{};
    std::array<std::string, 16> children{};
    std::string commitment{}; // Empty for historical V1 leaves and all branches.
};
std::string receipt_node_bytes(const ReceiptNode& node) {
    auto bytes = std::string(node.commitment.empty() ? "KNETSENTRY-RECEIPT-NODE-1\n" : "KNETSENTRY-RECEIPT-NODE-2\n");
    require(node.prefix.size() <= 64 && std::ranges::all_of(node.prefix, [](char c) { return receipt_digits.find(c) != receipt_digits.npos; }));
    if (node.id != 0) {
        require(node.prefix.size() == 64 && node.id <= static_cast<EventId>(generation_max) * volume_stride);
        require(node.commitment.empty() || is_hex(node.commitment, 64));
        return bytes + "L\n" + node.prefix + '\n' + std::to_string(node.id) + '\n' +
            (node.commitment.empty() ? std::string{} : node.commitment + '\n');
    }
    require(node.prefix.size() < 64 && node.commitment.empty());
    bytes += "B\n" + node.prefix + '\n';
    unsigned occupied{};
    for (const auto& child : node.children) {
        require(child.empty() || is_hex(child, 64));
        if (!child.empty()) ++occupied;
        bytes += (child.empty() ? "-" : child) + '\n';
    }
    require(occupied >= 2 && bytes.size() <= receipt_node_cap);
    return bytes;
}
ReceiptNode receipt_node_read(const Location& loc, const std::string& hash, std::string_view parent_prefix = {}) {
    require(is_hex(hash, 64));
    const auto bytes = read_file(loc, hash.c_str(), receipt_node_cap);
    require(digest(bytes) == hash);
    std::string_view input(bytes);
    const auto version = take(input);
    require(version == "KNETSENTRY-RECEIPT-NODE-1" || version == "KNETSENTRY-RECEIPT-NODE-2");
    const auto kind = take(input);
    ReceiptNode node; node.prefix = take(input);
    require(node.prefix.starts_with(parent_prefix));
    if (kind == "L") {
        node.id = number(take(input)); require(node.id != 0);
        if (version == "KNETSENTRY-RECEIPT-NODE-2") { node.commitment = take(input); require(is_hex(node.commitment, 64)); }
    }
    else {
        require(kind == "B");
        for (auto& child : node.children) { child = take(input); if (child == "-") child.clear(); else require(is_hex(child, 64)); }
    }
    require(input.empty() && receipt_node_bytes(node) == bytes);
    return node;
}
std::string receipt_node_write(const Location& loc, const ReceiptNode& node, bool persist) {
    const auto bytes = receipt_node_bytes(node), hash = digest(bytes);
    loc.verify();
    struct stat st{};
    if (fstatat(loc.fd(), hash.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
        require(read_file(loc, hash.c_str(), receipt_node_cap) == bytes);
        const Fd fd(open_regular(loc, hash.c_str())); loc.verify_file_mount(fd.get());
        require(fsync(fd.get()) == 0 && fsync(loc.fd()) == 0, StoreStatus::IoError);
    } else {
        require(persist && errno == ENOENT, StoreStatus::Unavailable);
        publish(loc, hash.c_str(), bytes, 0);
    }
    return hash;
}
std::size_t receipt_digit(char c) {
    const auto n = receipt_digits.find(c); require(n < receipt_digits.size()); return n;
}
std::string receipt_insert(const Location& loc, const std::string& root, const std::string& key, EventId id,
    const std::string& commitment, bool persist, std::string_view parent_prefix = {}) {
    require(is_hex(key, 64) && id != 0);
    if (root == "-") return receipt_node_write(loc, ReceiptNode{key, id, {}, commitment}, persist);
    auto node = receipt_node_read(loc, root, parent_prefix);
    const auto common = static_cast<std::size_t>(std::mismatch(node.prefix.begin(), node.prefix.end(), key.begin()).first - node.prefix.begin());
    if (common < node.prefix.size()) {
        ReceiptNode branch; branch.prefix = key.substr(0, common);
        branch.children.at(receipt_digit(node.prefix.at(common))) = root;
        branch.children.at(receipt_digit(key.at(common))) = receipt_node_write(loc, ReceiptNode{key, id, {}, commitment}, persist);
        return receipt_node_write(loc, branch, persist);
    }
    // A duplicate key (including a hash collision) cannot be silently replaced.
    require(node.id == 0 && common < key.size(), StoreStatus::IntegrityFailure);
    auto& child = node.children.at(receipt_digit(key.at(common)));
    child = receipt_insert(loc, child.empty() ? "-" : child, key, id, commitment, persist, key.substr(0, common + 1));
    return receipt_node_write(loc, node, persist);
}
ReceiptNode receipt_lookup(const Location& loc, std::string root, const std::string& key) {
    require(is_hex(key, 64));
    std::string prefix;
    while (root != "-") {
        const auto node = receipt_node_read(loc, root, prefix);
        if (!key.starts_with(node.prefix)) return {};
        if (node.id != 0) return node;
        const auto n = node.prefix.size();
        prefix = key.substr(0, n + 1);
        const auto& child = node.children.at(receipt_digit(key.at(n)));
        if (child.empty()) return {};
        root = child;
    }
    return {};
}
// Streaming validation is used after a known lookup fault and on reopen.
// Each child must extend its parent's prefix, bounding recursive depth.
void receipt_audit(const Location& loc, const std::string& root, std::uint64_t& remaining,
    EventId max_id, std::string_view prefix = {}) {
    if (root == "-") return;
    const auto node = receipt_node_read(loc, root, prefix);
    if (node.id != 0) {
        require(remaining > 0 && node.id <= max_id);
        --remaining;
        return;
    }
    for (std::size_t n = 0; n < node.children.size(); ++n) {
        if (!node.children[n].empty()) receipt_audit(loc, node.children[n], remaining, max_id, node.prefix + receipt_digits[n]);
    }
}
constexpr std::size_t generation_record_cap = 14000;
// Stale decisions remain visible but cannot become current again after a
// protection revision changes. Cancellation preserves the decision revision.
bool expiration_shape(const VolumeGeneration& e) {
    const auto& a = e.expiration;
    if (a.roles == 0) return a.assessed_ms == 0 && a.raw_age_ms == 0 && a.index_age_ms == 0 &&
        a.hold_revision == 0 && a.reference_revision == 0 && a.policy_revision == 0;
    return a.revision != 0 && a.policy_revision != 0 && a.roles <= 3 && !e.commitment_root.empty() && e.commitment_root != "-" &&
        a.assessed_ms != 0 && a.assessed_ms <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) &&
        a.hold_revision <= e.holds.revision && a.reference_revision <= e.protection.revision &&
        ((a.roles & 1U) == 0 || (a.raw_age_ms != 0 && a.raw_age_ms <= a.assessed_ms)) &&
        ((a.roles & 2U) == 0 || (a.index_age_ms != 0 && a.index_age_ms <= a.assessed_ms));
}
unsigned protected_roles(const VolumeGeneration& e) {
    unsigned mask = static_cast<unsigned>(e.holds.raw) + 2U * static_cast<unsigned>(e.holds.index);
    for (const auto& ref : e.protection.references) mask |= ref.roles;
    return mask;
}
bool expiration_matches(const VolumeGeneration& e, std::uint64_t now_ms, RetentionAgePolicy ages,
    std::uint64_t newest_received_ms) {
    const auto& a = e.expiration;
    return a.roles != 0 && expiration_shape(e) && a.hold_revision == e.holds.revision &&
        a.reference_revision == e.protection.revision && e.protection.references.size() < generation_reference_limit &&
        (a.roles & protected_roles(e)) == 0 &&
        ages.revision == a.policy_revision && ages.raw_age_ms == a.raw_age_ms && ages.index_age_ms == a.index_age_ms &&
        now_ms >= a.assessed_ms && newest_received_ms != 0 && newest_received_ms <= a.assessed_ms &&
        ((a.roles & 1U) == 0 || a.assessed_ms - newest_received_ms >= a.raw_age_ms) &&
        ((a.roles & 2U) == 0 || a.assessed_ms - newest_received_ms >= a.index_age_ms);
}
std::string generation_bytes(const VolumeGeneration& e, std::size_t ordinal) {
    const bool bound = !e.raw_binding.empty();
    require(e.raw_slot < 128 && e.index_slot < 128 && is_hex(e.pair, 32) &&
        agent::valid_journal_directory(e.raw_path) && agent::valid_journal_directory(e.index_path) &&
        (bound ? valid_binding(e.raw_binding) && valid_binding(e.index_binding) : e.index_binding.empty()));
    require(e.seal.empty() || is_hex(e.seal, 64));
    require(e.receipt_root.empty() ? e.receipt_count == 0 : bound && !e.seal.empty() &&
        e.receipt_count <= static_cast<std::uint64_t>(ordinal + 1) * volume_stride &&
        (e.receipt_count == 0 ? e.receipt_root == "-" : is_hex(e.receipt_root, 64)));
    require(e.commitment_root.empty() || (!e.receipt_root.empty() &&
        (e.commitment_root == "-" || is_hex(e.commitment_root, 64))));
    require(e.holds.revision == 0 ? !e.holds.raw && !e.holds.index : !e.receipt_root.empty());
    require(e.protection.revision == 0 ? e.protection.references.empty() : !e.receipt_root.empty());
    require(e.protection.references.size() <= generation_reference_limit);
    std::string_view previous_reference;
    for (const auto& ref : e.protection.references) {
        require(is_hex(ref.id, 64) && ref.id > previous_reference && ref.roles >= 1 && ref.roles <= 3);
        previous_reference = ref.id;
    }
    require(expiration_shape(e) && (e.expiration.revision == 0 || !e.receipt_root.empty()));
    const auto& r = e.reclamation;
    const bool v9 = (r.pending | r.expired) != 0;
    require(r.pending <= 3 && r.expired <= 3 && (r.pending & r.expired) == 0 &&
        ((r.pending | r.expired) & 1U ? is_hex(r.raw_plan, 64) : r.raw_plan.empty()) &&
        ((r.pending | r.expired) & 2U ? is_hex(r.index_plan, 64) : r.index_plan.empty()) &&
        (v9 ? (!e.index_snapshot.name.empty() && is_hex(e.commitment_root, 64) && r.oldest_ms > 0 &&
            r.newest_ms >= r.oldest_ms && r.newest_ms <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) :
            r.oldest_ms == 0 && r.newest_ms == 0) &&
        ((r.pending | r.expired) & protected_roles(e)) == 0 &&
        (r.pending == 0 || ((r.pending & e.expiration.roles) == r.pending &&
            expiration_matches(e, e.expiration.assessed_ms, {e.expiration.raw_age_ms, e.expiration.index_age_ms,
                e.expiration.policy_revision}, r.newest_ms))));
    const bool v8 = !e.index_snapshot.name.empty();
    require(snapshot_shape(e.index_snapshot, e.index_binding.starts_with("d:")) && (!v8 || !e.receipt_root.empty()));
    auto bytes = std::string(v9 ? "KNETSENTRY-GENERATION-9\n" : v8 ? "KNETSENTRY-GENERATION-8\n" : e.expiration.revision != 0 ? "KNETSENTRY-GENERATION-7\n" :
        e.protection.revision != 0 ? "KNETSENTRY-GENERATION-6\n" :
        e.holds.revision != 0 ? "KNETSENTRY-GENERATION-5\n" :
        !e.commitment_root.empty() ? "KNETSENTRY-GENERATION-4\n" :
        !e.receipt_root.empty() ? "KNETSENTRY-GENERATION-3\n" : e.seal.empty() ? "KNETSENTRY-GENERATION-1\n" : "KNETSENTRY-GENERATION-2\n") + std::to_string(ordinal) + '\n' +
        std::to_string(e.raw_slot) + '\n' + std::to_string(e.index_slot) + '\n' +
        e.raw_path + '\n' + e.index_path + '\n' + e.pair + '\n' +
        (bound ? e.raw_binding : "-") + '\n' + (bound ? e.index_binding : "-") + '\n';
    if (!e.seal.empty()) bytes += e.seal + '\n';
    if (!e.receipt_root.empty()) bytes += e.receipt_root + '\n' + std::to_string(e.receipt_count) + '\n';
    if (e.holds.revision != 0 || e.protection.revision != 0 || e.expiration.revision != 0 || v8) {
        bytes += (e.commitment_root.empty() ? "none" : e.commitment_root) + '\n';
        bytes += std::to_string(e.holds.revision) + '\n';
        bytes += std::to_string(static_cast<unsigned>(e.holds.raw) + 2U * static_cast<unsigned>(e.holds.index)) + '\n';
    } else if (!e.commitment_root.empty()) bytes += e.commitment_root + '\n';
    if (e.protection.revision != 0 || e.expiration.revision != 0 || v8) {
        bytes += std::to_string(e.protection.revision) + '\n' + std::to_string(e.protection.references.size()) + '\n';
        for (const auto& ref : e.protection.references) bytes += ref.id + '\n' + std::to_string(ref.roles) + '\n';
    }
    if (e.expiration.revision != 0 || v8) {
        const auto& a = e.expiration;
        bytes += std::to_string(a.revision) + '\n' + std::to_string(a.roles) + '\n' +
            std::to_string(a.assessed_ms) + '\n' + std::to_string(a.raw_age_ms) + '\n' +
            std::to_string(a.index_age_ms) + '\n' + std::to_string(a.hold_revision) + '\n' +
            std::to_string(a.reference_revision) + '\n' + std::to_string(a.policy_revision) + '\n';
    }
    if (v8) bytes += e.index_snapshot.name + '\n' + e.index_snapshot.sha256 + '\n' + std::to_string(e.index_snapshot.bytes) + '\n';
    if (v9) bytes += std::to_string(r.pending) + '\n' + std::to_string(r.expired) + '\n' +
        (r.raw_plan.empty() ? "-" : r.raw_plan) + '\n' + (r.index_plan.empty() ? "-" : r.index_plan) + '\n' +
        std::to_string(r.oldest_ms) + '\n' + std::to_string(r.newest_ms) + '\n';
    require(bytes.size() <= generation_record_cap);
    return bytes;
}
// Exactly one reference may be added, removed or have its roles changed.
bool single_reference_change(const ProtectedReferenceState& prior, const ProtectedReferenceState& proposed) {
    if (prior.revision == std::numeric_limits<std::uint64_t>::max() || proposed.revision != prior.revision + 1) return false;
    auto a = prior.references.begin(), b = proposed.references.begin();
    unsigned changes = 0;
    while (a != prior.references.end() || b != proposed.references.end()) {
        if (a == prior.references.end() || (b != proposed.references.end() && b->id < a->id)) { ++b; ++changes; }
        else if (b == proposed.references.end() || a->id < b->id) { ++a; ++changes; }
        else { if (a->roles != b->roles) ++changes; ++a; ++b; }
        if (changes > 1) return false;
    }
    return changes == 1;
}
std::string generation_write(const Location& loc, const VolumeGeneration& e, std::size_t ordinal) {
    const auto bytes = generation_bytes(e, ordinal);
    const auto hash = digest(bytes);
    struct stat st{};
    loc.verify();
    if (fstatat(loc.fd(), hash.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
        require(read_file(loc, hash.c_str(), generation_record_cap) == bytes);
        const Fd fd(open_regular(loc, hash.c_str())); loc.verify_file_mount(fd.get());
        require(fsync(fd.get()) == 0 && fsync(loc.fd()) == 0, StoreStatus::IoError);
    } else {
        require(errno == ENOENT, StoreStatus::Unavailable);
        publish(loc, hash.c_str(), bytes, 0);
    }
    return hash;
}
VolumeGeneration generation_read(const Location& loc, const std::string& hash, std::size_t ordinal) {
    require(is_hex(hash, 64));
    const auto bytes = read_file(loc, hash.c_str(), generation_record_cap);
    require(digest(bytes) == hash);
    std::string_view v(bytes);
    const auto version = take(v);
    const bool v9 = version == "KNETSENTRY-GENERATION-9";
    const bool v8 = version == "KNETSENTRY-GENERATION-8" || v9;
    const bool v7 = version == "KNETSENTRY-GENERATION-7" || v8;
    const bool references = version == "KNETSENTRY-GENERATION-6" || v7;
    require((version == "KNETSENTRY-GENERATION-1" || version == "KNETSENTRY-GENERATION-2" || version == "KNETSENTRY-GENERATION-3" || version == "KNETSENTRY-GENERATION-4" || version == "KNETSENTRY-GENERATION-5" || references) && number(take(v)) == ordinal);
    const auto raw = number(take(v)), index = number(take(v));
    require(raw < 128 && index < 128);
    VolumeGeneration e{static_cast<std::size_t>(raw), static_cast<std::size_t>(index), take(v), take(v), take(v)};
    e.raw_binding = take(v); e.index_binding = take(v);
    if (e.raw_binding == "-" && e.index_binding == "-") { e.raw_binding.clear(); e.index_binding.clear(); }
    if (version != "KNETSENTRY-GENERATION-1") { e.seal = take(v); require(is_hex(e.seal, 64)); }
    if (version == "KNETSENTRY-GENERATION-3" || version == "KNETSENTRY-GENERATION-4" || version == "KNETSENTRY-GENERATION-5" || references) { e.receipt_root = take(v); e.receipt_count = number(take(v)); require(!e.receipt_root.empty()); }
    if (version == "KNETSENTRY-GENERATION-4") { e.commitment_root = take(v); require(!e.commitment_root.empty()); }
    if (version == "KNETSENTRY-GENERATION-5" || references) {
        e.commitment_root = take(v);
        if (e.commitment_root == "none") e.commitment_root.clear();
        else require(!e.commitment_root.empty());
        e.holds.revision = number(take(v));
        const auto mask = number(take(v));
        require((references || e.holds.revision != 0) && mask <= 3);
        e.holds.raw = (mask & 1U) != 0;
        e.holds.index = (mask & 2U) != 0;
    }
    if (references) {
        e.protection.revision = number(take(v));
        const auto count = number(take(v));
        require((e.protection.revision != 0 || (v7 && count == 0)) && count <= generation_reference_limit);
        for (std::uint64_t n = 0; n < count; ++n) {
            const auto id = take(v);
            const auto roles = number(take(v));
            require(roles >= 1 && roles <= 3);
            e.protection.references.push_back({id, static_cast<unsigned>(roles)});
        }
    }
    if (v7) {
        auto& a = e.expiration;
        a.revision = number(take(v));
        const auto roles = number(take(v));
        require((a.revision != 0 || (v8 && roles == 0)) && roles <= 3);
        a.roles = static_cast<unsigned>(roles);
        a.assessed_ms = number(take(v)); a.raw_age_ms = number(take(v)); a.index_age_ms = number(take(v));
        a.hold_revision = number(take(v)); a.reference_revision = number(take(v)); a.policy_revision = number(take(v));
    }
    if (v8) {
        e.index_snapshot.name = take(v); e.index_snapshot.sha256 = take(v);
        const auto size = number(take(v)); require(size > 0 && size <= snapshot_cap);
        e.index_snapshot.bytes = static_cast<std::size_t>(size);
        require(!e.index_snapshot.name.empty());
    }
    if (v9) {
        auto& r = e.reclamation;
        const auto pending = number(take(v)), expired = number(take(v));
        require(pending <= 3 && expired <= 3);
        r.pending = static_cast<unsigned>(pending); r.expired = static_cast<unsigned>(expired);
        r.raw_plan = take(v); if (r.raw_plan == "-") r.raw_plan.clear();
        r.index_plan = take(v); if (r.index_plan == "-") r.index_plan.clear();
        r.oldest_ms = number(take(v)); r.newest_ms = number(take(v));
    }
    require(v.empty() && generation_bytes(e, ordinal) == bytes);
    return e;
}
std::string catalog_change(const Location& loc, const std::string& root, unsigned level, std::size_t offset,
    std::size_t count, std::size_t index, const std::string& record) {
    require(index <= count);
    auto lines = count == 0 ? std::vector<std::string>{} : history_read(loc, root, level, offset, count, PageKind::Catalog);
    if (level == 0) {
        if (index == count) lines.push_back(record);
        else lines.at(index) = record;
    } else {
        const auto span = history_span(level), child = index / span;
        const auto start = child * span;
        const auto child_count = std::min(span, count - start);
        const auto next = catalog_change(loc, child_count == 0 ? std::string{} : lines.at(child), level - 1,
            offset + start, child_count, index - start, record);
        if (child_count == 0) lines.push_back(next);
        else lines.at(child) = next;
    }
    return history_write(loc, level, offset, lines, true, PageKind::Catalog);
}
JournalRef catalog_put(const Location& loc, const JournalRef& prior, std::size_t index, const VolumeGeneration& e) {
    require(index <= prior.count && (index < prior.count || prior.count < history_max), StoreStatus::Exhausted);
    const auto record = generation_write(loc, e, index);
    const auto count = prior.count + (index == prior.count ? 1U : 0U);
    const auto level = history_level(count);
    if (prior.count != 0 && level != history_level(prior.count)) {
        return {count, history_write(loc, level, 0, {prior.root,
            catalog_change(loc, {}, level - 1, prior.count, 0, 0, record)}, true, PageKind::Catalog)};
    }
    return {count, catalog_change(loc, prior.root, level, 0, prior.count, index, record)};
}
VolumeGeneration catalog_at(const Location& loc, const JournalRef& ref, std::size_t ordinal) {
    require(ordinal < ref.count);
    auto level = history_level(ref.count);
    auto count = ref.count, index = ordinal;
    auto hash = ref.root;
    std::size_t offset{};
    while (true) {
        const auto lines = history_read(loc, hash, level, offset, count, PageKind::Catalog);
        if (level == 0) return generation_read(loc, lines.at(index), ordinal);
        const auto span = history_span(level), child = index / span;
        hash = lines.at(child); offset += child * span;
        count = std::min(span, count - child * span); index %= span; --level;
    }
}
// Sequential verification reads each radix page once per traversal; no page
// or record is cached across independent calls or authority publications.
template <typename Visitor>
void catalog_visit(const Location& loc, const std::string& root, unsigned level,
    std::size_t offset, std::size_t count, std::size_t limit, const Visitor& visitor) {
    if (offset >= limit) return;
    const auto lines = history_read(loc, root, level, offset, count, PageKind::Catalog);
    const auto span = history_span(level);
    for (std::size_t n = 0; n < lines.size() && offset + n * span < limit; ++n) {
        const auto ordinal = offset + n * span;
        if (level == 0) visitor(ordinal, generation_read(loc, lines[n], ordinal));
        else catalog_visit(loc, lines[n], level - 1, ordinal, std::min(span, count - n * span), limit, visitor);
    }
}
// A committed V5 inventory is a root, not a resident array. A copied view may
// stage immutable objects without modifying the committed root. Inline legacy
// manifests remain bounded by their original decoder limit.
class GenerationInventory {
public:
    [[nodiscard]] std::size_t size() const { return ref_.count ? ref_.count : legacy_.size(); }
    [[nodiscard]] bool empty() const { return size() == 0; }
    [[nodiscard]] const JournalRef& root() const { return ref_; }
    [[nodiscard]] std::size_t inline_count() const { return legacy_.size(); }
    [[nodiscard]] VolumeGeneration at(std::size_t n) const {
        require(n < size());
        if (!ref_.count) return legacy_.at(n);
        if (!loc_) throw Failure{StoreStatus::IntegrityFailure};
        return catalog_at(*loc_, ref_, n);
    }
    template <typename Visitor>
    void visit(std::size_t limit, const Visitor& visitor) const {
        require(limit <= size());
        if (!ref_.count) {
            for (std::size_t n = 0; n < limit; ++n) visitor(n, legacy_.at(n));
            return;
        }
        if (!loc_) throw Failure{StoreStatus::IntegrityFailure};
        catalog_visit(*loc_, ref_.root, history_level(ref_.count), 0, ref_.count, limit, visitor);
    }
    [[nodiscard]] VolumeGeneration front() const { return at(0); }
    [[nodiscard]] VolumeGeneration back() const { require(!empty()); return at(size() - 1); }
    void adopt(const Location& loc, const JournalRef& ref) {
        require(ref.count != 0);
        loc_ = &loc; ref_ = ref;
        std::vector<VolumeGeneration>{}.swap(legacy_);
    }
    void page(const Location& loc) {
        if (ref_.count) return;
        JournalRef next;
        for (std::size_t n = 0; n < legacy_.size(); ++n) next = catalog_put(loc, next, n, legacy_[n]);
        adopt(loc, next);
    }
    void set(std::size_t n, VolumeGeneration e) {
        require(n < size());
        if (!ref_.count) { legacy_.at(n) = std::move(e); return; }
        if (!loc_) throw Failure{StoreStatus::IntegrityFailure};
        ref_ = catalog_put(*loc_, ref_, n, e);
    }
    void push_back(VolumeGeneration e) {
        if (!ref_.count) {
            require(legacy_.size() <= legacy_generation_limit, StoreStatus::Exhausted);
            legacy_.push_back(std::move(e)); return;
        }
        if (!loc_) throw Failure{StoreStatus::IntegrityFailure};
        ref_ = catalog_put(*loc_, ref_, ref_.count, e);
    }
    [[nodiscard]] bool prefix_equal(const GenerationInventory& other, std::size_t count) const {
        require(count <= size() && count <= other.size());
        if (ref_.count && ref_ == other.ref_) return true;
        for (std::size_t n = 0; n < count; ++n) if (at(n) != other.at(n)) return false;
        return true;
    }
    bool operator==(const GenerationInventory& other) const {
        return size() == other.size() && prefix_equal(other, size());
    }
private:
    const Location* loc_{}; // Owned by the volume owner; outlives every view use.
    JournalRef ref_;
    std::vector<VolumeGeneration> legacy_;
};
template <typename Inventory>
std::string manifest_bytes(const std::string& id, const StoragePolicy& policy, std::uint64_t reserve,
    const Inventory& entries, const std::optional<VolumeHandoff>& handoff = {},
    const std::vector<VolumeTransition>& transitions = {}, bool legacy = false, const PoolPins& pins = {},
    const JournalRef& journal = {}, const JournalRef& catalog = {}) {
    const bool bound = !entries.empty() && !entries.front().raw_binding.empty();
    require((!legacy || !bound) && (bound || pins.empty()));
    require(journal.count == 0 ? journal.root.empty() : !legacy && transitions.empty() && is_hex(journal.root, 64));
    require(catalog.count == 0 ? catalog.root.empty() : journal.count != 0 && catalog.count == entries.size() && is_hex(catalog.root, 64));
    auto body = std::string(catalog.count != 0 ? "KNETSENTRY-VOLUMES-V5\n" : journal.count != 0 ? "KNETSENTRY-VOLUMES-V4\n" : legacy ? "KNETSENTRY-VOLUMES-V1\n" : bound ? "KNETSENTRY-VOLUMES-V3\n" : "KNETSENTRY-VOLUMES-V2\n") + id + '\n' + policy_line(policy, reserve) + '\n';
    if (journal.count != 0) body += bound ? "B\n" : "U\n";
    body += std::to_string(entries.size()) + '\n';
    if (catalog.count != 0) body += catalog.root + '\n';
    else for (std::size_t n = 0; n < entries.size(); ++n) {
        const auto e = entries.at(n);
        body += std::to_string(e.raw_slot) + '\n' + std::to_string(e.index_slot) + '\n' +
            e.raw_path + '\n' + e.index_path + '\n' + e.pair + '\n';
        require(bound ? valid_binding(e.raw_binding) && valid_binding(e.index_binding) :
            e.raw_binding.empty() && e.index_binding.empty());
        if (bound) body += e.raw_binding + '\n' + e.index_binding + '\n';
    }
    if (!legacy) {
        const auto slot = [](std::optional<std::size_t> value) { return value ? std::to_string(*value) : std::string("-"); };
        body += slot(handoff ? handoff->raw : std::nullopt) + '\n' + slot(handoff ? handoff->index : std::nullopt) + '\n';
        if (journal.count != 0) body += std::to_string(journal.count) + '\n' + journal.root + '\n';
        else {
            body += std::to_string(transitions.size()) + '\n';
            for (const auto& event : transitions) body += std::to_string(event.raw) + '\n' + std::to_string(event.index) + '\n';
        }
    }
    if (bound) {
        require(pins.size() <= 256);
        body += std::to_string(pins.size()) + '\n';
        for (const auto& [path, pin] : pins) {
            require(agent::valid_journal_directory(path) && (pin == "-" || valid_binding(pin)));
            body += path + '\n' + pin + '\n';
        }
    }
    require(body.size() + 65 <= manifest_cap, StoreStatus::Capacity);
    return digest(body) + '\n' + body;
}
// A configured parent need not itself be mode 0700; evidence children are.
// This pins the actual parent directory and filesystem, not an exposed pathname.
std::string parent_binding(int fd, bool overlay) {
    struct stat st{}; struct statfs fs{};
    require(fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && fstatfs(fd, &fs) == 0 &&
        (allowed_storage_filesystem(fs.f_type) || (overlay && fs.f_type == OVERLAYFS_SUPER_MAGIC)), StoreStatus::Unavailable);
    LocationApproval actual;
    actual.inode = static_cast<std::uint64_t>(st.st_ino);
    actual.filesystem_type = static_cast<std::uint64_t>(fs.f_type);
    actual.filesystem_id = {fs.f_fsid.__val[0], fs.f_fsid.__val[1]};
    return storage_binding(actual);
}
std::string parent_binding(const std::string& path, bool overlay) {
    const Fd fd(directory_fd(path));
    return parent_binding(fd.get(), overlay);
}
LocationApproval new_volume_child(const std::string& parent, const std::string& name, bool overlay,
    const std::string& expected_parent = {}, bool direct = false,
    const std::optional<LocationApproval>& expected_direct_parent = {}) {
    const Fd fd(directory_fd(parent));
    const auto parent_approval = direct ? std::optional{identify(fd.get(), parent, overlay, true)} : std::nullopt;
    if (parent_approval) {
        verify_direct_mount_class(fd.get(), *parent_approval);
        if (!expected_direct_parent) throw Failure{StoreStatus::Unavailable};
        require(*expected_direct_parent == *parent_approval, StoreStatus::Unavailable);
    }
    struct stat st{}; struct statx before{}; struct statfs fs{}; struct statvfs space{};
    require(fstat(fd.get(), &st) == 0 && fstatfs(fd.get(), &fs) == 0 &&
        (direct || allowed_storage_filesystem(fs.f_type) || (overlay && fs.f_type == OVERLAYFS_SUPER_MAGIC)) &&
        fstatvfs(fd.get(), &space) == 0 && (space.f_flag & ST_RDONLY) == 0 &&
        statx(fd.get(), "", AT_EMPTY_PATH, STATX_MNT_ID_UNIQUE, &before) == 0 &&
        (before.stx_mask & STATX_MNT_ID_UNIQUE) != 0, StoreStatus::Unavailable);
    require(direct || expected_parent.empty() || parent_binding(fd.get(), overlay) == expected_parent, StoreStatus::Unavailable);
    const auto path = parent + '/' + name;
    require(agent::valid_journal_directory(path), StoreStatus::Invalid);
    require(mkdirat(fd.get(), name.c_str(), 0700) == 0, StoreStatus::IoError);
    struct open_how how{};
    how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
    const Fd child(static_cast<int>(syscall(SYS_openat2, fd.get(), name.c_str(), &how, sizeof(how))));
    const auto actual = identify(child.get(), path, overlay, direct);
    require(actual.mount_id == before.stx_mnt_id && actual == (direct ? inspect_direct_storage_location(path, overlay) : inspect_storage_location(path, overlay)) &&
        (direct ? inspect_direct_storage_location(parent, overlay) == parent_approval.value() :
            (expected_parent.empty() || parent_binding(parent, overlay) == expected_parent)) &&
        fsync(fd.get()) == 0, StoreStatus::Unavailable);
    return actual;
}
bool eligible_volume(const std::string& path, std::size_t bytes, std::optional<std::uint64_t> exclude,
    std::uint64_t reserve, bool overlay, bool direct = false) {
    if (path.empty() || !agent::valid_journal_directory(path)) return false;
    const auto fd = directory_fd(path);
    if (fd < 0) return false;
    const Fd guard(fd);
    if (direct) {
        try { const auto a = identify(fd, path, overlay, true); verify_direct_mount_class(fd, a); }
        catch (const Failure&) { return false; }
    }
    struct stat st{}; struct statfs fs{}; struct statvfs space{};
    if (fstat(fd, &st) != 0 || (exclude && static_cast<std::uint64_t>(st.st_dev) == *exclude) ||
        fstatfs(fd, &fs) != 0 || !(direct || allowed_storage_filesystem(fs.f_type) || (overlay && fs.f_type == OVERLAYFS_SUPER_MAGIC)) ||
        fstatvfs(fd, &space) != 0 || space.f_frsize == 0 || (space.f_flag & ST_RDONLY) != 0 ||
        !(inode_capacity_possible(static_cast<std::uint64_t>(fs.f_type), space.f_files, space.f_ffree, space.f_favail) ||
            (direct && space.f_files == 0 && space.f_ffree == 0 && space.f_favail == 0)) ||
        faccessat(fd, ".", W_OK | X_OK, AT_EACCESS) != 0) return false;
    const auto required = reserve + bytes;
    return space.f_bavail >= required / space.f_frsize + (required % space.f_frsize != 0 ? 1U : 0U);
}
EventId global_id(std::size_t generation, EventId local) {
    require(generation < generation_max && local > 0 && local <= volume_stride, StoreStatus::Exhausted);
    return static_cast<EventId>(generation) * volume_stride + local;
}
} // namespace
struct VolumeEventStore::Impl {
    // Group private members by alignment; the persistent catalog is encoded
    // explicitly and does not depend on this in-memory layout.
    const std::uint64_t reserve;
    std::size_t scrub_next{};
    std::unique_ptr<Location> history;
    std::optional<std::size_t> reclaiming{};
    std::vector<VolumeTransition> transitions;
    std::vector<std::string> raw_pool, index_pool, direct_parents;
    const std::string state_path;
    std::string id, committed;
    std::optional<std::string> pending_manifest;
    std::optional<VolumeHandoff> handoff;
    JournalRef journal, catalog;
    // Volatile bounded scrub state, tied to the committed catalog root.
    // Known failures remain sticky until a complete sweep or explicit recovery.
    JournalRef scrub_catalog;
    const StoragePolicy policy;
    // Sparse resident owners: only the active pair and bounded unsealed legacy
    // pairs. No placeholder allocation proportional to a sealed catalog.
    std::map<std::size_t, std::unique_ptr<SplitEventStore>> stores;
    PoolPins pool_pins;
    GenerationInventory entries;
    Location state;
    const bool overlay;
    bool poisoned{}, sealed_audit_fault{};
    mutable bool receipt_fault{};
    bool scrub_failed{}, direct_root{}, discover_direct{};
    std::array<bool, 128> scrub_raw_slots{}, scrub_index_slots{};
    // Only legacy V2/V3 decoding is bounded by its original format ceiling.
    static constexpr std::size_t legacy_transition_limit = 4096;
    static constexpr std::size_t scrub_batch = 16;
    [[nodiscard]] SplitEventStore* resident(std::size_t n) const {
        const auto found = stores.find(n);
        return found == stores.end() ? nullptr : found->second.get();
    }
    void set_owner(std::size_t n, std::unique_ptr<SplitEventStore> owner) {
        if (owner) stores.insert_or_assign(n, std::move(owner));
        else stores.erase(n);
    }
    [[nodiscard]] SplitEventStore* active_owner() const {
        require(!entries.empty());
        return resident(entries.size() - 1);
    }
    [[nodiscard]] SplitEventStore& required_active_owner() const {
        auto* owner = active_owner();
        if (!owner) throw Failure{StoreStatus::Unavailable};
        return *owner;
    }
    void open_history(bool create) {
        if (history) {
            history->verify();
            if (create) require(fsync(state.fd()) == 0, StoreStatus::IoError);
            return;
        }
        state.verify();
        struct stat st{};
        if (fstatat(state.fd(), history_directory, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            require(errno == ENOENT, StoreStatus::Unavailable);
            if (!create) return;
            require(mkdirat(state.fd(), history_directory, 0700) == 0 && fsync(state.fd()) == 0, StoreStatus::IoError);
        }
        auto candidate = std::make_unique<Location>(inspect_storage_location(state_path + '/' + history_directory, overlay));
        state.verify_file_mount(candidate->fd());
        history = std::move(candidate);
        if (create) require(fsync(state.fd()) == 0, StoreStatus::IoError);
    }
    void import_history() {
        if (transitions.empty()) return;
        require(journal.count == 0);
        open_history(true);
        journal = {transitions.size(), history_import(*history, transitions, history_level(transitions.size()), 0, transitions.size())};
        transitions.clear();
    }
    void append_transition(VolumeTransition event) {
        poisoned = true;
        import_history();
        open_history(true);
        journal = history_append(*history, journal, event);
    }
    [[nodiscard]] std::size_t history_count() const { return journal.count != 0 ? journal.count : transitions.size(); }
    [[nodiscard]] bool history_extends(const JournalRef& next, const std::vector<VolumeTransition>& legacy,
        bool metadata_only) const {
        const auto old_count = history_count();
        const auto next_count = next.count != 0 ? next.count : legacy.size();
        if (old_count > history_max - (metadata_only ? 0U : 1U) || next_count != old_count + (metadata_only ? 0U : 1U)) return false;
        if (journal.count != 0) {
            if (next.count == 0 || !history) return false;
            return metadata_only ? next == journal : next == history_append(*history, journal, history_at(*history, next, next.count - 1), false);
        }
        if (next.count == 0) return std::equal(transitions.begin(), transitions.end(), legacy.begin());
        if (!history) return false;
        for (std::size_t n = 0; n < old_count; ++n)
            if (transitions[n] != history_at(*history, next, n)) return false;
        return true;
    }
    [[nodiscard]] bool direct_parent(const std::string& path) const {
        return std::ranges::find(direct_parents, path) != direct_parents.end();
    }
    [[nodiscard]] bool direct_path(const std::string& path) const {
        return direct_parent(path) || direct_parent(path.substr(0, path.rfind('/')));
    }
    [[nodiscard]] std::string control_root() const { return state_path + '/' + direct_directory; }
    void verify_control_root() const {
        require(direct_root, StoreStatus::Unavailable);
        state.verify();
        const auto a = inspect_storage_location(control_root(), overlay);
        require(a.filesystem_type != static_cast<std::uint64_t>(ntfs3_magic), StoreStatus::Unavailable);
        const Fd fd(directory_fd(control_root())); state.verify_file_mount(fd.get());
    }
    void ensure_control_root() {
        state.verify();
        if (!direct_root) {
            require(mkdirat(state.fd(), direct_directory, 0700) == 0 && fsync(state.fd()) == 0, StoreStatus::IoError);
            direct_root = true;
        }
        verify_control_root();
    }
    [[nodiscard]] std::string authority_path(const std::string& path, bool parent) const {
        return control_root() + '/' + digest(std::string(parent ? "KNETSENTRY-DIRECT-PARENT-1\n" : "KNETSENTRY-DIRECT-GENERATION-1\n") + path);
    }
    [[nodiscard]] std::string create_authority(const std::string& path, bool parent) {
        ensure_control_root();
        const auto full = authority_path(path, parent);
        const auto name = full.substr(full.rfind('/') + 1);
        const Fd root(directory_fd(control_root())); state.verify_file_mount(root.get());
        require(mkdirat(root.get(), name.c_str(), 0700) == 0 && fsync(root.get()) == 0, StoreStatus::IoError);
        const Fd child(directory_fd(full)); state.verify_file_mount(child.get());
        static_cast<void>(inspect_storage_location(full, overlay));
        return full;
    }
    [[nodiscard]] std::string verified_parent_binding(const std::string& path) const {
        if (!direct_parent(path)) return parent_binding(path, overlay);
        verify_control_root();
        const auto a = inspect_direct_storage_location(path, overlay);
        const auto control = authority_path(path, true);
        const Fd fd(directory_fd(control)); state.verify_file_mount(fd.get());
        const DirectObjectAuthority authority(control, path, false, overlay, false, false, mount_identity(a));
        require(authority.revision() == 0);
        return direct_role_binding(a, authority);
    }
    [[nodiscard]] std::string prepare_parent(const std::string& path) {
        if (!direct_parent(path)) return parent_binding(path, overlay);
        const auto a = inspect_direct_storage_location(path, overlay);
        ensure_control_root();
        // A previously prepared but not yet published parent marker can be
        // reopened; never replace an existing control directory or marker.
        const auto control = authority_path(path, true);
        struct stat st{};
        if (lstat(control.c_str(), &st) == 0) {
            const Fd fd(directory_fd(control)); state.verify_file_mount(fd.get());
            bool empty = false;
            { const Location local(inspect_storage_location(control, overlay)); empty = names(local).empty(); }
            if (!empty) return verified_parent_binding(path);
            const DirectObjectAuthority authority(control, path, true, overlay, false, true, mount_identity(a));
            return direct_role_binding(a, authority);
        }
        require(errno == ENOENT, StoreStatus::Unavailable);
        const auto created = create_authority(path, true);
        const DirectObjectAuthority authority(created, path, true, overlay, false, true, mount_identity(a));
        return direct_role_binding(a, authority);
    }
    [[nodiscard]] LocationApproval create_child(const std::string& parent, const std::string& name) const {
        if (!direct_parent(parent)) {
            require(parent_ready(parent), StoreStatus::Unavailable);
            const auto result = new_volume_child(parent, name, overlay, expected_parent(parent));
            require(parent_ready(parent), StoreStatus::Unavailable); return result;
        }
        verify_control_root();
        const auto a = inspect_direct_storage_location(parent, overlay);
        const auto control = authority_path(parent, true);
        const Fd fd(directory_fd(control)); state.verify_file_mount(fd.get());
        const DirectObjectAuthority authority(control, parent, false, overlay, false, false, mount_identity(a));
        const auto pin = expected_parent(parent);
        require(authority.revision() == 0 && direct_role_binding(a, authority) == pin, StoreStatus::Unavailable);
        const auto result = new_volume_child(parent, name, overlay, pin, true, a);
        require(inspect_direct_storage_location(parent, overlay) == a && direct_role_binding(a, authority) == pin, StoreStatus::Unavailable);
        return result;
    }
    [[nodiscard]] bool eligible(const std::string& path, std::size_t bytes, std::optional<std::uint64_t> exclude = {}) const {
        return eligible_volume(path, bytes, exclude, reserve, overlay, direct_path(path));
    }
    [[nodiscard]] LocationApproval inspect_role(const std::string& path, const std::string& binding) const {
        if (direct_pin(binding)) {
            require(direct_path(path), StoreStatus::Unavailable);
            return inspect_direct_storage_location(path, overlay);
        }
        require(!direct_path(path), StoreStatus::Unavailable);
        return inspect_storage_location(path, overlay);
    }
    [[nodiscard]] std::string existing_authority(const std::string& path, const std::string& binding) const {
        if (!direct_pin(binding)) return {};
        verify_control_root();
        require(direct_path(path), StoreStatus::Unavailable);
        const auto result = authority_path(path, false);
        const Fd fd(directory_fd(result)); state.verify_file_mount(fd.get());
        return result;
    }
    Impl(const std::string& path, StoragePolicy p, std::uint64_t r, bool o)
        : reserve(r), state_path(path), policy(p), state(inspect_storage_location(path, o)), overlay(o) {
        require(geteuid() != 0 && valid_storage_policy(policy) && policy.retention_ms == 0 &&
            reserve <= (std::uint64_t{1} << 50U), StoreStatus::Invalid);
        transitions.reserve(legacy_transition_limit);
    }
    ~Impl() {
        // Release child leases while the exclusive control-directory lock
        // is still held, regardless of the optimized member order.
        stores.clear(); history.reset();
    }
    void configure(std::vector<std::string> raw, std::vector<std::string> index, std::vector<std::string> direct, bool discover) {
        require(!raw.empty() && !index.empty() && raw.size() <= 128 && index.size() <= 128 &&
            !raw.front().empty() && !index.front().empty(), StoreStatus::Invalid);
        std::vector<std::string> paths;
        for (const auto* pool : {&raw, &index}) {
            for (const auto& path : *pool) {
                if (path.empty()) continue;
                require(agent::valid_journal_directory(path) && !overlaps(path, state_path), StoreStatus::Invalid);
                for (const auto& previous : paths) require(!overlaps(path, previous), StoreStatus::Invalid);
                paths.push_back(path);
            }
        }
        std::vector<std::string> unique;
        for (const auto& path : direct) {
            require(std::ranges::find(paths, path) != paths.end() && std::ranges::find(unique, path) == unique.end(), StoreStatus::Invalid);
            unique.push_back(path);
        }
        require(!discover || direct.empty(), StoreStatus::Invalid);
        discover_direct = discover;
        direct_parents = std::move(direct);
        raw_pool = std::move(raw); index_pool = std::move(index);
    }
    void select_direct_parents(const PoolPins& prior) {
        if (!discover_direct) return;
        direct_parents.clear();
        for (const auto* pool : {&raw_pool, &index_pool}) for (const auto& path : *pool) {
            if (path.empty()) continue;
            const auto found = prior.find(path);
            if (found != prior.end() && found->second != "-") {
                if (direct_pin(found->second)) direct_parents.push_back(path);
                continue;
            }
            // Only previously unbound, explicitly selected destinations may
            // acquire a backend. A missing old direct mount cannot be mistaken
            // for a native directory exposed below it.
            try { static_cast<void>(inspect_direct_storage_location(path, false)); direct_parents.push_back(path); }
            catch (const std::runtime_error&) {}
        }

    }
    [[nodiscard]] PoolPins configured_pins(const PoolPins& prior) {
        PoolPins next;
        for (const auto* pool : {&raw_pool, &index_pool}) {
            for (const auto& path : *pool) {
                if (path.empty()) continue;
                const auto found = prior.find(path);
                if (found != prior.end() && found->second != "-") {
                    require(direct_pin(found->second) == direct_parent(path), StoreStatus::Invalid);
                    next.emplace(*found); continue;
                }
                // A never-observed spare has no trustworthy prior identity.
                // Pin its first verified configuration/reopen, not a live
                // mountpoint that appears after startup while admission runs.
                try { next.emplace(path, prepare_parent(path)); }
                catch (const Failure&) { next.emplace(path, "-"); }
                catch (const std::runtime_error&) { next.emplace(path, "-"); }
            }
        }
        return next;
    }
    [[nodiscard]] std::string expected_parent(const std::string& path) const {
        if (raw_pool.empty()) return {};
        const auto found = pool_pins.find(path);
        require(found != pool_pins.end() && found->second != "-", StoreStatus::Unavailable);
        return found->second;
    }
    [[nodiscard]] bool parent_ready(const std::string& path) const {
        try { return raw_pool.empty() || verified_parent_binding(path) == expected_parent(path); }
        catch (const Failure&) { return false; }
        catch (const std::runtime_error&) { return false; }
    }
    void check_entry_shape(const VolumeGeneration& e) const {
        if (!raw_pool.empty()) {
            const auto matches = [](const std::string& path, const std::string& parent) {
                return !parent.empty() && (path == parent || path.substr(0, path.rfind('/')) == parent);
            };
            require(e.raw_slot < raw_pool.size() && e.index_slot < index_pool.size() &&
                matches(e.raw_path, raw_pool[e.raw_slot]) && matches(e.index_path, index_pool[e.index_slot]),
                StoreStatus::Invalid);
        }
        require(e.raw_slot < 128 && e.index_slot < 128 && is_hex(e.pair, 32) &&
            agent::valid_journal_directory(e.raw_path) && agent::valid_journal_directory(e.index_path) &&
            !overlaps(e.raw_path, e.index_path) && !overlaps(e.raw_path, state_path) &&
            !overlaps(e.index_path, state_path), StoreStatus::Invalid);
    }
    void check_entry(const VolumeGeneration& e, bool replacing_index = false,
        std::optional<std::size_t> prior_count = {}) const {
        check_entry_shape(e);
        const auto role_overlap = [](const std::string& child, const std::string& parent, std::size_t slot,
            std::size_t old_slot, const std::vector<std::string>& pool) {
            if (!overlaps(child, parent)) return false;
            const auto slash = child.rfind('/');
            return !(slot == old_slot && slot < pool.size() && parent == pool[slot] &&
                child.substr(0, slash) == parent && generation_name(child.substr(slash + 1)));
        };
        entries.visit(prior_count.value_or(entries.size()), [&](std::size_t n, const VolumeGeneration& old) {
            if (replacing_index && n + 1 == entries.size()) {
                require(e.pair == old.pair && e.raw_slot == old.raw_slot && e.raw_path == old.raw_path &&
                    e.raw_binding == old.raw_binding && e.index_slot != old.index_slot && !overlaps(e.index_path, old.index_path));
                return;
            }
            require(e.pair != old.pair && !role_overlap(e.raw_path, old.raw_path, e.raw_slot, old.raw_slot, raw_pool) && !overlaps(e.raw_path, old.index_path) &&
                !overlaps(e.index_path, old.raw_path) && !role_overlap(e.index_path, old.index_path, e.index_slot, old.index_slot, index_pool));
        });
    }
    // Configured pools are pairwise disjoint. Each entry is a pool parent or
    // its immediate child. Cross-pool overlaps are therefore impossible; the
    // remaining constraints are exact uniqueness and direct-layout ordering.
    // A disposable bounded-cache index avoids quadratic startup comparisons.
    void check_configured_inventory() const {
        require(!raw_pool.empty());
        Db scratch(true);
        scratch.exec("CREATE TABLE seen(key TEXT PRIMARY KEY) WITHOUT ROWID, STRICT");
        const auto unique = [&](std::string_view domain, const std::string& value) {
            Statement insert(scratch, "INSERT INTO seen VALUES(?1)");
            insert.text(1, digest(std::string(domain) + '\n' + value));
            require(!insert.row());
        };
        struct SlotHistory { bool direct{}, child{}; };
        std::array<SlotHistory, 128> raw_seen{}, index_seen{};
        const auto path = [&](std::string_view domain, const std::string& value, const std::string& parent,
            SlotHistory& seen) {
            unique(domain, value);
            if (value == parent) {
                require(!seen.child && !seen.direct);
                seen.direct = true;
            } else {
                require(!seen.direct || generation_name(value.substr(value.rfind('/') + 1)));
                seen.child = true;
            }
        };
        entries.visit(entries.size(), [&](std::size_t, const VolumeGeneration& e) {
            check_entry_shape(e);
            unique("KNETSENTRY-STARTUP-PAIR-1", e.pair);
            path("KNETSENTRY-STARTUP-RAW-PATH-1", e.raw_path, raw_pool[e.raw_slot], raw_seen[e.raw_slot]);
            path("KNETSENTRY-STARTUP-INDEX-PATH-1", e.index_path, index_pool[e.index_slot], index_seen[e.index_slot]);
        });
    }
    void verify() const {
        require(!poisoned, StoreStatus::Unavailable);
        auto contents = names(state); std::ranges::sort(contents);
        auto expected = pending_manifest ? std::vector<std::string>{volume_manifest, "volumes.v1.pending"} :
            std::vector<std::string>{volume_manifest};
        if (history) { history->verify(); expected.emplace_back(history_directory); }
        if (direct_root) { verify_control_root(); expected.emplace_back(direct_directory); }
        if (journal.count != 0) {
            if (!history) throw Failure{StoreStatus::IntegrityFailure};
            require(history_at(*history, journal, journal.count - 1) == VolumeTransition{entries.back().raw_slot, entries.back().index_slot});
        }
        if (catalog.count != 0) {
            require(history && catalog.count == entries.size() && catalog == entries.root() &&
                entries.inline_count() == 0);
            if (catalog.count > legacy_generation_limit) require(stores.size() <= 1);
        }
        std::ranges::sort(expected);
        require(contents == expected && read_file(state, volume_manifest, manifest_cap) == committed &&
            (!pending_manifest || read_file(state, "volumes.v1.pending", manifest_cap) == *pending_manifest), StoreStatus::Unavailable);
    }
    void sync_catalog() {
        if (journal.count == 0) return; // Preserve the initial V1–V3 bootstrap contract.
        if (!history) throw Failure{StoreStatus::IntegrityFailure};
        entries.page(*history);
        catalog = entries.root();
    }
    void commit(bool replace) {
        // No operation may continue in this instance after an uncertain manifest publication.
        require(!pending_manifest, StoreStatus::Unavailable);
        poisoned = true;
        import_history();
        sync_catalog();
        const auto bytes = manifest_bytes(id, policy, reserve, entries, handoff, transitions, false, pool_pins, journal, catalog);
        // The manifest is control state, not new evidence; allow a committed
        // handoff to use remaining metadata space when the normal reserve is low.
        publish(state, volume_manifest, bytes, replace ? 0 : reserve, replace);
        committed = bytes; poisoned = false;
        release_sealed();
    }
    GenerationInventory decode(const std::string& bytes, std::string& namespace_id, std::optional<VolumeHandoff>& requested, std::vector<VolumeTransition>& legacy_journal, PoolPins& pins, JournalRef& ref, JournalRef& catalog_ref, bool audit_history = true) const {
        std::string_view v(bytes); const auto sha = take(v);
        require(is_hex(sha, 64) && digest(v) == sha);
        const auto version = take(v);
        const bool legacy = version == "KNETSENTRY-VOLUMES-V1";
        const bool catalogued = version == "KNETSENTRY-VOLUMES-V5";
        const bool paged = catalogued || version == "KNETSENTRY-VOLUMES-V4";
        bool bound = version == "KNETSENTRY-VOLUMES-V3";
        require(legacy || bound || paged || version == "KNETSENTRY-VOLUMES-V2");
        namespace_id = take(v); require(is_hex(namespace_id, 32) && take(v) == policy_line(policy, reserve));
        if (paged) { const auto flag = take(v); require(flag == "B" || flag == "U"); bound = flag == "B"; }
        const auto count = number(take(v));
        require(count > 0 && count <= (catalogued ? generation_max : legacy_generation_limit));
        GenerationInventory decoded;
        if (catalogued) {
            if (!history) throw Failure{StoreStatus::IntegrityFailure};
            catalog_ref = {static_cast<std::size_t>(count), take(v)};
            decoded.adopt(*history, catalog_ref);
            VolumeGeneration previous;
            bool pending_reclamation_seen = false;
            decoded.visit(static_cast<std::size_t>(count), [&](std::size_t n, const VolumeGeneration& e) {
                if (!e.receipt_root.empty()) {
                    const auto previous_count = n == 0 ? std::uint64_t{} : previous.receipt_count;
                    require((n == 0 || !previous.receipt_root.empty()) && e.receipt_count >= previous_count &&
                        e.receipt_count - previous_count <= policy.record_limit);
                    if (n != 0 && e.receipt_count == previous_count) require(e.receipt_root == previous.receipt_root);
                    if (!e.commitment_root.empty()) require((e.receipt_count == previous_count) == (e.commitment_root == "-"));
                }
                require(bound == !e.raw_binding.empty() && (n + 1 != count || e.seal.empty()));
                if (e.reclamation.pending != 0) {
                    require(!pending_reclamation_seen && n + 1 < count);
                    pending_reclamation_seen = true;
                }
                // Unsealed records are allowed only in the bounded legacy prefix.
                require(n + 1 == count || count <= legacy_generation_limit || !e.seal.empty());
                previous = e;
            });
        } else for (std::size_t n = 0; n < count; ++n) {
            const auto raw_slot = number(take(v)); const auto index_slot = number(take(v));
            require(raw_slot < 128 && index_slot < 128);
            VolumeGeneration entry{static_cast<std::size_t>(raw_slot), static_cast<std::size_t>(index_slot), take(v), take(v), take(v)};
            if (bound) { entry.raw_binding = take(v); entry.index_binding = take(v); }
            decoded.push_back(std::move(entry));
        }
        if (!legacy) {
            const auto slot = [](std::string_view text) -> std::optional<std::size_t> {
                if (text == "-") return {};
                const auto value = number(text); require(value < 128);
                return static_cast<std::size_t>(value);
            };
            const auto raw = slot(take(v)), index = slot(take(v));
            if (raw || index) requested = VolumeHandoff{raw, index};
            const auto length = number(take(v));
            const VolumeTransition active{decoded.back().raw_slot, decoded.back().index_slot};
            if (paged) {
                if (!history) throw Failure{StoreStatus::IntegrityFailure};
                require(length > 0 && length <= history_max);
                ref = {static_cast<std::size_t>(length), take(v)};
                if (audit_history) history_audit(*history, ref.root, history_level(ref.count), 0, ref.count);
                require(history_at(*history, ref, ref.count - 1) == active);
            } else {
                require(length <= legacy_transition_limit);
                for (std::size_t n = 0; n < length; ++n) {
                    const auto r = number(take(v)), i = number(take(v)); require(r < 128 && i < 128);
                    legacy_journal.push_back({static_cast<std::size_t>(r), static_cast<std::size_t>(i)});
                }
                require(legacy_journal.empty() || legacy_journal.back() == active);
            }
        }
        if (bound) {
            const auto length = number(take(v)); require(length <= 256);
            for (std::size_t n = 0; n < length; ++n) {
                auto path = take(v); auto pin = take(v);
                require(agent::valid_journal_directory(path) && (pin == "-" || valid_binding(pin)) &&
                    pins.emplace(std::move(path), std::move(pin)).second);
            }
        }
        for (const auto& [path, pin] : pins) if (pin != "-" && !discover_direct)
            require(direct_pin(pin) == direct_parent(path), StoreStatus::Invalid);
        decoded.visit(decoded.size(), [&](std::size_t, const VolumeGeneration& e) {
            if (raw_pool.empty()) {
                require(!direct_pin(e.raw_binding) && !direct_pin(e.index_binding), StoreStatus::Invalid); return;
            }
            check_entry_shape(e);
            const auto role = [&](const std::string& path, const std::string& binding, const std::string& parent) {
                const auto found = pins.find(parent);
                const bool pinned_direct = found != pins.end() && direct_pin(found->second);
                require(direct_pin(binding) == pinned_direct && (!pinned_direct || path != parent), StoreStatus::Invalid);
                if (!discover_direct) require(direct_pin(binding) == direct_path(path), StoreStatus::Invalid);
            };
            role(e.raw_path, e.raw_binding, raw_pool[e.raw_slot]);
            role(e.index_path, e.index_binding, index_pool[e.index_slot]);
        });
        require(v.empty() && manifest_bytes(namespace_id, policy, reserve, decoded, requested, legacy_journal, legacy, pins, ref, catalog_ref) == bytes);
        return decoded;
    }
    [[nodiscard]] bool bound_path(const std::string& path, const std::string& binding, bool raw_role = false) const {
        if (binding.empty()) return false;
        try {
            if (!direct_pin(binding)) return storage_binding(inspect_role(path, binding)) == binding;
            const auto a = inspect_role(path, binding);
            for (const auto& [ordinal, owner] : stores) {
                static_cast<void>(ordinal);
                const auto& c = owner->impl_->config;
                if ((raw_role ? c.raw.path : c.index.path) != path) continue;
                const auto& loc = raw_role ? owner->impl_->raw_location : *owner->impl_->index_location;
                loc.verify(); return direct_role_binding(a, loc.authority()) == binding;
            }
            const DirectObjectAuthority authority(existing_authority(path, binding), path, false, overlay, raw_role, false, mount_identity(a));
            return direct_role_binding(a, authority) == binding;
        }
        catch (const Failure&) { return false; }
        catch (const std::runtime_error&) { return false; }
    }
    [[nodiscard]] bool safe_slot(bool raw, std::size_t slot) const {
        // Pin the configured parent even if a relocated projection no longer
        // references it. A previously used slot is also ineligible if any of
        // its remaining manifest-bound directories is unavailable.
        const auto& pool = raw ? raw_pool : index_pool;
        if (slot >= pool.size() || !parent_ready(pool[slot])) return false;
        bool safe = true;
        entries.visit(entries.size(), [&](std::size_t, const VolumeGeneration& e) {
            if (!safe || (raw ? e.raw_slot != slot : e.index_slot != slot)) return;
            try {
                if (e.reclamation.pending != 0) { safe = false; return; }
                if ((e.reclamation.expired & (raw ? 1U : 2U)) == 0) {
                    safe = bound_path(raw ? e.raw_path : e.index_path, raw ? e.raw_binding : e.index_binding, raw);
                    return;
                }
                // A completed expiry deliberately removed the role authority.
                // Reuse requires its original bound directory, committed plan
                // and empty physical inventory, not a live direct object map.
                const auto loc = retention_location(e, raw, true);
                static_cast<void>(read_plan(e, raw));
                safe = physical_inventory(*loc, e, raw).empty();
            }
            catch (const Failure&) { safe = false; }
            catch (const std::runtime_error&) { safe = false; }
        });
        return safe;
    }
    [[nodiscard]] SplitStorageConfig entry_config(const VolumeGeneration& e) const {
        SplitStorageConfig c{inspect_role(e.raw_path, e.raw_binding), inspect_role(e.index_path, e.index_binding), policy, reserve, e.pair};
        require(e.raw_binding.empty() || ((direct_pin(e.raw_binding) || storage_binding(c.raw) == e.raw_binding) &&
            (direct_pin(e.index_binding) || storage_binding(c.index) == e.index_binding)), StoreStatus::Unavailable);
        c.raw_authority = existing_authority(e.raw_path, e.raw_binding);
        c.index_authority = existing_authority(e.index_path, e.index_binding);
        c.raw_media_binding = e.raw_binding; c.index_media_binding = e.index_binding;
        if (!raw_pool.empty() && !e.raw_binding.empty()) require(parent_ready(raw_pool[e.raw_slot]) &&
            parent_ready(index_pool[e.index_slot]), StoreStatus::Unavailable);
        c.head_reserve = !raw_pool.empty() && c.raw_authority.empty();
        c.expected_seal = e.seal; c.index_snapshot = e.index_snapshot;
        c.raw_generation_children = !raw_pool.empty() && e.raw_path == raw_pool[e.raw_slot];
        c.index_generation_children = !index_pool.empty() && e.index_path == index_pool[e.index_slot];
        return c;
    }
    [[nodiscard]] std::unique_ptr<SplitEventStore> open_bound(const VolumeGeneration& e) const {
        if ((e.reclamation.expired | e.reclamation.pending) != 0) return {};
        try { return std::make_unique<SplitEventStore>(entry_config(e), SplitOpenMode::Existing); }
        catch (const Failure&) { if (raw_pool.empty() || e.raw_binding.empty()) throw; }
        catch (const std::runtime_error&) { if (raw_pool.empty() || e.raw_binding.empty()) throw; }
        // An unavailable or unverifiable pair is retained in the manifest. No
        // initialization, replacement or receipt acceptance is permitted here.
        return {};
    }
    struct Lease {
        std::unique_ptr<SplitEventStore> owned;
        SplitEventStore* borrowed{};
        [[nodiscard]] SplitEventStore* operator->() const {
            if (owned) return owned.get();
            if (borrowed) return borrowed;
            throw Failure{StoreStatus::Unavailable};
        }
    };
    [[nodiscard]] Lease lease(std::size_t n) const try {
        if (auto* owner = resident(n)) return {nullptr, owner};
        const auto entry = entries.at(n);
        require(!entry.seal.empty(), StoreStatus::Unavailable);
        auto owner = open_bound(entry);
        require(static_cast<bool>(owner), StoreStatus::Unavailable);
        return {std::move(owner), nullptr};
    } catch (const std::runtime_error&) { throw Failure{StoreStatus::Unavailable}; }
    struct ReceiptPrefix { std::string root{"-"}; std::uint64_t count{}; };
    [[nodiscard]] ReceiptPrefix extend_receipts(const Lease& owner, std::size_t n, const std::string& seal,
        ReceiptPrefix prefix, bool persist, const std::string& candidate_root = {}) const {
        if (!history) throw Failure{StoreStatus::IntegrityFailure};
        require(!seal.empty() && !prefix.root.empty());
        auto raw = owner->impl_->load();
        const auto ids = owner->impl_->read_index(*raw);
        require(ids.size() == raw->committed && owner->impl_->seal_value(*raw) == seal);
        for (const auto& record : raw->records) {
            const RawInput input{record.binding, record.unit, record.canonical_row, record.mode, record.received_ms};
            const auto key = receipt_key(input);
            auto commitment = receipt_commitment(input);
            // Interrupted publications from the prior format remain recoverable.
            // Reconstruct from verified raw and compare the complete root; never
            // trust a candidate's supplied fingerprint as the source of truth.
            if (!persist) {
                require(!candidate_root.empty());
                const auto leaf = receipt_lookup(*history, candidate_root, key);
                require(leaf.id == global_id(n, record.id));
                if (leaf.commitment.empty()) commitment.clear();
                else require(leaf.commitment == commitment);
            }
            prefix.root = receipt_insert(*history, prefix.root, key, global_id(n, record.id), commitment, persist);
        }
        prefix.count += raw->committed;
        require(prefix.count <= static_cast<std::uint64_t>(n + 1) * volume_stride);
        return prefix;
    }
    // Re-derive a generation-local V2 tree, leaving cumulative historical roots
    // unchanged. Verify each original mapping and the latest cumulative mapping.
    [[nodiscard]] std::string derive_backfill(const SplitEventStore& owner, std::size_t n,
        const VolumeGeneration& entry, bool persist) const {
        require(history && n + 1 < entries.size() && !entry.seal.empty() && !entry.receipt_root.empty());
        const auto prior_count = n == 0 ? std::uint64_t{} : entries.at(n - 1).receipt_count;
        const auto latest = entries.at(entries.size() - 2);
        auto raw = owner.impl_->load();
        const auto ids = owner.impl_->read_index(*raw);
        require(ids.size() == raw->committed && owner.impl_->seal_value(*raw) == entry.seal &&
            entry.receipt_count >= prior_count && entry.receipt_count - prior_count == raw->committed);
        std::string root{"-"};
        for (const auto& record : raw->records) {
            const RawInput input{record.binding, record.unit, record.canonical_row, record.mode, record.received_ms};
            const auto key = receipt_key(input), commitment = receipt_commitment(input);
            const auto id_value = global_id(n, record.id);
            const auto original = receipt_lookup(*history, entry.receipt_root, key);
            const auto current = receipt_lookup(*history, latest.receipt_root, key);
            require(original.id == id_value && current.id == id_value && original.commitment == current.commitment &&
                (original.commitment.empty() || original.commitment == commitment));
            root = receipt_insert(*history, root, key, id_value, commitment, persist);
        }
        owner.impl_->raw_location.verify(); owner.impl_->index_location->verify();
        return root;
    }
    void verify_backfill(const SplitEventStore& owner, std::size_t n, const VolumeGeneration& e) const {
        if (!e.commitment_root.empty()) require(derive_backfill(owner, n, e, false) == e.commitment_root);
    }
    // A hold update always verifies the original sealed evidence and any
    // existing commitment. Neither hold state changes evidence availability.
    void verify_hold_target(std::size_t n, const VolumeGeneration& e) const {
        require(e.reclamation.pending == 0, StoreStatus::Unavailable);
        if (e.reclamation.expired != 0) { verify_reclamation(n, e); return; }
        require(n + 1 < entries.size() && !e.seal.empty() && !e.receipt_root.empty(), StoreStatus::Invalid);
        const auto owner = open_bound(e);
        if (!owner) throw Failure{StoreStatus::Unavailable};
        const auto raw = owner->impl_->load();
        require(owner->impl_->read_index(*raw).size() == raw->committed && owner->impl_->seal_value(*raw) == e.seal);
        verify_backfill(*owner, n, e);
        owner->impl_->raw_location.verify(); owner->impl_->index_location->verify();
    }
    void verify_expiration_target(std::size_t n, const VolumeGeneration& e) const {
        require(e.reclamation.pending == 0 && (e.expiration.roles & e.reclamation.expired) == 0, StoreStatus::Invalid);
        if (e.reclamation.expired != 0) {
            verify_reclamation(n, e);
            const auto& a = e.expiration;
            if (a.roles != 0) require(expiration_matches(e, a.assessed_ms,
                {a.raw_age_ms, a.index_age_ms, a.policy_revision}, e.reclamation.newest_ms), StoreStatus::Invalid);
            return;
        }
        require(n + 1 < entries.size() && !e.seal.empty() && !e.receipt_root.empty(), StoreStatus::Invalid);
        const auto owner = open_bound(e);
        if (!owner) throw Failure{StoreStatus::Unavailable};
        const auto raw = owner->impl_->load();
        require(owner->impl_->read_index(*raw).size() == raw->committed && owner->impl_->seal_value(*raw) == e.seal);
        verify_backfill(*owner, n, e);
        const auto& a = e.expiration;
        if (a.roles != 0) {
            require(!e.commitment_root.empty() && e.commitment_root != "-" && !raw->records.empty(), StoreStatus::Invalid);
            std::uint64_t newest{};
            for (const auto& record : raw->records) newest = std::max(newest, record.received_ms);
            require(expiration_matches(e, a.assessed_ms, {a.raw_age_ms, a.index_age_ms, a.policy_revision}, newest), StoreStatus::Invalid);
        }
        owner->impl_->raw_location.verify(); owner->impl_->index_location->verify();
    }
    [[nodiscard]] std::vector<IndexedRow> verified_snapshot(std::size_t n, const VolumeGeneration& e) const {
        require(((e.reclamation.pending | e.reclamation.expired) & 2U) == 0, StoreStatus::NotFound);
        require(n + 1 < entries.size() && !e.index_snapshot.name.empty() && !e.seal.empty() &&
            !e.receipt_root.empty() && parent_ready(index_pool.at(e.index_slot)), StoreStatus::Unavailable);
        const auto approval = inspect_role(e.index_path, e.index_binding);
        const Location loc(approval, existing_authority(e.index_path, e.index_binding), false, false, true,
            direct_pin(e.index_binding) ? e.index_binding : std::string{});
        require(role_binding(loc, approval) == e.index_binding, StoreStatus::Unavailable);
        auto files = names(loc, e.index_path == index_pool.at(e.index_slot));
        if (!loc.direct()) require(std::erase(files, snapshot_name) == 1);
        require(files == std::vector<std::string>{index_name});
        const auto rows = decode_snapshot(read_snapshot(loc, e.index_snapshot), e.pair, e.seal,
            read_file(loc, index_name, index_cap(policy)), policy.record_limit);
        const auto prior = n == 0 ? std::uint64_t{} : entries.at(n - 1).receipt_count;
        require(e.receipt_count >= prior && e.receipt_count - prior == rows.size());
        loc.verify(); require(parent_ready(index_pool.at(e.index_slot)), StoreStatus::Unavailable);
        return rows;
    }
    [[nodiscard]] std::unique_ptr<Location> retention_location(const VolumeGeneration& e, bool raw, bool cleanup) const {
        const auto& path = raw ? e.raw_path : e.index_path;
        const auto& binding = raw ? e.raw_binding : e.index_binding;
        const auto& parent = raw ? raw_pool.at(e.raw_slot) : index_pool.at(e.index_slot);
        require(parent_ready(parent), StoreStatus::Unavailable);
        const auto approval = inspect_role(path, binding);
        auto loc = std::make_unique<Location>(approval, existing_authority(path, binding), false, raw, true,
            direct_pin(binding) ? binding : std::string{}, cleanup && direct_pin(binding));
        require(role_binding(*loc, approval) == binding, StoreStatus::Unavailable);
        return loc;
    }
    [[nodiscard]] std::size_t generation_records(std::size_t n, const VolumeGeneration& e) const {
        const auto prior = n == 0 ? std::uint64_t{} : entries.at(n - 1).receipt_count;
        require(e.receipt_count >= prior && e.receipt_count - prior <= policy.record_limit);
        return static_cast<std::size_t>(e.receipt_count - prior);
    }
    void verify_retired_receipts(std::size_t n, const VolumeGeneration& e) const {
        require(history && is_hex(e.commitment_root, 64) && n + 1 < entries.size());
        const auto count = generation_records(n, e);
        std::vector<bool> seen(count);
        const auto latest = entries.at(entries.size() - 2);
        const auto visit = [&](auto&& self, const std::string& root, const std::string& prefix) -> void {
            const auto node = receipt_node_read(*history, root, prefix);
            if (node.id != 0) {
                require((node.id - 1) / volume_stride == n && (node.id - 1) % volume_stride < count &&
                    is_hex(node.commitment, 64));
                const auto local = static_cast<std::size_t>((node.id - 1) % volume_stride);
                require(!seen.at(local)); seen.at(local) = true;
                const auto original = receipt_lookup(*history, e.receipt_root, node.prefix);
                const auto current = receipt_lookup(*history, latest.receipt_root, node.prefix);
                require(original.id == node.id && current.id == node.id && original.commitment == current.commitment &&
                    (original.commitment.empty() || original.commitment == node.commitment));
                return;
            }
            for (std::size_t i = 0; i < node.children.size(); ++i)
                if (!node.children[i].empty()) self(self, node.children[i], node.prefix + receipt_digits[i]);
        };
        visit(visit, e.commitment_root, std::string{});
        require(std::ranges::all_of(seen, [](bool value) { return value; }));
    }
    [[nodiscard]] std::unique_ptr<RawSet> retained_raw(std::size_t n, const VolumeGeneration& e) const {
        require(((e.reclamation.expired | e.reclamation.pending) & 1U) == 0, StoreStatus::Unavailable);
        const auto loc = retention_location(e, true, false);
        auto raw = load_raw(*loc, policy, e.pair, e.raw_path == raw_pool.at(e.raw_slot), !loc->direct());
        require(raw->committed == raw->records.size() && !raw->head_pending && raw->committed == generation_records(n, e) &&
            digest("KNETSENTRY-SEALED-PAIR-1\n" + e.pair + '\n' + e.raw_binding + '\n' + e.index_binding + '\n' +
                head_value(e.pair, raw->records, raw->committed)) == e.seal);
        for (const auto& record : raw->records) {
            const RawInput input{record.binding, record.unit, record.canonical_row, record.mode, record.received_ms};
            const auto leaf = receipt_lookup(*history, e.commitment_root, receipt_key(input));
            require(leaf.id == global_id(n, record.id) && leaf.commitment == receipt_commitment(input));
        }
        loc->verify(); return raw;
    }
    // A committed role inventory contains only canonical file names and digests;
    // the direct marker is never removed. No recursive deletion or path following.
    static constexpr std::size_t reclaim_object_limit = 4096;
    static constexpr std::size_t reclaim_plan_cap = reclaim_object_limit * 160 + 256;
    [[nodiscard]] bool reclaim_name(std::string_view name, bool raw, bool direct) const {
        if (direct) return name.starts_with("ks-object-") && is_hex(name.substr(10), 32);
        if (name == staging_name) return true;
        return raw ? name == "store.id" || name == "head" || name == head_reserve_name || direct_record_name(name) :
            name == index_name || name == snapshot_name;
    }
    [[nodiscard]] DirectObjectReference physical_ref(const Location& loc, const std::string& name, bool remove = false,
        const DirectObjectReference* expected = nullptr) const {
        loc.verify();
        if (loc.direct()) {
            const auto marker = loc.authority().retention_marker();
            require(marker.status == StoreStatus::Ok && marker.value && *marker.value != name, StoreStatus::Unavailable);
        }
        struct open_how how{};
        how.flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
        how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
        const Fd fd(static_cast<int>(syscall(SYS_openat2, loc.fd(), name.c_str(), &how, sizeof(how))));
        loc.verify_file_mount(fd.get());
        struct stat st{}, current{};
        require(fstat(fd.get(), &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
            (st.st_mode & 07777) == 0600 && st.st_nlink == 1 && st.st_size >= 0 &&
            static_cast<std::uint64_t>(st.st_size) <= DirectObjectDirectory::object_cap);
        std::string bytes(static_cast<std::size_t>(st.st_size), '\0');
        std::size_t offset{};
        while (offset < bytes.size()) {
            const auto read_count = read(fd.get(), bytes.data() + offset, bytes.size() - offset);
            if (read_count < 0 && errno == EINTR) continue;
            require(read_count > 0, StoreStatus::IoError); offset += static_cast<std::size_t>(read_count);
        }
        char extra{}; require(read(fd.get(), &extra, 1) == 0);
        const DirectObjectReference result{name, digest(bytes), bytes.size()};
        require(!expected || result == *expected);
        loc.verify();
        require(fstatat(loc.fd(), name.c_str(), &current, AT_SYMLINK_NOFOLLOW) == 0 &&
            current.st_dev == st.st_dev && current.st_ino == st.st_ino && current.st_mode == st.st_mode &&
            current.st_uid == st.st_uid && current.st_nlink == 1 && current.st_size == st.st_size);
        if (remove) {
            require(expected != nullptr && unlinkat(loc.fd(), name.c_str(), 0) == 0 &&
                fsync(loc.fd()) == 0, StoreStatus::IoError);
            loc.verify();
        }
        return result;
    }
    [[nodiscard]] std::vector<DirectObjectReference> physical_inventory(const Location& loc, const VolumeGeneration& e, bool raw) const {
        std::vector<std::string> files;
        if (!loc.direct()) {
            files = names(loc, raw ? e.raw_path == raw_pool.at(e.raw_slot) : e.index_path == index_pool.at(e.index_slot));
            struct stat st{};
            if (loc.named_publication()) {
                if (fstatat(loc.fd(), staging_name, &st, AT_SYMLINK_NOFOLLOW) == 0) files.emplace_back(staging_name);
                else require(errno == ENOENT, StoreStatus::Unavailable);
            }
        } else {
            const auto marker = loc.authority().retention_marker();
            require(marker.status == StoreStatus::Ok && marker.value.has_value(), marker.status);
            // Direct generations are dedicated children, never a pool parent.
            require(raw ? e.raw_path != raw_pool.at(e.raw_slot) : e.index_path != index_pool.at(e.index_slot));
            const auto descriptor = openat(loc.fd(), ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (descriptor < 0) { throw Failure{StoreStatus::Unavailable}; }
            auto* stream = fdopendir(descriptor);
            if (!stream) { close(descriptor); throw Failure{StoreStatus::IoError}; }
            const auto close_dir = [](DIR* value) { closedir(value); };
            const std::unique_ptr<DIR, decltype(close_dir)> dir(stream, close_dir);
            bool found_marker = false;
            while (true) {
                errno = 0; const auto* item = readdir(dir.get());
                if (!item) { require(errno == 0, StoreStatus::IoError); break; }
                const std::string_view name(item->d_name);
                if (name == "." || name == "..") continue;
                if (name == *marker.value) { found_marker = true; continue; }
                require(files.size() < reclaim_object_limit, StoreStatus::Capacity);
                files.emplace_back(name);
            }
            require(found_marker);
        }
        std::ranges::sort(files);
        std::vector<DirectObjectReference> refs;
        for (const auto& name : files) {
            require(reclaim_name(name, raw, loc.direct()));
            refs.push_back(physical_ref(loc, name));
        }
        loc.verify(); return refs;
    }
    [[nodiscard]] std::string plan_bytes(const VolumeGeneration& e, bool raw, const std::vector<DirectObjectReference>& refs) const {
        require(!refs.empty() && refs.size() <= reclaim_object_limit);
        auto bytes = "KNETSENTRY-RECLAIM-1\n" + e.pair + '\n' + (raw ? "raw\n" : "index\n") +
            (raw ? e.raw_binding : e.index_binding) + '\n' + std::to_string(refs.size()) + '\n';
        std::string previous;
        for (const auto& ref : refs) {
            require(ref.name > previous && reclaim_name(ref.name, raw, direct_pin(raw ? e.raw_binding : e.index_binding)) &&
                is_hex(ref.sha256, 64) && ref.bytes <= DirectObjectDirectory::object_cap);
            previous = ref.name;
            bytes += encode_ref(ref);
        }
        require(bytes.size() <= reclaim_plan_cap);
        return bytes;
    }
    [[nodiscard]] std::vector<DirectObjectReference> read_plan(const VolumeGeneration& e, bool raw) const {
        const auto& hash = raw ? e.reclamation.raw_plan : e.reclamation.index_plan;
        require(history && is_hex(hash, 64));
        const auto bytes = read_file(*history, hash.c_str(), reclaim_plan_cap);
        require(digest(bytes) == hash);
        std::string_view body(bytes);
        require(take(body) == "KNETSENTRY-RECLAIM-1" && take(body) == e.pair && take(body) == (raw ? "raw" : "index") &&
            take(body) == (raw ? e.raw_binding : e.index_binding));
        const auto count = number(take(body)); require(count > 0 && count <= reclaim_object_limit);
        std::vector<DirectObjectReference> refs;
        for (std::uint64_t i = 0; i < count; ++i) {
            DirectObjectReference ref{take(body), take(body), 0};
            const auto size = number(take(body)); require(size <= DirectObjectDirectory::object_cap);
            ref.bytes = static_cast<std::size_t>(size); refs.push_back(std::move(ref));
        }
        require(body.empty() && plan_bytes(e, raw, refs) == bytes);
        return refs;
    }
    [[nodiscard]] std::string derive_plan(const VolumeGeneration& e, bool raw, bool persist) const {
        require(history != nullptr);
        const auto loc = retention_location(e, raw, false);
        const auto bytes = plan_bytes(e, raw, physical_inventory(*loc, e, raw));
        const auto hash = digest(bytes);
        struct stat st{};
        if (fstatat(history->fd(), hash.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
            require(read_file(*history, hash.c_str(), reclaim_plan_cap) == bytes);
            synchronize_file(*history, hash.c_str());
        } else { require(persist && errno == ENOENT, StoreStatus::Unavailable); publish(*history, hash.c_str(), bytes, 0); }
        return hash;
    }
    void verify_reclamation(std::size_t n, const VolumeGeneration& e, bool allow_pending = false) const {
        const auto& r = e.reclamation;
        require((r.pending | r.expired) != 0 && (allow_pending || r.pending == 0), StoreStatus::Unavailable);
        verify_retired_receipts(n, e);
        if (!r.raw_plan.empty()) static_cast<void>(read_plan(e, true));
        if (!r.index_plan.empty()) static_cast<void>(read_plan(e, false));
        const auto excluded = r.pending | r.expired;
        const auto check_times = [&](const auto& records, const auto& received) {
            std::uint64_t oldest{}, newest{};
            for (const auto& record : records) {
                const auto time = received(record);
                oldest = oldest == 0 ? time : std::min(oldest, time); newest = std::max(newest, time);
            }
            require(oldest == r.oldest_ms && newest == r.newest_ms);
        };
        if ((excluded & 1U) == 0) {
            const auto raw = retained_raw(n, e);
            check_times(raw->records, [](const auto& record) { return record.received_ms; });
        }
        if ((excluded & 2U) == 0) {
            const auto rows = verified_snapshot(n, e);
            check_times(rows, [](const auto& row) { return row.summary.received_ms; });
        }
    }
    [[nodiscard]] std::pair<std::uint64_t, std::uint64_t> retention_times(std::size_t n, const VolumeGeneration& e) const {
        if (e.reclamation.expired != 0) {
            verify_reclamation(n, e);
            return {e.reclamation.oldest_ms, e.reclamation.newest_ms};
        }
        require(e.reclamation.pending == 0, StoreStatus::Unavailable);
        const auto owner = open_bound(e);
        require(static_cast<bool>(owner), StoreStatus::Unavailable);
        const auto raw = owner->impl_->load();
        require(owner->impl_->read_index(*raw).size() == raw->committed && owner->impl_->seal_value(*raw) == e.seal);
        verify_backfill(*owner, n, e);
        std::uint64_t oldest{}, newest{};
        for (const auto& record : raw->records) {
            oldest = oldest == 0 ? record.received_ms : std::min(oldest, record.received_ms);
            newest = std::max(newest, record.received_ms);
        }
        return {oldest, newest};
    }
    [[nodiscard]] ReclamationState derive_reclamation(std::size_t n, const VolumeGeneration& e, unsigned roles, bool persist) const {
        require(roles != 0 && roles <= 3 && e.reclamation.pending == 0 && (roles & e.reclamation.expired) == 0 &&
            (roles & e.expiration.roles) == roles && !e.index_snapshot.name.empty() && is_hex(e.commitment_root, 64), StoreStatus::Invalid);
        const auto [oldest, newest] = retention_times(n, e);
        const auto& a = e.expiration;
        require(oldest != 0 && expiration_matches(e, a.assessed_ms, {a.raw_age_ms, a.index_age_ms, a.policy_revision}, newest), StoreStatus::Invalid);
        verify_retired_receipts(n, e);
        auto next = e.reclamation;
        next.pending = roles; next.oldest_ms = oldest; next.newest_ms = newest;
        if ((roles & 1U) != 0) next.raw_plan = derive_plan(e, true, persist);
        if ((roles & 2U) != 0) next.index_plan = derive_plan(e, false, persist);
        return next;
    }
    void execute_plan(const VolumeGeneration& e, bool raw, bool remove) const {
        const auto plan = read_plan(e, raw);
        const auto loc = retention_location(e, raw, true);
        const auto current = physical_inventory(*loc, e, raw);
        require(remove || current.empty());
        // Check the entire surviving subset before the first unlink. Absence
        // is permitted only because the precise intent is already committed.
        for (const auto& ref : current) require(std::ranges::find(plan, ref) != plan.end());
        for (const auto& ref : current) static_cast<void>(physical_ref(*loc, ref.name, true, &ref));
        require(physical_inventory(*loc, e, raw).empty());
        require(fsync(loc->fd()) == 0, StoreStatus::IoError); loc->verify();
    }
    void finish_reclamation(std::size_t n) {
        verify(); require(reclaiming && *reclaiming == n && !pending_manifest && !receipt_fault && !sealed_audit_fault && !handoff, StoreStatus::Unavailable);
        auto entry = entries.at(n);
        require(entry.reclamation.pending != 0);
        verify_reclamation(n, entry, true);
        if ((entry.reclamation.pending & 1U) != 0) execute_plan(entry, true, true);
        if ((entry.reclamation.pending & 2U) != 0) execute_plan(entry, false, true);
        entry.reclamation.expired |= entry.reclamation.pending; entry.reclamation.pending = 0;
        verify_reclamation(n, entry);
        auto updated = entries; updated.set(n, std::move(entry));
        verify(); poisoned = true; entries = std::move(updated); commit(true);
        reclaiming.reset();
    }
    // All legacy pairs without a committed index keep the original scan path.
    // A modern cumulative root covers every historical generation before the active one.
    [[nodiscard]] AppendResult lookup_receipt(const RawInput& input) const {
        const auto active = entries.size() - 1;
        auto result = lease(active)->probe_receipt(input);
        if (result.status != StoreStatus::NotFound && result.status != StoreStatus::ExactRetry) return result;
        if (result.id != 0) result.id = global_id(active, result.id);
        const auto prefix = active != 0 ? entries.at(active - 1) : VolumeGeneration{};
        if (!prefix.receipt_root.empty()) {
            if (!history) throw Failure{StoreStatus::IntegrityFailure};
            EventId found_id{};
            const auto key = receipt_key(input);
            try { found_id = receipt_lookup(*history, prefix.receipt_root, key).id; }
            catch (const Failure&) { receipt_fault = true; throw; }
            if (found_id == 0) return result;
            require(result.status == StoreStatus::NotFound && (found_id - 1) / volume_stride < active);
            const auto n = static_cast<std::size_t>((found_id - 1) / volume_stride);
            const auto entry = entries.at(n);
            if (entry.reclamation.expired != 0) {
                verify_reclamation(n, entry);
                const auto leaf = receipt_lookup(*history, entry.commitment_root, key);
                require(leaf.id == found_id && is_hex(leaf.commitment, 64));
                return leaf.commitment == receipt_commitment(input) ? AppendResult{StoreStatus::ExactRetry, found_id, Durability::Durable} :
                    AppendResult{StoreStatus::Conflict, 0, Durability::None};
            }
            const auto probe = lease(n)->probe_receipt(input);
            if (probe.status == StoreStatus::Conflict) return probe;
            if (probe.status != StoreStatus::ExactRetry && probe.status != StoreStatus::NotFound) return probe;
            require(probe.status == StoreStatus::ExactRetry && global_id(n, probe.id) == found_id);
            return {StoreStatus::ExactRetry, found_id, Durability::None};
        }
        for (std::size_t n = 0; n < active; ++n) {
            const auto probe = lease(n)->probe_receipt(input);
            if (probe.status == StoreStatus::ExactRetry) {
                require(result.status == StoreStatus::NotFound);
                result = {StoreStatus::ExactRetry, global_id(n, probe.id), Durability::None};
            } else if (probe.status != StoreStatus::NotFound) return probe;
        }
        return result;
    }
    [[nodiscard]] AppendResult append_at(const RawInput& input, std::size_t n) {
        const auto entry = entries.at(n);
        if (entry.reclamation.expired != 0) {
            verify_reclamation(n, entry);
            const auto leaf = receipt_lookup(*history, entry.commitment_root, receipt_key(input));
            require(leaf.id != 0 && (leaf.id - 1) / volume_stride == n && is_hex(leaf.commitment, 64));
            return leaf.commitment == receipt_commitment(input) ? AppendResult{StoreStatus::ExactRetry, leaf.id, Durability::Durable} :
                AppendResult{StoreStatus::Conflict, 0, Durability::None};
        }
        auto result = lease(n)->append(input);
        if (result.id != 0) result.id = global_id(n, result.id);
        return result;
    }
    void release_sealed() {
        for (auto it = stores.begin(); it != stores.end();) {
            if (it->first + 1 < entries.size() && !entries.at(it->first).seal.empty()) it = stores.erase(it);
            else ++it;
        }
    }
    void open_entry(std::size_t n, const VolumeGeneration& e) {
        if (e.reclamation.pending != 0) { require(!reclaiming); reclaiming = n; }
        if ((e.reclamation.expired | e.reclamation.pending) != 0) {
            try { verify_reclamation(n, e, true); }
            catch (const Failure&) { sealed_audit_fault = true; }
            catch (const std::runtime_error&) { sealed_audit_fault = true; }
            return;
        }
        auto owner = open_bound(e);
        if (!e.seal.empty()) {
            if (!owner) sealed_audit_fault = true;
            else {
                try { verify_backfill(*owner, n, e); }
                catch (const Failure&) { sealed_audit_fault = true; }
                catch (const std::runtime_error&) { sealed_audit_fault = true; }
            }
            owner.reset();
        }
        set_owner(n, std::move(owner));
    }
    void bind_entries() {
        if (raw_pool.empty() || reclaiming) return;
        const bool migration = entries.front().raw_binding.empty();
        const auto next_pins = configured_pins(pool_pins);
        if (migration) {
            for (std::size_t n = 0; n < entries.size(); ++n) {
                const auto owner = lease(n);
                auto e = entries.at(n);
                e.raw_binding = storage_binding(owner->impl_->config.raw);
                e.index_binding = storage_binding(owner->impl_->config.index);
                entries.set(n, std::move(e));
            }
        }
        if (migration || next_pins != pool_pins) { require(!reclaiming, StoreStatus::Unavailable); pool_pins = next_pins; commit(true); }
    }
    [[nodiscard]] StoreStatus refresh(bool audit_sealed = false) {
        verify();
        if (raw_pool.empty()) {
            entries.visit(entries.size(), [](std::size_t, const VolumeGeneration&) {});
            return StoreStatus::Ok;
        }
        bool available = true;
        bool sealed_available = true;
        const auto prefix = entries.size() > 1 ? entries.at(entries.size() - 2) : VolumeGeneration{};
        if (!prefix.receipt_root.empty()) {
            try {
                if (prefix.receipt_root != "-") {
                    if (!history) throw Failure{StoreStatus::IntegrityFailure};
                    static_cast<void>(receipt_node_read(*history, prefix.receipt_root));
                    if (audit_sealed && receipt_fault) {
                        auto remaining = prefix.receipt_count;
                        receipt_audit(*history, prefix.receipt_root, remaining, (entries.size() - 1) * volume_stride);
                        require(remaining == 0);
                        receipt_fault = false;
                    }
                }
            } catch (const Failure&) { receipt_fault = true; available = false; }
        }
        entries.visit(entries.size(), [&](std::size_t n, const VolumeGeneration& e) {
            try {
                if ((e.reclamation.expired | e.reclamation.pending) != 0) {
                    if (e.reclamation.pending != 0) { available = false; return; }
                    if (audit_sealed) verify_reclamation(n, e);
                    else if (((e.reclamation.expired & 1U) == 0 && (!parent_ready(raw_pool[e.raw_slot]) || !bound_path(e.raw_path, e.raw_binding, true))) ||
                        ((e.reclamation.expired & 2U) == 0 && (!parent_ready(index_pool[e.index_slot]) || !bound_path(e.index_path, e.index_binding)))) {
                        available = false; sealed_available = false;
                    }
                    return;
                }
                if (!parent_ready(raw_pool[e.raw_slot]) || !parent_ready(index_pool[e.index_slot])) {
                    available = false;
                    if (!e.seal.empty()) sealed_available = false;
                    return;
                }
                if (!e.seal.empty()) {
                    if (audit_sealed) {
                        // Opening a sealed owner verifies both bindings and the
                        // entire pair. No second path lookup needed.
                        const auto owner = open_bound(e);
                        require(static_cast<bool>(owner), StoreStatus::Unavailable);
                        verify_backfill(*owner, n, e);
                    } else if (!bound_path(e.raw_path, e.raw_binding, true) || !bound_path(e.index_path, e.index_binding)) {
                        available = false; sealed_available = false;
                    }
                    return;
                }
                if (!resident(n)) set_owner(n, open_bound(e));
                auto* owner = resident(n);
                if (!owner) { available = false; return; }
                // Keep the observed raw and indexed prefixes across remounts.
                // Dropping the owner would lose in-process rollback detection.
                owner->impl_->raw_location.rebind();
                owner->impl_->index_location->rebind();
            } catch (const Failure&) { available = false; if (!e.seal.empty()) sealed_available = false; }
              catch (const std::runtime_error&) { available = false; if (!e.seal.empty()) sealed_available = false; }
        });
        if (audit_sealed) sealed_audit_fault = !sealed_available;
        return available && !sealed_audit_fault && !receipt_fault ? StoreStatus::Ok : StoreStatus::Unavailable;
    }
    [[nodiscard]] StoreStatus scrub_step() {
        require(!raw_pool.empty() && catalog.count == entries.size() && catalog.count > 1);
        if (scrub_catalog != catalog) {
            scrub_raw_slots.fill(false); scrub_index_slots.fill(false);
            entries.visit(entries.size(), [&](std::size_t, const VolumeGeneration& e) {
                check_entry_shape(e);
                if ((e.reclamation.expired & 1U) == 0) scrub_raw_slots[e.raw_slot] = true;
                if ((e.reclamation.expired & 2U) == 0) scrub_index_slots[e.index_slot] = true;
            });
            scrub_next = 0; scrub_failed = false; scrub_catalog = catalog;
        }
        // Parent identity checks are bounded by the configured role-slot
        // inventory and catch an entire used medium disappearing immediately.
        const auto mark_fault = [&] { scrub_failed = true; sealed_audit_fault = true; };
        for (std::size_t n = 0; n < raw_pool.size(); ++n)
            if (scrub_raw_slots[n] && !parent_ready(raw_pool[n])) mark_fault();
        for (std::size_t n = 0; n < index_pool.size(); ++n)
            if (scrub_index_slots[n] && !parent_ready(index_pool[n])) mark_fault();
        const auto historical = entries.size() - 1;
        require(scrub_next < historical);
        const auto end = scrub_next + std::min(scrub_batch, historical - scrub_next);
        while (scrub_next < end) {
            try {
                const auto e = entries.at(scrub_next);
                require(!e.seal.empty() && !e.receipt_root.empty());
                if ((e.reclamation.expired | e.reclamation.pending) != 0) verify_reclamation(scrub_next, e);
                else {
                    const auto owner = open_bound(e);
                    require(static_cast<bool>(owner), StoreStatus::Unavailable);
                    verify_backfill(*owner, scrub_next, e);
                }
            } catch (const Failure&) { mark_fault(); }
              catch (const std::runtime_error&) { mark_fault(); }
            ++scrub_next;
        }
        if (scrub_next == historical) {
            if (!scrub_failed) sealed_audit_fault = false;
            scrub_next = 0; scrub_failed = false;
        }
        return sealed_audit_fault ? StoreStatus::Unavailable : StoreStatus::Ok;
    }
    void require_ready() { require(!reclaiming && !pending_manifest && refresh() == StoreStatus::Ok, StoreStatus::Unavailable); }
    void seal_legacy_history() {
        // A legacy journal with no transitions cannot express a catalog until
        // the first actual rollover. Never fabricate transition records.
        if (history_count() == 0 || entries.size() <= 1 || !entries.at(entries.size() - 2).receipt_root.empty()) return;
        auto updated = entries;
        bool changed = false;
        ReceiptPrefix prefix;
        open_history(true);
        for (std::size_t n = 0; n + 1 < entries.size(); ++n) {
            auto entry = entries.at(n);
            if (!entry.receipt_root.empty()) { prefix = {entry.receipt_root, entry.receipt_count}; continue; }
            const auto owner = lease(n);
            if (entry.seal.empty()) entry.seal = owner->impl_->seal();
            prefix = extend_receipts(owner, n, entry.seal, prefix, true);
            entry.receipt_root = prefix.root; entry.receipt_count = prefix.count;
            updated.set(n, std::move(entry));
            changed = true;
        }
        if (!changed) return;
        verify();
        poisoned = true;
        entries = std::move(updated);
        commit(true);
    }

    void reopen() {
        auto contents = names(state);
        std::ranges::sort(contents);
        if (std::erase(contents, history_directory) == 1) open_history(false);
        if (std::erase(contents, direct_directory) == 1) { direct_root = true; verify_control_root(); }
        const bool interrupted = !raw_pool.empty() && contents == std::vector<std::string>{volume_manifest, "volumes.v1.pending"};
        require(interrupted || contents == std::vector<std::string>{volume_manifest});
        committed = read_file(state, volume_manifest, manifest_cap);
        entries = decode(committed, id, handoff, transitions, pool_pins, journal, catalog);
        select_direct_parents(pool_pins);
        if (!raw_pool.empty()) check_configured_inventory();
        entries.visit(entries.size(), [&](std::size_t n, const VolumeGeneration& e) {
            if (raw_pool.empty()) check_entry(e, false, n);
            open_entry(n, e);
        });
        const auto prefix = entries.size() > 1 ? entries.at(entries.size() - 2) : VolumeGeneration{};
        if (!prefix.receipt_root.empty()) {
            try {
                if (!history) throw Failure{StoreStatus::IntegrityFailure};
                auto remaining = prefix.receipt_count;
                receipt_audit(*history, prefix.receipt_root, remaining, (entries.size() - 1) * volume_stride);
                require(remaining == 0);
            } catch (const Failure&) { receipt_fault = true; }
        }
        if (!interrupted) { bind_entries(); return; }
        pending_manifest = read_file(state, "volumes.v1.pending", manifest_cap);
        // A verified V3 control file can stay pending across evidence-media
        // outages. Do not grant admission or alter it until recovery succeeds.
        const auto status = recover_pending();
        require(status == StoreStatus::Ok || (!entries.front().raw_binding.empty() &&
            status == StoreStatus::Unavailable && !poisoned), status);
    }
    StoreStatus recover_pending() try {
        if (!pending_manifest) return StoreStatus::Ok;
        verify();
        // Recover only a verified extension or an active index replacement.
        // An unpublished new generation cannot have received acknowledged rows.
        const auto candidate = *pending_manifest;
        std::string candidate_id;
        std::optional<VolumeHandoff> next_handoff;
        std::vector<VolumeTransition> next_transitions;
        PoolPins next_pins; JournalRef next_journal, next_catalog;
        auto next = decode(candidate, candidate_id, next_handoff, next_transitions, next_pins, next_journal, next_catalog, false);
        require(candidate_id == id && (catalog.count == 0 || next_catalog.count != 0));
        // A V2-to-V3 migration changes only verified identity bindings.
        const bool migration = entries.front().raw_binding.empty() && !next.front().raw_binding.empty() &&
            next.size() == entries.size();
        if (migration) {
            for (std::size_t n = 0; n < entries.size(); ++n) {
                const auto owner = lease(n);
                auto verified = entries.at(n);
                verified.raw_binding = storage_binding(owner->impl_->config.raw);
                verified.index_binding = storage_binding(owner->impl_->config.index);
                require(verified == next.at(n));
            }
            require(next_handoff == handoff && history_extends(next_journal, next_transitions, true) &&
                next_pins == configured_pins(pool_pins));
        }
        // A seal-only migration may change no identity, path, role, history,
        // handoff or parent pin. Re-derive every newly committed seal from the
        // original exclusively held pair before recovering the publication.
        bool sealing = !migration && next.size() == entries.size() && next_catalog.count != 0;
        bool new_seal = false;
        if (sealing) {
            for (std::size_t n = 0; n < entries.size(); ++n) {
                auto expected = entries.at(n);
                if (n + 1 < entries.size() && expected.seal.empty() && !next.at(n).seal.empty()) {
                    new_seal = true;
                    expected.seal = next.at(n).seal;
                }
                if (n + 1 < entries.size() && expected.receipt_root.empty() && !next.at(n).receipt_root.empty()) {
                    new_seal = true;
                    expected.receipt_root = next.at(n).receipt_root; expected.receipt_count = next.at(n).receipt_count;
                }
                if (expected != next.at(n)) { sealing = false; break; }
            }
        }
        sealing = sealing && new_seal;
        if (sealing) {
            require(next_handoff == handoff && next_pins == pool_pins && history_extends(next_journal, next_transitions, true));
            ReceiptPrefix prefix;
            for (std::size_t n = 0; n + 1 < entries.size(); ++n) {
                if (entries.at(n).seal != next.at(n).seal || entries.at(n).receipt_root != next.at(n).receipt_root) {
                    const auto owner = lease(n);
                    require(owner->impl_->seal() == next.at(n).seal);
                    if (!next.at(n).receipt_root.empty()) {
                        const auto verified = extend_receipts(owner, n, next.at(n).seal, prefix, false, next.at(n).receipt_root);
                        require(verified.root == next.at(n).receipt_root && verified.count == next.at(n).receipt_count);
                    }
                }
                if (!next.at(n).receipt_root.empty()) prefix = {next.at(n).receipt_root, next.at(n).receipt_count};
            }
        }
        bool backfill = false;
        if (!migration && !sealing && next.size() == entries.size() && next_catalog.count != 0) {
            std::optional<std::size_t> changed;
            bool compatible = true;
            for (std::size_t n = 0; n < entries.size(); ++n) {
                auto expected = entries.at(n);
                const auto candidate_entry = next.at(n);
                if (expected == candidate_entry) continue;
                if (changed || n + 1 == entries.size() || !expected.commitment_root.empty() ||
                    candidate_entry.commitment_root.empty()) { compatible = false; break; }
                expected.commitment_root = candidate_entry.commitment_root;
                if (expected != candidate_entry) { compatible = false; break; }
                changed = n;
            }
            if (compatible && changed) {
                require(next_handoff == handoff && !handoff && next_pins == pool_pins &&
                    history_extends(next_journal, next_transitions, true));
                const auto entry = next.at(*changed);
                const auto owner = open_bound(entries.at(*changed));
                require(static_cast<bool>(owner), StoreStatus::Unavailable);
                require(derive_backfill(*owner, *changed, entry, false) == entry.commitment_root);
                backfill = true;
            }
        }
        bool hold_update = false;
        if (!migration && !sealing && !backfill && next.size() == entries.size() && next_catalog.count != 0) {
            std::optional<std::size_t> changed;
            bool compatible = true;
            for (std::size_t n = 0; n < entries.size(); ++n) {
                auto expected = entries.at(n);
                const auto candidate_entry = next.at(n);
                if (expected == candidate_entry) continue;
                const auto prior = expected.holds;
                const auto proposed = candidate_entry.holds;
                if (changed || n + 1 == entries.size() || prior.revision == std::numeric_limits<std::uint64_t>::max() ||
                    proposed.revision != prior.revision + 1 || (prior.raw == proposed.raw && prior.index == proposed.index)) {
                    compatible = false; break;
                }
                expected.holds = proposed;
                if (expected != candidate_entry) { compatible = false; break; }
                changed = n;
            }
            if (compatible && changed) {
                require(next_handoff == handoff && !handoff && next_pins == pool_pins &&
                    history_extends(next_journal, next_transitions, true));
                require(!receipt_fault && !sealed_audit_fault, StoreStatus::Unavailable);
                verify_hold_target(*changed, entries.at(*changed));
                hold_update = true;
            }
        }
        bool reference_update = false;
        if (!migration && !sealing && !backfill && !hold_update && next.size() == entries.size() && next_catalog.count != 0) {
            std::optional<std::size_t> changed;
            bool compatible = true;
            for (std::size_t n = 0; n < entries.size(); ++n) {
                auto expected = entries.at(n);
                const auto candidate_entry = next.at(n);
                if (expected == candidate_entry) continue;
                if (changed || n + 1 == entries.size() || !single_reference_change(expected.protection, candidate_entry.protection)) {
                    compatible = false; break;
                }
                expected.protection = candidate_entry.protection;
                if (expected != candidate_entry) { compatible = false; break; }
                changed = n;
            }
            if (compatible && changed) {
                require(next_handoff == handoff && !handoff && next_pins == pool_pins &&
                    history_extends(next_journal, next_transitions, true));
                require(!receipt_fault && !sealed_audit_fault, StoreStatus::Unavailable);
                verify_hold_target(*changed, entries.at(*changed));
                reference_update = true;
            }
        }
        bool expiration_update = false;
        if (!migration && !sealing && !backfill && !hold_update && !reference_update &&
            next.size() == entries.size() && next_catalog.count != 0) {
            std::optional<std::size_t> changed;
            bool compatible = true;
            for (std::size_t n = 0; n < entries.size(); ++n) {
                auto expected = entries.at(n);
                const auto candidate_entry = next.at(n);
                if (expected == candidate_entry) continue;
                if (changed || n + 1 == entries.size() ||
                    expected.expiration.revision == std::numeric_limits<std::uint64_t>::max() ||
                    candidate_entry.expiration.revision != expected.expiration.revision + 1) {
                    compatible = false; break;
                }
                expected.expiration = candidate_entry.expiration;
                if (expected != candidate_entry) { compatible = false; break; }
                changed = n;
            }
            if (compatible && changed) {
                require(next_handoff == handoff && !handoff && next_pins == pool_pins &&
                    history_extends(next_journal, next_transitions, true));
                require(!receipt_fault && !sealed_audit_fault, StoreStatus::Unavailable);
                verify_expiration_target(*changed, next.at(*changed));
                expiration_update = true;
            }
        }
        bool snapshot_update = false;
        if (!migration && !sealing && !backfill && !hold_update && !reference_update && !expiration_update &&
            next.size() == entries.size() && next_catalog.count != 0) {
            std::optional<std::size_t> changed;
            bool compatible = true;
            for (std::size_t n = 0; n < entries.size(); ++n) {
                auto expected = entries.at(n);
                const auto candidate_entry = next.at(n);
                if (expected == candidate_entry) continue;
                if (changed || n + 1 == entries.size() || !expected.index_snapshot.name.empty() ||
                    candidate_entry.index_snapshot.name.empty()) { compatible = false; break; }
                expected.index_snapshot = candidate_entry.index_snapshot;
                if (expected != candidate_entry) { compatible = false; break; }
                changed = n;
            }
            if (compatible && changed) {
                require(next_handoff == handoff && !handoff && next_pins == pool_pins &&
                    history_extends(next_journal, next_transitions, true));
                require(!receipt_fault && !sealed_audit_fault, StoreStatus::Unavailable);
                const auto entry = next.at(*changed);
                const auto owner = open_bound(entry);
                require(static_cast<bool>(owner), StoreStatus::Unavailable);
                verify_backfill(*owner, *changed, entry);
                const auto& loc = *owner->impl_->index_location;
                if (loc.direct()) {
                    const auto status = loc.authority().synchronize_index_snapshot(entry.index_snapshot);
                    require(status == StoreStatus::Ok, status);
                } else synchronize_file(loc, snapshot_name);
                owner->impl_->raw_location.verify(); loc.verify();
                snapshot_update = true;
            }
        }
        bool reclamation_update = false;
        auto next_reclaiming = reclaiming;
        if (!migration && !sealing && !backfill && !hold_update && !reference_update && !expiration_update && !snapshot_update &&
            next.size() == entries.size() && next_catalog.count != 0) {
            std::optional<std::size_t> changed;
            bool compatible = true;
            for (std::size_t n = 0; n < entries.size(); ++n) {
                auto expected = entries.at(n);
                const auto candidate_entry = next.at(n);
                if (expected == candidate_entry) continue;
                if (changed || n + 1 == entries.size() || expected.reclamation == candidate_entry.reclamation) { compatible = false; break; }
                expected.reclamation = candidate_entry.reclamation;
                if (expected != candidate_entry) { compatible = false; break; }
                changed = n;
            }
            if (compatible && changed) {
                require(next_handoff == handoff && !handoff && next_pins == pool_pins &&
                    history_extends(next_journal, next_transitions, true) && !receipt_fault);
                const auto prior = entries.at(*changed), proposed = next.at(*changed);
                if (prior.reclamation.pending == 0) {
                    require(!reclaiming);
                    require(derive_reclamation(*changed, prior, proposed.reclamation.pending, false) == proposed.reclamation);
                    next_reclaiming = *changed;
                } else {
                    require(reclaiming && *reclaiming == *changed);
                    auto expected = prior.reclamation;
                    expected.expired |= expected.pending; expected.pending = 0;
                    require(expected == proposed.reclamation);
                    verify_reclamation(*changed, prior, true);
                    if ((prior.reclamation.pending & 1U) != 0) execute_plan(prior, true, false);
                    if ((prior.reclamation.pending & 2U) != 0) execute_plan(prior, false, false);
                    next_reclaiming.reset();
                }
                reclamation_update = true;
            }
        }
        require(!reclaiming || reclamation_update);
        const bool metadata_only = next == entries || migration || sealing || backfill || hold_update || reference_update || expiration_update || snapshot_update || reclamation_update;
        const bool legacy_extension = !metadata_only && history_count() == 0 && next_journal.count == 0 && next_transitions.empty() &&
            committed.substr(65).starts_with("KNETSENTRY-VOLUMES-V1\n") && candidate.substr(65).starts_with("KNETSENTRY-VOLUMES-V1\n");
        require(legacy_extension || history_extends(next_journal, next_transitions, metadata_only));
        const bool pin_update = next_pins != pool_pins;
        if (pin_update && !migration) require(metadata_only && next_handoff == handoff &&
            next_pins == configured_pins(pool_pins));
        require(!metadata_only || migration || sealing || backfill || hold_update || reference_update || expiration_update || snapshot_update || reclamation_update || pin_update || next_handoff != handoff);
        require(metadata_only || (next_handoff == handoff && !pin_update));
        const bool relocation = !metadata_only && next.size() == entries.size() &&
            entries.prefix_equal(next, entries.size() - 1);
        if (metadata_only) {
            poisoned = true;
            if (migration || sealing || backfill || hold_update || reference_update || expiration_update || snapshot_update || reclamation_update) entries = next;
            pool_pins = next_pins;
            // Only the durable handoff intent, verified bindings, seals, backfill or holds changed; no evidence pair changed.
        } else if (relocation) {
            check_entry(next.back(), true);
            const auto& old = entries.back();
            require(old.raw_binding.empty() || (parent_ready(raw_pool[old.raw_slot]) &&
                bound_path(old.raw_path, old.raw_binding, true) && parent_ready(index_pool[next.back().index_slot]) &&
                bound_path(next.back().index_path, next.back().index_binding)), StoreStatus::Unavailable);
            const auto destination = inspect_role(next.back().index_path, next.back().index_binding);
            const auto authority = existing_authority(next.back().index_path, next.back().index_binding);
            require(direct_pin(next.back().index_binding) || next.back().index_binding.empty() || storage_binding(destination) == next.back().index_binding, StoreStatus::Unavailable);
            if (auto* owner = active_owner()) {
                const bool missing = !old.index_binding.empty() && !bound_path(old.index_path, old.index_binding);
                if (missing) {
                    owner->impl_->raw_location.rebind();
                    owner->relocate_projection(destination, false, true, authority, next.back().index_binding);
                } else {
                    const auto old_pending = owner->pending(0, {}, 1);
                    require(old_pending.status == StoreStatus::Ok, old_pending.status);
                    owner->relocate_projection(destination, false, old_pending.ids.empty(), authority, next.back().index_binding);
                }
            } else {
                // A missing original projection can be reconstructed only from
                // its bound, complete raw source. The pending candidate must
                // already contain every committed row, never just a subset.
                require(!bound_path(entries.back().index_path, entries.back().index_binding), StoreStatus::Unavailable);
                auto replacement = open_bound(next.back());
                require(static_cast<bool>(replacement), StoreStatus::Unavailable);
                const auto complete = replacement->pending(0, {}, 1);
                require(complete.status == StoreStatus::Ok && complete.ids.empty());
                set_owner(entries.size() - 1, std::move(replacement));
            }
            poisoned = true;
            entries = std::move(next);
        } else {
            require(next.size() == entries.size() + 1, StoreStatus::IntegrityFailure);
            ReceiptPrefix prefix;
            for (std::size_t n = 0; n < entries.size(); ++n) {
                auto expected = entries.at(n);
                if (expected.reclamation.expired != 0) {
                    verify_reclamation(n, expected);
                    require(expected == next.at(n));
                    prefix = {expected.receipt_root, expected.receipt_count};
                    continue;
                }
                const auto store = lease(n);
                const auto pending = store->pending(0, {}, 1);
                require(pending.status == StoreStatus::Ok, pending.status);
                require(pending.ids.empty(), StoreStatus::IndexPending);
                if (expected.seal.empty() && !next.at(n).seal.empty()) expected.seal = store->impl_->seal();
                if (expected.receipt_root.empty() && !next.at(n).receipt_root.empty()) {
                    const auto verified = extend_receipts(store, n, expected.seal, prefix, false, next.at(n).receipt_root);
                    expected.receipt_root = verified.root; expected.receipt_count = verified.count;
                }
                require(expected == next.at(n));
                if (!expected.receipt_root.empty()) prefix = {expected.receipt_root, expected.receipt_count};
            }
            check_entry(next.back());
            auto replacement = open_bound(next.back());
            require(static_cast<bool>(replacement), StoreStatus::Unavailable);
            const auto capacity = replacement->capacity();
            require(capacity.status == StoreStatus::Ok, capacity.status);
            require(capacity.value && capacity.value->usage.records == 0);
            poisoned = true;
            set_owner(entries.size(), std::move(replacement));
            entries = std::move(next);
        }
        const Fd fd(open_regular(state, "volumes.v1.pending"));
        state.verify_file_mount(fd.get());
        require(read_file(state, "volumes.v1.pending", manifest_cap) == candidate &&
            read_file(state, volume_manifest, manifest_cap) == committed && fsync(fd.get()) == 0);
        state.verify();
        require(renameat(state.fd(), "volumes.v1.pending", state.fd(), volume_manifest) == 0 &&
            fsync(state.fd()) == 0, StoreStatus::IoError);
        handoff = next_handoff; transitions = std::move(next_transitions); journal = std::move(next_journal); catalog = std::move(next_catalog);
        committed = candidate; pending_manifest.reset(); reclaiming = next_reclaiming; poisoned = false;
        release_sealed();
        verify(); bind_entries();
        return StoreStatus::Ok;
    } catch (const Failure& error) { return error.status; }
      catch (const std::runtime_error&) { return StoreStatus::Unavailable; }
};
VolumeEventStore::VolumeEventStore(const std::string& state_directory, SplitStorageConfig initial,
    std::size_t raw_slot, std::size_t index_slot) try
    : impl_(std::make_unique<Impl>(state_directory, initial.policy, initial.reserve_bytes, initial.raw.development_overlay)) {
    require(initial.raw_authority.empty() && initial.index_authority.empty() &&
        names(impl_->state).empty() && initial.raw.development_overlay == initial.index.development_overlay, StoreStatus::Invalid);
    auto store = std::make_unique<SplitEventStore>(initial, SplitOpenMode::Existing);
    VolumeGeneration e{raw_slot, index_slot, initial.raw.path, initial.index.path, store->pair_id()};
    impl_->check_entry(e);
    impl_->id = token(); impl_->set_owner(impl_->entries.size(), std::move(store)); impl_->entries.push_back(std::move(e));
    impl_->commit(false);
} catch (const Failure&) { throw std::runtime_error("volume manifest initialization refused"); }
VolumeEventStore::VolumeEventStore(const std::string& state_directory, StoragePolicy policy,
    std::uint64_t reserve_bytes, bool development_overlay) try
    : impl_(std::make_unique<Impl>(state_directory, policy, reserve_bytes, development_overlay)) {
    impl_->reopen();
} catch (const Failure&) { throw std::runtime_error("volume manifest reopening refused"); }
VolumeEventStore::VolumeEventStore(const std::string& state_directory, std::vector<std::string> raw_pool,
    std::vector<std::string> index_pool, bool initialize, StoragePolicy policy,
    std::uint64_t reserve_bytes, bool development_overlay, std::vector<std::string> direct_parents, bool discover_direct) try
    : impl_(std::make_unique<Impl>(state_directory, policy, reserve_bytes, development_overlay)) {
    impl_->configure(std::move(raw_pool), std::move(index_pool), std::move(direct_parents), discover_direct);
    if (!initialize) { impl_->reopen(); return; }
    // The desktop publishes bootstrap before its external anchor. The native
    // intent binds a fresh pair before its first file is published. Both markers
    // must be removed durably before this owner can admit any evidence.
    auto contents = names(impl_->state);
    if (std::erase(contents, direct_directory) == 1) { impl_->direct_root = true; impl_->verify_control_root(); }
    const auto has = [&](std::string_view name) { return std::ranges::find(contents, name) != contents.end(); };
    const bool bootstrap = has("bootstrap"), intent = has("initial.v1"), established = has(volume_manifest);
    require(contents.size() == static_cast<std::size_t>(bootstrap) + static_cast<std::size_t>(intent) + static_cast<std::size_t>(established) &&
        (!established || bootstrap || intent), StoreStatus::Invalid);
    if (bootstrap) require(read_file(impl_->state, "bootstrap", 5) == "KSB1\n");
    std::string initial_manifest;
    bool create = false;
    if (!intent && !established) impl_->select_direct_parents({});
    if (intent) {
        const auto bytes = read_file(impl_->state, "initial.v1", manifest_cap + 2);
        require(bytes.starts_with("C\n") || bytes.starts_with("A\n"));
        create = bytes.starts_with("C\n"); initial_manifest = bytes.substr(2);
    } else if (established) {
        initial_manifest = read_file(impl_->state, volume_manifest, manifest_cap);
    } else if (impl_->direct_parent(impl_->raw_pool.front()) || impl_->direct_parent(impl_->index_pool.front())) {
        impl_->pool_pins = impl_->configured_pins({});
        const auto suffix = ".knetsentry-generation-" + token();
        const auto raw = impl_->create_child(impl_->raw_pool.front(), suffix);
        const auto index = impl_->create_child(impl_->index_pool.front(), suffix);
        SplitStorageConfig c{raw, index, policy, reserve_bytes};
        if (impl_->direct_parent(impl_->raw_pool.front())) c.raw_authority = impl_->create_authority(raw.path, false);
        if (impl_->direct_parent(impl_->index_pool.front())) c.index_authority = impl_->create_authority(index.path, false);
        c.head_reserve = c.raw_authority.empty();
        VolumeGeneration e{0, 0, raw.path, index.path, {}};
        {
            const SplitEventStore store(c, SplitOpenMode::CreateNew);
            e.pair = store.pair_id();
            e.raw_binding = role_binding(store.impl_->raw_location, raw);
            e.index_binding = role_binding(*store.impl_->index_location, index);
        }
        impl_->check_entry(e);
        require(impl_->parent_ready(impl_->raw_pool.front()) && impl_->parent_ready(impl_->index_pool.front()), StoreStatus::Unavailable);
        initial_manifest = manifest_bytes(token(), policy, reserve_bytes, std::vector{e}, {}, {}, false, impl_->pool_pins);
        publish(impl_->state, "initial.v1", "A\n" + initial_manifest, reserve_bytes);
    } else {
        auto initial = personal_storage_locations(impl_->raw_pool.front(), impl_->index_pool.front(), development_overlay);
        initial.policy = policy; initial.reserve_bytes = reserve_bytes;
        initial.head_reserve = true;
        initial.raw_generation_children = initial.raw.path == impl_->raw_pool.front();
        initial.index_generation_children = initial.index.path == impl_->index_pool.front();
        // Never complete an unmarked partial legacy pair. Only an actually
        // empty pair may be authorized for fresh initialization.
        std::string pair;
        {
            Location raw(initial.raw), index(initial.index);
            create = names(raw).empty() && names(index).empty();
        }
        if (create) pair = token();
        else { const SplitEventStore old(initial, SplitOpenMode::Existing); pair = old.pair_id(); }
        const VolumeGeneration e{0, 0, initial.raw.path, initial.index.path, pair,
            storage_binding(initial.raw), storage_binding(initial.index)};
        impl_->check_entry(e);
        impl_->pool_pins = impl_->configured_pins({});
        initial_manifest = manifest_bytes(token(), policy, reserve_bytes, std::vector{e}, {}, {}, false, impl_->pool_pins);
        publish(impl_->state, "initial.v1", std::string(create ? "C\n" : "A\n") + initial_manifest, reserve_bytes);
    }
    std::optional<VolumeHandoff> initial_request;
    std::vector<VolumeTransition> initial_journal;
    PoolPins initial_pins; JournalRef initial_ref, initial_catalog;
    auto decoded = impl_->decode(initial_manifest, impl_->id, initial_request, initial_journal, initial_pins, initial_ref, initial_catalog);
    impl_->pool_pins = std::move(initial_pins);
    impl_->select_direct_parents(impl_->pool_pins);
    require(decoded.size() == 1 && !initial_request && initial_journal.empty() && initial_ref.count == 0 && initial_catalog.count == 0 && decoded.front().raw_slot == 0 && decoded.front().index_slot == 0);
    auto e = decoded.front(); impl_->check_entry(e);
    if (established) require(read_file(impl_->state, volume_manifest, manifest_cap) == initial_manifest);
    SplitStorageConfig initial = impl_->entry_config(e);
    auto store = std::make_unique<SplitEventStore>(initial, create ? SplitOpenMode::ResumeInitial : SplitOpenMode::Existing);
    impl_->set_owner(impl_->entries.size(), std::move(store)); impl_->entries.push_back(std::move(e));
    if (!established) impl_->commit(false);
    else impl_->committed = initial_manifest;
    // Markers are not evidence. Remove only after verifying the committed pair
    // and manifest, and synchronize each removal before allowing admissions.
    if (has("initial.v1") || !established) {
        require(read_file(impl_->state, "initial.v1", manifest_cap + 2) == std::string(create ? "C\n" : "A\n") + initial_manifest);
        require(unlinkat(impl_->state.fd(), "initial.v1", 0) == 0 && fsync(impl_->state.fd()) == 0, StoreStatus::IoError);
    }
    if (bootstrap) require(unlinkat(impl_->state.fd(), "bootstrap", 0) == 0 && fsync(impl_->state.fd()) == 0, StoreStatus::IoError);
    impl_->verify(); impl_->bind_entries();
} catch (const Failure&) { throw std::runtime_error("configured volume manifest refused"); }
VolumeEventStore::~VolumeEventStore() = default;
StoreStatus VolumeEventStore::recover_locations() try {
    auto ready = impl_->refresh(true);
    if (impl_->pending_manifest) {
        const auto recovered = impl_->recover_pending();
        if (recovered != StoreStatus::Ok) return recovered;
        ready = impl_->refresh(true);
    }
    if (impl_->reclaiming && !impl_->pending_manifest) {
        impl_->finish_reclamation(*impl_->reclaiming);
        ready = impl_->refresh(true);
    }
    if (ready == StoreStatus::Ok && !impl_->raw_pool.empty()) impl_->seal_legacy_history();
    if (impl_->raw_pool.empty()) return ready;
    const auto current = impl_->entries.back();
    const auto select = [&](bool raw, std::size_t slot, std::optional<std::uint64_t> device) -> std::optional<std::size_t> {
        const auto& pool = raw ? impl_->raw_pool : impl_->index_pool;
        for (const auto n : circular_order(slot, pool.size())) {
            if (impl_->safe_slot(raw, n) && impl_->eligible(pool[n], raw ? 8192 : index_cap(impl_->policy), device)) return n;
        }
        return {};
    };
    if (ready != StoreStatus::Ok) {
        // No raw receipt can be proven if its original medium disappeared.
        // Index loss is different: the index is entirely derived from raw.
        if (!impl_->parent_ready(impl_->raw_pool[current.raw_slot]) ||
            !impl_->bound_path(current.raw_path, current.raw_binding, true) ||
            impl_->bound_path(current.index_path, current.index_binding)) return ready;
        const auto slot = select(false, current.index_slot, {});
        if (!slot) return ready;
        const auto status = relocate_index(*slot, impl_->index_pool[*slot], true);
        if (status != StoreStatus::Ok) return status;
        return impl_->refresh(true);
    }
    // A read-only remount still permits verified historical reads. With no
    // unresolved raw commitment, ordinary rotation may preserve that history.
    const auto& store = impl_->required_active_owner();
    const bool raw_read_only = !store.impl_->raw_location.writable();
    const bool index_read_only = !store.impl_->index_location->writable();
    if (!raw_read_only && !index_read_only) return StoreStatus::Ok;
    const auto backlog = store.pending(0, {}, 1);
    if (backlog.status != StoreStatus::Ok) return backlog.status;
    if (!backlog.ids.empty()) {
        if (!index_read_only) return StoreStatus::Unavailable;
        const auto next = select(false, current.index_slot, impl_->inspect_role(current.index_path, current.index_binding).device);
        if (!next) return StoreStatus::Unavailable;
        return relocate_index(*next, impl_->index_pool[*next]);
    }
    const auto raw = raw_read_only ? select(true, current.raw_slot, impl_->inspect_role(current.raw_path, current.raw_binding).device) : std::optional{current.raw_slot};
    const auto index = index_read_only ? select(false, current.index_slot, impl_->inspect_role(current.index_path, current.index_binding).device) : std::optional{current.index_slot};
    if (!raw || !index) return StoreStatus::Unavailable;
    return rotate_slots(*raw, *index);
}
catch (const Failure& e) { return e.status; }
catch (const std::runtime_error&) { return StoreStatus::Unavailable; }
ReadResult<SplitCapacity> VolumeEventStore::recover_capacity(StoreStatus& recovery) try {
    recovery = recover_locations();
    // Recovery already verified every sealed pair, including its complete
    // projection. Reuse that result only within this serialized invocation.
    // Legacy unsealed history and unsuccessful recovery use the original path.
    if (recovery != StoreStatus::Ok || impl_->raw_pool.empty() ||
        (impl_->entries.size() > 1 && impl_->entries.at(impl_->entries.size() - 2).receipt_root.empty()))
        return capacity();
    impl_->verify();
    require(!impl_->pending_manifest && !impl_->receipt_fault && !impl_->sealed_audit_fault,
        StoreStatus::Unavailable);
    const auto* owner = impl_->active_owner();
    if (!owner) return {StoreStatus::Unavailable, std::nullopt};
    return owner->capacity();
} catch (const Failure& e) { return {e.status, std::nullopt}; }
  catch (const std::runtime_error&) { return {StoreStatus::Unavailable, std::nullopt}; }
ReadResult<SplitCapacity> VolumeEventStore::maintain_capacity(StoreStatus& recovery, EventId& next_pending) try {
    next_pending = 0;
    recovery = StoreStatus::Unavailable;
    impl_->verify();
    // Bootstrap, legacy migration, known trie faults, pending publication and
    // exceptional active-media repair use the original complete recovery path.
    if (impl_->raw_pool.empty() || impl_->catalog.count <= 1 || impl_->pending_manifest || impl_->receipt_fault || impl_->reclaiming)
        return recover_capacity(recovery);
    const auto prefix = impl_->entries.at(impl_->entries.size() - 2);
    if (prefix.receipt_root.empty()) return recover_capacity(recovery);
    const auto current = impl_->entries.back();
    auto* owner = impl_->active_owner();
    if (!owner || !impl_->parent_ready(impl_->raw_pool[current.raw_slot]) ||
        !impl_->parent_ready(impl_->index_pool[current.index_slot])) return recover_capacity(recovery);
    try {
        owner->impl_->raw_location.rebind(); owner->impl_->index_location->rebind();
        if (!owner->impl_->raw_location.writable() || !owner->impl_->index_location->writable())
            return recover_capacity(recovery);
    } catch (const Failure&) { return recover_capacity(recovery); }
      catch (const std::runtime_error&) { return recover_capacity(recovery); }
    try {
        if (prefix.receipt_root != "-") {
            if (!impl_->history) throw Failure{StoreStatus::IntegrityFailure};
            static_cast<void>(receipt_node_read(*impl_->history, prefix.receipt_root));
        }
    } catch (const Failure&) {
        impl_->receipt_fault = true;
        return {StoreStatus::Unavailable, std::nullopt};
    }
    recovery = impl_->scrub_step();
    if (recovery != StoreStatus::Ok) return {recovery, std::nullopt};
    const auto capacity = owner->capacity();
    if (capacity.status == StoreStatus::Ok && capacity.value && capacity.value->usage.pending != 0) {
        // All historical generations are sealed and fully indexed. A new
        // pending ID must belong to the active pair; verify it locally rather
        // than issuing another complete-history query in this same cycle.
        const auto page = owner->pending(0, {}, 1);
        require(page.status == StoreStatus::Ok, page.status);
        require(page.ids.size() == 1);
        next_pending = global_id(impl_->entries.size() - 1, page.ids.front());
    }
    return capacity;
} catch (const Failure& e) { return {e.status, std::nullopt}; }
  catch (const std::runtime_error&) { return {StoreStatus::Unavailable, std::nullopt}; }
ReadResult<SplitCapacity> VolumeEventStore::capacity() const try {
    impl_->require_ready();
    // Rotation requires every historical generation to have no pending rows.
    // Check the complete history before reporting the active pair's capacity.
    for (std::size_t n = 0; n + 1 < impl_->entries.size(); ++n) {
        const auto entry = impl_->entries.at(n);
        if (entry.reclamation.expired != 0) { impl_->verify_reclamation(n, entry); continue; }
        const auto store = impl_->lease(n);
        if (entry.seal.empty()) {
            const auto pending = store->pending(0, {}, 1);
            require(pending.status == StoreStatus::Ok && pending.ids.empty(), StoreStatus::Unavailable);
        }
    }
    return impl_->required_active_owner().capacity();
} catch (const Failure& e) { return {e.status, std::nullopt}; }
StoreStatus VolumeEventStore::rotate_slots(std::size_t raw_slot, std::size_t index_slot) try {
    impl_->require_ready();
    require(raw_slot < impl_->raw_pool.size() && index_slot < impl_->index_pool.size() &&
        !impl_->raw_pool[raw_slot].empty() && !impl_->index_pool[index_slot].empty(), StoreStatus::Invalid);
    const auto& current = impl_->entries.back();
    if (current.raw_slot == raw_slot && current.index_slot == index_slot) return StoreStatus::ExactRetry;
    return rotate({raw_slot, index_slot, impl_->raw_pool[raw_slot], impl_->index_pool[index_slot]});
} catch (const Failure& e) { return e.status; }
AppendResult VolumeEventStore::append(const RawInput& input) {
    if (!impl_->raw_pool.empty()) return append_with_overflow(input, impl_->raw_pool, impl_->index_pool);
    return append_direct(input);
}
std::string VolumeEventStore::manifest_id() const { return impl_->id; }
VolumeGeneration VolumeEventStore::active() const try {
    impl_->verify(); return impl_->entries.back();
} catch (const Failure&) { throw std::runtime_error("active volume state unavailable"); }
std::optional<VolumeHandoff> VolumeEventStore::handoff() const {
    impl_->verify(); return impl_->handoff;
}
StoreStatus VolumeEventStore::set_handoff(std::optional<VolumeHandoff> request) try {
    impl_->verify();
    require(!impl_->reclaiming && !impl_->pending_manifest, StoreStatus::Unavailable);
    if (request) {
        const auto valid = [](const auto& pool, const auto& slot) {
            return !slot || (*slot < pool.size() && !pool[*slot].empty());
        };
        require((request->raw || request->index) && valid(impl_->raw_pool, request->raw) &&
            valid(impl_->index_pool, request->index), StoreStatus::Invalid);
    }
    if (request == impl_->handoff) return StoreStatus::ExactRetry;
    impl_->handoff = request; impl_->commit(true); return StoreStatus::Ok;
} catch (const Failure& e) { return e.status; }
std::size_t VolumeEventStore::transition_count() const { impl_->verify(); return impl_->history_count(); }
std::vector<VolumeTransition> VolumeEventStore::transitions(std::size_t after, std::size_t limit) const {
    impl_->verify();
    if (after > impl_->history_count() || limit > 32) throw std::runtime_error("invalid transition page");
    const auto count = std::min(limit, impl_->history_count() - after);
    std::vector<VolumeTransition> result;
    for (std::size_t n = 0; n < count; ++n) {
        const auto index = after + n;
        result.push_back(impl_->journal.count != 0 ? history_at(*impl_->history, impl_->journal, index) : impl_->transitions.at(index));
    }
    return result;
}
StoreStatus VolumeEventStore::relocate_index(std::size_t slot, const std::string& parent, bool missing_index) try {
    if (missing_index) { impl_->verify(); require(!impl_->reclaiming && !impl_->pending_manifest, StoreStatus::Unavailable); } else impl_->require_ready();
    require(impl_->history_count() < history_max, StoreStatus::Exhausted);
    auto entry = impl_->entries.back();
    require(slot != entry.index_slot, StoreStatus::Invalid);
    if (!impl_->index_pool.empty()) require(slot < impl_->index_pool.size() && parent == impl_->index_pool[slot] &&
        impl_->safe_slot(false, slot), StoreStatus::Unavailable);
    if (missing_index) require(!impl_->bound_path(entry.index_path, entry.index_binding) &&
        impl_->bound_path(entry.raw_path, entry.raw_binding, true), StoreStatus::Unavailable);
    entry.index_slot = slot;
    const auto suffix = ".knetsentry-generation-" + token();
    entry.index_path = parent + '/' + suffix;
    impl_->check_entry(entry, true);
    // Verify the original raw history before allocating a replacement image.
    if (missing_index) {
        if (auto* owner = impl_->active_owner()) {
            owner->impl_->raw_location.rebind();
            static_cast<void>(owner->impl_->load(true));
        } else {
            const auto approval = impl_->inspect_role(entry.raw_path, entry.raw_binding);
            const Location raw_location(approval, impl_->existing_authority(entry.raw_path, entry.raw_binding), false, true, false, direct_pin(entry.raw_binding) ? entry.raw_binding : std::string{});
            require(role_binding(raw_location, approval) == entry.raw_binding, StoreStatus::Unavailable);
            auto raw = load_raw(raw_location, impl_->policy, entry.pair,
                entry.raw_path == impl_->raw_pool[entry.raw_slot], !raw_location.direct());
            recover_raw_head(raw_location, entry.pair, *raw, true, !raw_location.direct());
        }
    }
    const auto destination = impl_->create_child(parent, suffix);
    const auto authority = impl_->direct_parent(parent) ? impl_->create_authority(destination.path, false) : std::string{};
    impl_->verify();
    // The old image remains on disk. Do not serve from the new image until
    // the authoritative manifest has been durably replaced.
    if (auto* owner = impl_->active_owner()) {
        if (missing_index) owner->impl_->raw_location.rebind();
        owner->relocate_projection(destination, true, missing_index, authority);
        entry.index_binding = role_binding(*owner->impl_->index_location, destination);
    } else {
        require(missing_index, StoreStatus::Unavailable);
        // Restart with the old index absent: use only the bound raw directory,
        // finish any already-linked raw commitment, and build a complete image.
        {
            const auto approval = impl_->inspect_role(entry.raw_path, entry.raw_binding);
            const Location raw_location(approval, impl_->existing_authority(entry.raw_path, entry.raw_binding), false, true, false, direct_pin(entry.raw_binding) ? entry.raw_binding : std::string{});
            require(role_binding(raw_location, approval) == entry.raw_binding, StoreStatus::Unavailable);
            const Location replacement(destination, authority, true);
            entry.index_binding = role_binding(replacement, destination);
            const bool children = entry.raw_path == impl_->raw_pool[entry.raw_slot];
            auto raw = load_raw(raw_location, impl_->policy, entry.pair, children, !raw_location.direct());
            recover_raw_head(raw_location, entry.pair, *raw, true, !raw_location.direct());
            std::vector<EventId> ids;
            for (EventId id = 1; id <= raw->committed; ++id) ids.push_back(id);
            replacement.space(impl_->reserve, index_cap(impl_->policy));
            save_index(replacement, impl_->policy, impl_->reserve, entry.pair, *raw, ids, false);
            require(load_index(replacement, impl_->policy, entry.pair, *raw) == ids);
        }
        auto replacement = impl_->open_bound(entry);
        require(static_cast<bool>(replacement), StoreStatus::Unavailable);
        const auto complete = replacement->pending(0, {}, 1);
        require(complete.status == StoreStatus::Ok && complete.ids.empty());
        impl_->set_owner(impl_->entries.size() - 1, std::move(replacement));
    }
    impl_->poisoned = true;
    impl_->entries.set(impl_->entries.size() - 1, std::move(entry));
    impl_->append_transition({impl_->entries.back().raw_slot, impl_->entries.back().index_slot});
    impl_->commit(true);
    return StoreStatus::Ok;
} catch (const Failure& e) { return e.status; }
  catch (const std::runtime_error&) { return StoreStatus::Unavailable; }
StoreStatus VolumeEventStore::rotate(const VolumeTarget& target) try {
    impl_->require_ready();
    require(target.raw_slot < 128 && target.index_slot < 128 && !overlaps(target.raw_parent, target.index_parent) &&
        !overlaps(target.raw_parent, impl_->state_path) && !overlaps(target.index_parent, impl_->state_path), StoreStatus::Invalid);
    // A pending active projection can be rebuilt without changing raw identity.
    // A combined role change with pending work is still refused atomically.
    auto updated = impl_->entries;
    Impl::ReceiptPrefix receipt_prefix;
    for (std::size_t n = 0; n < impl_->entries.size(); ++n) {
        auto entry = impl_->entries.at(n);
        if (entry.reclamation.expired != 0) {
            impl_->verify_reclamation(n, entry);
            receipt_prefix = {entry.receipt_root, entry.receipt_count};
            continue;
        }
        const auto store = impl_->lease(n);
        // A verified sealed lease is complete by definition. Avoid a second
        // raw/index read merely to ask whether it has any pending rows.
        if (!entry.seal.empty() && (!entry.receipt_root.empty() || impl_->raw_pool.empty())) {
            if (!entry.receipt_root.empty()) receipt_prefix = {entry.receipt_root, entry.receipt_count};
            continue;
        }
        const auto pending = store->pending(0, {}, 1);
        if (pending.status != StoreStatus::Ok) return pending.status;
        if (!pending.ids.empty()) {
            const auto& current = impl_->entries.back();
            if (n + 1 == impl_->entries.size() && target.raw_slot == current.raw_slot &&
                target.index_slot != current.index_slot && !impl_->index_pool.empty() &&
                target.index_slot < impl_->index_pool.size() && target.index_parent == impl_->index_pool[target.index_slot] &&
                target.raw_parent == impl_->raw_pool[current.raw_slot])
                return relocate_index(target.index_slot, target.index_parent);
            return StoreStatus::IndexPending;
        }
        if (!entry.receipt_root.empty()) receipt_prefix = {entry.receipt_root, entry.receipt_count};
        if (entry.seal.empty()) entry.seal = store->impl_->seal();
        if (!impl_->raw_pool.empty() && entry.receipt_root.empty()) {
            impl_->open_history(true);
            receipt_prefix = impl_->extend_receipts(store, n, entry.seal, receipt_prefix, true);
            entry.receipt_root = receipt_prefix.root; entry.receipt_count = receipt_prefix.count;
        }
        if (entry != impl_->entries.at(n)) updated.set(n, std::move(entry));
    }
    if (impl_->entries.size() >= generation_max) return StoreStatus::Exhausted;
    if (impl_->history_count() == history_max) return StoreStatus::Exhausted;
    const auto suffix = ".knetsentry-generation-" + token();
    VolumeGeneration e{target.raw_slot, target.index_slot, target.raw_parent + '/' + suffix,
        target.index_parent + '/' + suffix, std::string(32, '0')};
    // Check path disjointness before making any filesystem changes.
    impl_->check_entry(e);
    if (!impl_->raw_pool.empty()) {
        require(impl_->safe_slot(true, target.raw_slot) && impl_->safe_slot(false, target.index_slot), StoreStatus::Invalid);
        require(impl_->eligible(target.raw_parent, 8192) &&
            impl_->eligible(target.index_parent, index_cap(impl_->policy)), StoreStatus::Capacity);
    }
    const auto raw = impl_->create_child(target.raw_parent, suffix);
    const auto index = impl_->create_child(target.index_parent, suffix);
    SplitStorageConfig c{raw, index, impl_->policy, impl_->reserve};
    if (impl_->direct_parent(target.raw_parent)) c.raw_authority = impl_->create_authority(raw.path, false);
    if (impl_->direct_parent(target.index_parent)) c.index_authority = impl_->create_authority(index.path, false);
    c.head_reserve = !impl_->raw_pool.empty() && c.raw_authority.empty();
    auto store = std::make_unique<SplitEventStore>(c, SplitOpenMode::CreateNew);
    e.pair = store->pair_id();
    if (!impl_->raw_pool.empty()) {
        e.raw_binding = role_binding(store->impl_->raw_location, c.raw);
        e.index_binding = role_binding(*store->impl_->index_location, c.index);
    }
    impl_->check_entry(e);
    impl_->verify();
    impl_->poisoned = true;
    impl_->set_owner(impl_->entries.size(), std::move(store));
    updated.push_back(std::move(e));
    impl_->entries = std::move(updated);
    // A failed publication may have reached rename; never resume on a guessed
    // generation. Existing evidence is untouched; unpublished children hold no ACKs.
    impl_->append_transition({target.raw_slot, target.index_slot});
    impl_->commit(true);
    return StoreStatus::Ok;
} catch (const Failure& e) { return e.status; }
  catch (const std::runtime_error&) { return StoreStatus::Unavailable; }
AppendResult VolumeEventStore::append_direct(const RawInput& input) try {
    impl_->require_ready();
    const auto probe = impl_->lookup_receipt(input);
    if (probe.status != StoreStatus::ExactRetry && probe.status != StoreStatus::NotFound) return probe;
    const auto n = probe.status == StoreStatus::ExactRetry ? static_cast<std::size_t>((probe.id - 1) / volume_stride) : impl_->entries.size() - 1;
    return impl_->append_at(input, n);
} catch (const Failure& e) { return {e.status, 0, Durability::None}; }
AppendResult VolumeEventStore::append_with_overflow(const RawInput& input,
    const std::vector<std::string>& raw_pool, const std::vector<std::string>& index_pool) try {
    impl_->require_ready();
    // Retries must be resolved before considering any rotation, including a
    // retry of an admission that reached raw publication but not its head.
    const auto receipt = impl_->lookup_receipt(input);
    if (receipt.status == StoreStatus::ExactRetry) return impl_->append_at(input, static_cast<std::size_t>((receipt.id - 1) / volume_stride));
    if (receipt.status != StoreStatus::NotFound) return receipt;
    // A durable handoff is a bounded admission barrier: exact retries remain allowed.
    if (impl_->handoff) return {StoreStatus::IndexPending, 0, Durability::None};
    const auto& e = impl_->entries.back();
    require(!raw_pool.empty() && !index_pool.empty() && raw_pool.size() <= 128 && index_pool.size() <= 128 &&
        e.raw_slot < raw_pool.size() && e.index_slot < index_pool.size(), StoreStatus::Invalid);
    const auto matches = [](const std::string& path, const std::string& parent) {
        return !parent.empty() && (path == parent || path.substr(0, path.rfind('/')) == parent);
    };
    require(matches(e.raw_path, raw_pool[e.raw_slot]) && matches(e.index_path, index_pool[e.index_slot]), StoreStatus::Invalid);
    std::vector<std::string> configured;
    for (const auto* pool : {&raw_pool, &index_pool}) {
        for (const auto& path : *pool) {
            if (path.empty()) continue;
            require(agent::valid_journal_directory(path) && !overlaps(path, impl_->state_path), StoreStatus::Invalid);
            for (const auto& previous : configured) require(!overlaps(path, previous), StoreStatus::Invalid);
            configured.push_back(path);
        }
    }
    if (input.canonical_row.size() > impl_->policy.wire_byte_limit) return {StoreStatus::Capacity, 0, Durability::None};
    const auto capacity = impl_->required_active_owner().capacity();
    if (capacity.status != StoreStatus::Ok || !capacity.value) return {capacity.status, 0, Durability::None};
    const auto& c = *capacity.value;
    // Check the actual current raw publication budget, not the GUI estimate.
    const auto eligible = [&](const std::string& path, std::size_t bytes, std::optional<std::uint64_t> exclude) {
        return impl_->eligible(path, bytes, exclude);
    };
    bool raw_space = c.raw_reserve_available && eligible(e.raw_path, 8192, {});
    const bool index_space = c.index_reserve_available;
    // Quota pressure is separate from actual physical-space pressure. For
    // physical pressure, never pick another directory on the exhausted device.
    bool raw_rotate = !raw_space || c.admission_full ||
        input.canonical_row.size() > impl_->policy.wire_byte_limit - c.usage.wire_bytes;
    const bool index_rotate = !index_space;
    if (!raw_rotate && !index_rotate) {
        const auto attempted = impl_->append_at(input, impl_->entries.size() - 1);
        if (attempted.status != StoreStatus::Capacity) return attempted;
        // Capacity may have arisen during head publication after the raw
        // filename was linked. Only proven absence permits a new generation.
        const auto probe = impl_->required_active_owner().probe_receipt(input);
        if (probe.status == StoreStatus::ExactRetry) return impl_->append_at(input, impl_->entries.size() - 1);
        if (probe.status != StoreStatus::NotFound) return {probe.status, 0, Durability::None};
        raw_space = false;
        raw_rotate = true;
    }
    const auto select = [&](const std::vector<std::string>& pool, bool raw_role, std::size_t active_slot, bool rotate_role,
        bool physical_pressure, const std::string& active_path, std::size_t bytes) -> std::optional<std::size_t> {
        if (!rotate_role) return eligible(pool[active_slot], bytes, {}) ? std::optional<std::size_t>{active_slot} : std::nullopt;
        const auto device = (raw_role ? impl_->inspect_role(active_path, e.raw_binding) : impl_->inspect_role(active_path, e.index_binding)).device;
        for (const auto n : circular_order(active_slot, pool.size())) {
            if ((!impl_->raw_pool.empty() && !impl_->safe_slot(raw_role, n))) continue;
            if (eligible(pool[n], bytes, physical_pressure ? std::optional<std::uint64_t>{device} : std::nullopt)) return n;
        }
        return {};
    };
    const auto raw = select(raw_pool, true, e.raw_slot, raw_rotate, !raw_space, e.raw_path, 8192);
    const auto index = select(index_pool, false, e.index_slot, index_rotate, !index_space, e.index_path, index_cap(impl_->policy));
    if (!raw || !index) return {StoreStatus::Capacity, 0, Durability::None};
    const auto status = rotate({*raw, *index, raw_pool[*raw], index_pool[*index]});
    if (status != StoreStatus::Ok) return {status, 0, Durability::None};
    return append_direct(input);
} catch (const Failure& e) { return {e.status, 0, Durability::None}; }
  catch (const std::runtime_error&) { return {StoreStatus::Unavailable, 0, Durability::None}; }
IndexResult VolumeEventStore::index(EventId id) try {
    impl_->require_ready();
    if (id == 0 || (id - 1) / volume_stride >= impl_->entries.size()) return {StoreStatus::NotFound, Durability::None};
    const auto generation = static_cast<std::size_t>((id - 1) / volume_stride);
    const auto local = (id - 1) % volume_stride + 1;
    const auto entry = impl_->entries.at(generation);
    if (entry.reclamation.expired != 0) {
        impl_->verify_reclamation(generation, entry);
        if ((entry.reclamation.expired & 2U) != 0 || local > impl_->generation_records(generation, entry))
            return {StoreStatus::NotFound, Durability::None};
        return {StoreStatus::ExactRetry, Durability::Durable};
    }
    const auto store = impl_->lease(generation);
    const auto result = store->index(local);
    const bool read_only = result.status == StoreStatus::Unavailable &&
        !store->impl_->index_location->writable();
    if ((result.status != StoreStatus::Capacity && !read_only) || generation + 1 != impl_->entries.size() || impl_->index_pool.empty()) return result;
    const auto current = impl_->entries.back();
    const auto device = impl_->inspect_role(current.index_path, current.index_binding).device;
    for (const auto slot : circular_order(current.index_slot, impl_->index_pool.size())) {
        const auto& path = impl_->index_pool[slot];
        if (!impl_->safe_slot(false, slot) || !impl_->eligible(path, index_cap(impl_->policy), device)) continue;
        const auto status = relocate_index(slot, path);
        if (status == StoreStatus::Ok) return {StoreStatus::Ok, Durability::Durable};
        // Never attempt another candidate after an uncertain publication.
        return {status, Durability::None};
    }
    return result;
} catch (const Failure& e) { return {e.status, Durability::None}; }
  catch (const std::runtime_error&) { return {StoreStatus::Unavailable, Durability::None}; }
ReadResult<GenerationRetentionAssessment> VolumeEventStore::assess_retention_age(
    std::size_t ordinal, std::uint64_t now_ms, RetentionAgePolicy ages) const try {
    require(now_ms != 0 && now_ms <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()),
        StoreStatus::Invalid);
    impl_->verify();
    require(!impl_->raw_pool.empty() && !impl_->reclaiming && !impl_->pending_manifest && !impl_->receipt_fault &&
        !impl_->sealed_audit_fault && !impl_->handoff, StoreStatus::Unavailable);
    require(ordinal < impl_->entries.size(), StoreStatus::NotFound);
    require(ordinal != impl_->entries.size() - 1, StoreStatus::Invalid);
    const auto entry = impl_->entries.at(ordinal);
    require(!entry.seal.empty() && !entry.receipt_root.empty() && !entry.raw_binding.empty() &&
        !entry.index_binding.empty(), StoreStatus::Unavailable);
    if (entry.reclamation.expired != 0) {
        impl_->verify_reclamation(ordinal, entry);
        const auto& r = entry.reclamation;
        require(r.newest_ms <= now_ms, StoreStatus::Invalid);
        GenerationRetentionAssessment result{ordinal, impl_->generation_records(ordinal, entry), impl_->id, entry.pair, entry.seal};
        result.holds = entry.holds; result.protection = entry.protection; result.expiration = entry.expiration;
        result.reclamation = r;
        result.raw_protected = (protected_roles(entry) & 1U) != 0; result.index_protected = (protected_roles(entry) & 2U) != 0;
        result.oldest_received_ms = r.oldest_ms; result.newest_received_ms = r.newest_ms;
        const auto elapsed = now_ms - r.newest_ms;
        result.raw_age_elapsed = (r.expired & 1U) == 0 && ages.raw_age_ms != 0 && elapsed >= ages.raw_age_ms;
        result.index_age_elapsed = (r.expired & 2U) == 0 && ages.index_age_ms != 0 && elapsed >= ages.index_age_ms;
        if (expiration_matches(entry, now_ms, ages, r.newest_ms)) result.current_expiration_roles = entry.expiration.roles & ~r.expired;
        impl_->verify(); return {StoreStatus::Ok, std::move(result)};
    }
    // Always reopen a sealed owner: no recovery-capable active/legacy lease.
    const auto owner = impl_->open_bound(entry);
    if (!owner) throw Failure{StoreStatus::Unavailable};
    auto raw = owner->impl_->load();
    const auto ids = owner->impl_->read_index(*raw);
    require(ids.size() == raw->committed && owner->impl_->seal_value(*raw) == entry.seal);
    GenerationRetentionAssessment result{ordinal, raw->committed, impl_->id, entry.pair, entry.seal};
    result.holds = entry.holds;
    result.protection = entry.protection;
    result.expiration = entry.expiration;
    result.raw_protected = entry.holds.raw;
    result.index_protected = entry.holds.index;
    for (const auto& ref : entry.protection.references) {
        result.raw_protected = result.raw_protected || (ref.roles & 1U) != 0;
        result.index_protected = result.index_protected || (ref.roles & 2U) != 0;
    }
    if (!raw->records.empty()) {
        result.oldest_received_ms = now_ms;
        for (const auto& record : raw->records) {
            require(record.received_ms <= now_ms, StoreStatus::Invalid);
            result.oldest_received_ms = std::min(result.oldest_received_ms, record.received_ms);
            result.newest_received_ms = std::max(result.newest_received_ms, record.received_ms);
        }
        const auto elapsed = now_ms - result.newest_received_ms;
        result.raw_age_elapsed = ages.raw_age_ms != 0 && elapsed >= ages.raw_age_ms;
        result.index_age_elapsed = ages.index_age_ms != 0 && elapsed >= ages.index_age_ms;
    }
    if (expiration_matches(entry, now_ms, ages, result.newest_received_ms)) {
        impl_->verify_backfill(*owner, ordinal, entry);
        result.current_expiration_roles = entry.expiration.roles;
    }
    owner->impl_->raw_location.verify();
    owner->impl_->index_location->verify();
    impl_->verify();
    return {StoreStatus::Ok, std::move(result)};
} catch (const Failure& e) { return {e.status, std::nullopt}; }
  catch (const std::runtime_error&) { return {StoreStatus::Unavailable, std::nullopt}; }
StoreStatus VolumeEventStore::backfill_sealed_receipts(std::size_t ordinal) try {
    impl_->verify();
    require(!impl_->raw_pool.empty() && impl_->catalog.count == impl_->entries.size() &&
        !impl_->reclaiming && !impl_->pending_manifest && !impl_->receipt_fault && !impl_->sealed_audit_fault && !impl_->handoff,
        StoreStatus::Unavailable);
    require(ordinal < impl_->entries.size() - 1, StoreStatus::Invalid);
    auto entry = impl_->entries.at(ordinal);
    require(!entry.seal.empty() && !entry.receipt_root.empty(), StoreStatus::Unavailable);
    if (entry.reclamation.expired != 0) { impl_->verify_reclamation(ordinal, entry); return StoreStatus::Ok; }
    const auto owner = impl_->open_bound(entry);
    require(static_cast<bool>(owner), StoreStatus::Unavailable);
    if (!entry.commitment_root.empty()) {
        impl_->verify_backfill(*owner, ordinal, entry);
        impl_->verify();
        return StoreStatus::Ok;
    }
    entry.commitment_root = impl_->derive_backfill(*owner, ordinal, entry, true);
    impl_->verify();
    auto updated = impl_->entries;
    updated.set(ordinal, std::move(entry));
    impl_->verify();
    impl_->poisoned = true;
    impl_->entries = std::move(updated);
    impl_->commit(true);
    return StoreStatus::Ok;
} catch (const Failure& e) {
    if (e.status == StoreStatus::IntegrityFailure) {
        impl_->sealed_audit_fault = true; impl_->scrub_next = 0; impl_->scrub_failed = false;
    }
    return e.status;
}
  catch (const std::runtime_error&) { return StoreStatus::Unavailable; }
StoreStatus VolumeEventStore::set_generation_holds(std::size_t ordinal,
    std::uint64_t expected_revision, bool raw, bool index) try {
    impl_->verify();
    require(!impl_->raw_pool.empty() && impl_->catalog.count == impl_->entries.size() &&
        !impl_->reclaiming && !impl_->pending_manifest && !impl_->receipt_fault && !impl_->sealed_audit_fault && !impl_->handoff,
        StoreStatus::Unavailable);
    require(ordinal < impl_->entries.size() - 1, StoreStatus::Invalid);
    auto entry = impl_->entries.at(ordinal);
    require(entry.holds.revision == expected_revision, StoreStatus::Stale);
    require((entry.reclamation.expired & (static_cast<unsigned>(raw) + 2U * static_cast<unsigned>(index))) == 0, StoreStatus::Invalid);
    impl_->verify_hold_target(ordinal, entry);
    impl_->verify();
    if (entry.holds.raw == raw && entry.holds.index == index) return StoreStatus::Ok;
    require(entry.holds.revision != std::numeric_limits<std::uint64_t>::max(), StoreStatus::Exhausted);
    entry.holds = {entry.holds.revision + 1, raw, index};
    auto updated = impl_->entries;
    updated.set(ordinal, std::move(entry));
    impl_->verify();
    impl_->poisoned = true;
    impl_->entries = std::move(updated);
    impl_->commit(true);
    return StoreStatus::Ok;
} catch (const Failure& e) {
    if (e.status == StoreStatus::IntegrityFailure) {
        impl_->sealed_audit_fault = true; impl_->scrub_next = 0; impl_->scrub_failed = false;
    }
    return e.status;
} catch (const std::runtime_error&) { return StoreStatus::Unavailable; }
StoreStatus VolumeEventStore::set_protected_reference(std::size_t ordinal,
    std::uint64_t expected_revision, std::string_view reference, unsigned roles) try {
    require(is_hex(reference, 64) && roles <= 3, StoreStatus::Invalid);
    impl_->verify();
    require(!impl_->raw_pool.empty() && impl_->catalog.count == impl_->entries.size() &&
        !impl_->reclaiming && !impl_->pending_manifest && !impl_->receipt_fault && !impl_->sealed_audit_fault && !impl_->handoff,
        StoreStatus::Unavailable);
    require(ordinal < impl_->entries.size() - 1, StoreStatus::Invalid);
    auto entry = impl_->entries.at(ordinal);
    require(entry.protection.revision == expected_revision, StoreStatus::Stale);
    require((entry.reclamation.expired & roles) == 0, StoreStatus::Invalid);
    impl_->verify_hold_target(ordinal, entry);
    impl_->verify();
    auto& refs = entry.protection.references;
    const auto it = std::lower_bound(refs.begin(), refs.end(), reference,
        [](const ProtectedReference& item, std::string_view id) { return item.id < id; });
    const bool exists = it != refs.end() && it->id == reference;
    if ((exists && it->roles == roles) || (!exists && roles == 0)) return StoreStatus::Ok;
    require(entry.protection.revision != std::numeric_limits<std::uint64_t>::max(), StoreStatus::Exhausted);
    if (roles == 0) refs.erase(it);
    else if (exists) it->roles = roles;
    else {
        require(refs.size() < generation_reference_limit, StoreStatus::Capacity);
        refs.insert(it, {std::string(reference), roles});
    }
    ++entry.protection.revision;
    auto updated = impl_->entries;
    updated.set(ordinal, std::move(entry));
    impl_->verify();
    impl_->poisoned = true;
    impl_->entries = std::move(updated);
    impl_->commit(true);
    return StoreStatus::Ok;
} catch (const Failure& e) {
    if (e.status == StoreStatus::IntegrityFailure) {
        impl_->sealed_audit_fault = true; impl_->scrub_next = 0; impl_->scrub_failed = false;
    }
    return e.status;
} catch (const std::runtime_error&) { return StoreStatus::Unavailable; }
StoreStatus VolumeEventStore::set_expiration_authority(std::size_t ordinal,
    std::uint64_t expected_revision, std::uint64_t expected_hold_revision,
    std::uint64_t expected_reference_revision, unsigned roles, std::uint64_t now_ms,
    RetentionAgePolicy ages) try {
    require(roles <= 3 && (roles != 0 || (now_ms == 0 && ages.raw_age_ms == 0 && ages.index_age_ms == 0 && ages.revision == 0)),
        StoreStatus::Invalid);
    impl_->verify();
    require(!impl_->raw_pool.empty() && impl_->catalog.count == impl_->entries.size() &&
        !impl_->reclaiming && !impl_->pending_manifest && !impl_->receipt_fault && !impl_->sealed_audit_fault && !impl_->handoff,
        StoreStatus::Unavailable);
    require(ordinal < impl_->entries.size() - 1, StoreStatus::Invalid);
    auto entry = impl_->entries.at(ordinal);
    require(entry.expiration.revision == expected_revision && entry.holds.revision == expected_hold_revision &&
        entry.protection.revision == expected_reference_revision, StoreStatus::Stale);
    require(expected_revision != std::numeric_limits<std::uint64_t>::max(), StoreStatus::Exhausted);
    const ExpirationAuthority proposed{expected_revision + 1, roles, now_ms, ages.raw_age_ms, ages.index_age_ms,
        roles == 0 ? 0 : expected_hold_revision, roles == 0 ? 0 : expected_reference_revision, ages.revision};
    entry.expiration = proposed;
    require(expiration_shape(entry), StoreStatus::Invalid);
    impl_->verify_expiration_target(ordinal, entry);
    impl_->verify();
    auto updated = impl_->entries;
    updated.set(ordinal, std::move(entry));
    impl_->verify();
    impl_->poisoned = true;
    impl_->entries = std::move(updated);
    impl_->commit(true);
    return StoreStatus::Ok;
} catch (const Failure& e) {
    if (e.status == StoreStatus::IntegrityFailure) {
        impl_->sealed_audit_fault = true; impl_->scrub_next = 0; impl_->scrub_failed = false;
    }
    return e.status;
} catch (const std::runtime_error&) { return StoreStatus::Unavailable; }
ReadResult<SealedReceiptProof> VolumeEventStore::inspect_sealed_receipt(const RawInput& input) const try {
    require(input.received_ms != 0 && input.received_ms <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()),
        StoreStatus::Invalid);
    const auto key = receipt_key(input);
    impl_->verify();
    require(!impl_->raw_pool.empty() && !impl_->reclaiming && !impl_->pending_manifest && !impl_->receipt_fault &&
        !impl_->sealed_audit_fault && !impl_->handoff, StoreStatus::Unavailable);
    if (impl_->entries.size() <= 1) return {};
    const auto prefix = impl_->entries.at(impl_->entries.size() - 2);
    require(!prefix.receipt_root.empty(), StoreStatus::Unavailable);
    if (!impl_->history) throw Failure{StoreStatus::IntegrityFailure};
    ReceiptNode leaf;
    try { leaf = receipt_lookup(*impl_->history, prefix.receipt_root, key); }
    catch (const Failure&) { impl_->receipt_fault = true; throw; }
    impl_->verify();
    if (leaf.id == 0) return {};
    require((leaf.id - 1) / volume_stride < impl_->entries.size() - 1);
    // A backfill is anchored to the same global ID and its sealed generation.
    const auto entry = impl_->entries.at(static_cast<std::size_t>((leaf.id - 1) / volume_stride));
    if (!entry.commitment_root.empty()) {
        try {
            const auto migrated = receipt_lookup(*impl_->history, entry.commitment_root, key);
            require(migrated.id == leaf.id && !migrated.commitment.empty() &&
                (leaf.commitment.empty() || leaf.commitment == migrated.commitment));
            leaf.commitment = migrated.commitment;
        } catch (const Failure&) { impl_->sealed_audit_fault = true; impl_->scrub_next = 0; impl_->scrub_failed = false; throw; }
    }
    impl_->verify();
    // Legacy V1 leaves cannot establish content equality without a backfill.
    require(!leaf.commitment.empty(), StoreStatus::Unavailable);
    const bool matches = leaf.commitment == receipt_commitment(input);
    return {StoreStatus::Ok, SealedReceiptProof{leaf.id, matches}};
} catch (const Failure& e) { return {e.status, std::nullopt}; }
  catch (const std::runtime_error&) { return {StoreStatus::Unavailable, std::nullopt}; }
StoreStatus VolumeEventStore::prepare_sealed_index(std::size_t ordinal) try {
    impl_->verify();
    require(!impl_->raw_pool.empty() && impl_->catalog.count == impl_->entries.size() &&
        !impl_->reclaiming && !impl_->pending_manifest && !impl_->receipt_fault && !impl_->sealed_audit_fault && !impl_->handoff,
        StoreStatus::Unavailable);
    require(ordinal < impl_->entries.size() - 1, StoreStatus::Invalid);
    auto entry = impl_->entries.at(ordinal);
    require(!entry.seal.empty() && !entry.receipt_root.empty(), StoreStatus::Unavailable);
    if (entry.reclamation.expired != 0) { impl_->verify_reclamation(ordinal, entry); return StoreStatus::Ok; }
    const auto owner = impl_->open_bound(entry);
    require(static_cast<bool>(owner), StoreStatus::Unavailable);
    auto raw = owner->impl_->load();
    require(owner->impl_->read_index(*raw).size() == raw->committed && owner->impl_->seal_value(*raw) == entry.seal);
    impl_->verify_backfill(*owner, ordinal, entry);
    if (!entry.index_snapshot.name.empty()) { impl_->verify(); return StoreStatus::Ok; }
    const auto& loc = *owner->impl_->index_location;
    const auto bytes = snapshot_bytes(*raw, entry.pair, entry.seal, read_file(loc, index_name, index_cap(impl_->policy)));
    if (loc.direct()) {
        loc.space(impl_->reserve, bytes.size());
        const auto result = loc.authority().prepare_index_snapshot(bytes);
        require(result.status == StoreStatus::Ok && result.value.has_value(), result.status);
        entry.index_snapshot = *result.value;
        const auto synced = loc.authority().synchronize_index_snapshot(entry.index_snapshot);
        require(synced == StoreStatus::Ok, synced);
    } else {
        const auto files = names(loc, owner->impl_->config.index_generation_children);
        if (std::ranges::find(files, snapshot_name) == files.end()) publish(loc, snapshot_name, bytes, impl_->reserve);
        entry.index_snapshot = {snapshot_name, digest(bytes), bytes.size()};
        synchronize_file(loc, snapshot_name);
    }
    require(read_snapshot(loc, entry.index_snapshot) == bytes);
    owner->impl_->raw_location.verify(); loc.verify(); impl_->verify();
    auto updated = impl_->entries;
    updated.set(ordinal, std::move(entry));
    impl_->verify(); impl_->poisoned = true; impl_->entries = std::move(updated); impl_->commit(true);
    return StoreStatus::Ok;
} catch (const Failure& e) { return e.status; }
  catch (const std::runtime_error&) { return StoreStatus::Unavailable; }
ReadResult<SealedIndexPage> VolumeEventStore::search_sealed_index(std::size_t ordinal, const SearchQuery& query) const try {
    impl_->verify();
    require(valid_search_query(query), StoreStatus::Invalid);
    require(!impl_->raw_pool.empty() && !impl_->reclaiming && !impl_->pending_manifest && !impl_->receipt_fault &&
        !impl_->sealed_audit_fault && !impl_->handoff, StoreStatus::Unavailable);
    require(ordinal < impl_->entries.size() - 1, StoreStatus::Invalid);
    const auto entry = impl_->entries.at(ordinal);
    require(entry.reclamation.pending == 0, StoreStatus::Unavailable);
    auto rows = impl_->verified_snapshot(ordinal, entry);
    SealedIndexPage result; result.manifest = impl_->id; result.pair = entry.pair; result.seal = entry.seal; result.ordinal = ordinal;
    for (auto& row : rows) row.summary.id = global_id(ordinal, row.summary.id);
    result.page = snapshot_search(rows, query, static_cast<std::uint64_t>(ordinal) + 1);
    if (result.page.status != StoreStatus::Ok) return {result.page.status, std::nullopt};
    impl_->verify(); return {StoreStatus::Ok, std::move(result)};
} catch (const Failure& e) { return {e.status, std::nullopt}; }
  catch (const std::runtime_error&) { return {StoreStatus::Unavailable, std::nullopt}; }
ReadResult<RawEvidence> VolumeEventStore::raw(EventId id) const try {
    impl_->require_ready();
    if (id == 0 || (id - 1) / volume_stride >= impl_->entries.size()) return {};
    const auto ordinal = static_cast<std::size_t>((id - 1) / volume_stride);
    const auto entry = impl_->entries.at(ordinal);
    if (entry.reclamation.expired != 0) {
        impl_->verify_reclamation(ordinal, entry);
        if ((entry.reclamation.expired & 1U) != 0) return {};
        const auto raw = impl_->retained_raw(ordinal, entry);
        const auto local = static_cast<std::size_t>((id - 1) % volume_stride);
        if (local >= raw->records.size()) return {};
        auto record = raw->records.at(local); record.id = id;
        return {StoreStatus::Ok, std::move(record)};
    }
    auto result = impl_->lease(ordinal)->raw((id - 1) % volume_stride + 1);
    if (result.value) result.value->id = id;
    return result;
} catch (const Failure& e) { return {e.status, std::nullopt}; }
  catch (const std::runtime_error&) { return {StoreStatus::Unavailable, std::nullopt}; }
SearchPage VolumeEventStore::search(const SearchQuery& query) const {
    return search_impl(query, nullptr);
}
CatalogDelta VolumeEventStore::catalog_delta(EventId after) const {
    CatalogDelta out;
    SearchQuery query;
    query.source_mode = agent::JournalMode::NetworkObservation;
    query.source_unit = agent::network_source;
    query.after = after; query.limit = EventStore::max_page;
    // Internal-only continuation. The local generation queries below still
    // use their exact validated revisions; public search retains strict paging.
    query.revision = 1;
    out.page = search_impl(query, &out);
    if (out.pending && out.page.status == StoreStatus::Ok) {
        out.page.status = StoreStatus::IndexPending; out.page.events.clear(); out.page.more = false;
    }
    return out;
}
SearchPage VolumeEventStore::search_impl(const SearchQuery& query, CatalogDelta* catalog) const try {
    impl_->require_ready();
    if (!valid_search_query(query)) return {};
    SearchPage result; result.revision = impl_->entries.size(); result.status = StoreStatus::Ok;
    std::uint64_t historical_count{};
    for (std::size_t k = 0; k < impl_->entries.size(); ++k) {
        const auto n = query.descending ? impl_->entries.size() - 1 - k : k;
        const auto retained = impl_->entries.at(n);
        if (retained.reclamation.expired != 0) {
            impl_->verify_reclamation(n, retained);
            const auto count = impl_->generation_records(n, retained);
            historical_count += count;
            const auto local_revision = std::uint64_t{1} + 2 * count;
            const auto delta = local_revision + ((retained.reclamation.expired & 2U) != 0 ? 1U : 0U);
            if (catalog && (retained.reclamation.expired & 2U) != 0) ++catalog->expired_indexes;
            require(result.revision <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) - delta, StoreStatus::Exhausted);
            result.revision += delta;
            if (result.more || (retained.reclamation.expired & 2U) != 0) continue;
            auto local = query; local.after = 0; local.revision = local_revision;
            if (query.after != 0) {
                const auto cursor_generation = (query.after - 1) / volume_stride;
                if (query.descending ? n > cursor_generation : n < cursor_generation) continue;
                if (n == cursor_generation) local.after = (query.after - 1) % volume_stride + 1;
            }
            local.limit = std::max(std::size_t{1}, query.limit - result.events.size());
            const auto page = snapshot_search(impl_->verified_snapshot(n, retained), local, local_revision);
            require(page.status == StoreStatus::Ok, page.status);
            for (auto event : page.events) {
                event.id = global_id(n, event.id);
                if (result.events.size() < query.limit) result.events.push_back(std::move(event)); else result.more = true;
            }
            result.more = result.more || page.more;
            continue;
        }
        const auto store = impl_->lease(n);
        auto raw = store->impl_->load();
        const auto ids = store->impl_->read_index(*raw);
        store->impl_->raw_location.verify();
        const auto local_revision = std::uint64_t{1} + raw->records.size() + ids.size();
        if (catalog && raw->records.size() != ids.size()) catalog->pending = true;
        require(result.revision <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) - local_revision, StoreStatus::Exhausted);
        result.revision += local_revision;
        if (n + 1 < impl_->entries.size()) historical_count += raw->committed;
        // Still verify every pair for truthful complete history and revision,
        // but do not enumerate irrelevant rows or repeatedly load the pair.
        if (result.more) continue;
        auto local = query; local.after = 0; local.revision = local_revision;
        if (query.after != 0) {
            const auto cursor_generation = (query.after - 1) / volume_stride;
            if (query.descending ? n > cursor_generation : n < cursor_generation) continue;
            if (n == cursor_generation) local.after = (query.after - 1) % volume_stride + 1;
        }
        local.limit = std::max(std::size_t{1}, query.limit - result.events.size());
        const auto entry = impl_->entries.at(n);
        const auto page = entry.index_snapshot.name.empty() ? raw->reference.search(local) :
            snapshot_search(decode_snapshot(read_snapshot(*store->impl_->index_location, entry.index_snapshot),
                entry.pair, entry.seal, read_file(*store->impl_->index_location, index_name, index_cap(impl_->policy)),
                impl_->policy.record_limit), local, local_revision);
        require(page.status == StoreStatus::Ok, page.status);
        for (auto event : page.events) {
            event.id = global_id(n, event.id);
            if (result.events.size() < query.limit) result.events.push_back(std::move(event));
            else result.more = true;
        }
        result.more = result.more || page.more;
    }
    if (impl_->entries.size() > 1 && !impl_->entries.at(impl_->entries.size() - 2).receipt_root.empty())
        require(historical_count == impl_->entries.at(impl_->entries.size() - 2).receipt_count);
    if (!catalog && query.revision && *query.revision != result.revision) { result.status = StoreStatus::Stale; result.events.clear(); result.more = false; }
    return result;
} catch (const Failure& e) { SearchPage result; result.status = e.status; return result; }
  catch (const std::runtime_error&) { SearchPage result; result.status = StoreStatus::Unavailable; return result; }
PendingPage VolumeEventStore::pending(EventId after, std::optional<std::uint64_t> revision, std::size_t limit) const try {
    impl_->require_ready();
    if (limit == 0 || limit > EventStore::max_page || (after != 0 && !revision)) return {};
    PendingPage result; result.status = StoreStatus::Ok; result.revision = impl_->entries.size();
    std::uint64_t historical_count{};
    for (std::size_t n = 0; n < impl_->entries.size(); ++n) {
        const auto entry = impl_->entries.at(n);
        if (entry.reclamation.expired != 0) {
            impl_->verify_reclamation(n, entry);
            const auto count = impl_->generation_records(n, entry);
            historical_count += count;
            const auto delta = std::uint64_t{1} + 2 * count;
            require(result.revision <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) - delta, StoreStatus::Exhausted);
            result.revision += delta;
            continue;
        }
        const auto store = impl_->lease(n);
        auto raw = store->impl_->load();
        const auto ids = store->impl_->read_index(*raw);
        store->impl_->raw_location.verify();
        const auto local_revision = std::uint64_t{1} + raw->records.size() + ids.size();
        require(result.revision <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) - local_revision, StoreStatus::Exhausted);
        result.revision += local_revision;
        if (n + 1 < impl_->entries.size()) historical_count += raw->committed;
        if (result.more || ids.size() == raw->records.size()) continue;
        if (after != 0 && n < (after - 1) / volume_stride) continue;
        const auto cursor = after != 0 && n == (after - 1) / volume_stride ? (after - 1) % volume_stride + 1 : EventId{};
        const auto page = raw->reference.pending(cursor, local_revision, std::max(std::size_t{1}, limit - result.ids.size()));
        require(page.status == StoreStatus::Ok, page.status);
        for (const auto local : page.ids) {
            if (result.ids.size() < limit) result.ids.push_back(global_id(n, local)); else result.more = true;
        }
        result.more = result.more || page.more;
    }
    if (impl_->entries.size() > 1 && !impl_->entries.at(impl_->entries.size() - 2).receipt_root.empty())
        require(historical_count == impl_->entries.at(impl_->entries.size() - 2).receipt_count);
    if (revision && *revision != result.revision) { result.status = StoreStatus::Stale; result.ids.clear(); result.more = false; }
    return result;
} catch (const Failure& e) { PendingPage result; result.status = e.status; return result; }
  catch (const std::runtime_error&) { PendingPage result; result.status = StoreStatus::Unavailable; return result; }
StoreStatus VolumeEventStore::reclaim_generation(std::size_t ordinal, std::uint64_t expected_revision,
    unsigned roles, std::uint64_t now_ms, RetentionAgePolicy ages) try {
    impl_->require_ready();
    require(!impl_->raw_pool.empty() && !impl_->handoff && !impl_->pending_manifest &&
        !impl_->receipt_fault && !impl_->sealed_audit_fault && ordinal < impl_->entries.size() - 1, StoreStatus::Unavailable);
    auto entry = impl_->entries.at(ordinal);
    require(entry.expiration.revision == expected_revision, StoreStatus::Stale);
    const auto times = impl_->retention_times(ordinal, entry);
    require(now_ms <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) &&
        expiration_matches(entry, now_ms, ages, times.second), StoreStatus::Invalid);
    entry.reclamation = impl_->derive_reclamation(ordinal, entry, roles, true);
    auto updated = impl_->entries; updated.set(ordinal, std::move(entry));
    impl_->verify(); impl_->poisoned = true; impl_->entries = std::move(updated); impl_->commit(true);
    impl_->reclaiming = ordinal;
    // This is the irreversible boundary. No deletion precedes the durable
    // committed intent; restart may finish the exact same inventory only.
    impl_->finish_reclamation(ordinal);
    return StoreStatus::Ok;
} catch (const Failure& e) { return e.status; }
  catch (const std::runtime_error&) { return StoreStatus::Unavailable; }
RetentionCycleResult VolumeEventStore::maintain_retention(std::size_t& cursor,
    std::uint64_t now_ms, const OperationalRetentionPolicy& policy, const std::function<bool()>& authorize) try {
    require(valid_retention_policy(policy), StoreStatus::Invalid);
    if (!policy.enabled()) return {StoreStatus::Ok};
    require(now_ms != 0 && now_ms <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()), StoreStatus::Invalid);
    impl_->verify();
    require(!impl_->raw_pool.empty() && !impl_->reclaiming && !impl_->pending_manifest &&
        !impl_->receipt_fault && !impl_->sealed_audit_fault && !impl_->handoff, StoreStatus::Unavailable);
    const auto count = impl_->entries.size();
    require(count != 0, StoreStatus::Unavailable);
    if (cursor >= count) cursor = 0;
    const auto ordinal = cursor++;
    const auto entry = impl_->entries.at(ordinal);
    // Measure the actual bound role's mount, never a different drive's pressure.
    const auto under_pressure = [&](const Location& loc) {
        loc.verify(); struct statvfs fs{};
        require(fstatvfs(loc.fd(), &fs) == 0 && fs.f_blocks != 0 && fs.f_frsize != 0 &&
            fs.f_bavail <= fs.f_blocks && (fs.f_flag & ST_RDONLY) == 0, StoreStatus::Unavailable);
        const auto threshold = (fs.f_blocks / 100) * policy.free_percent +
            ((fs.f_blocks % 100) * policy.free_percent) / 100;
        loc.verify(); return fs.f_bavail <= threshold;
    };
    const auto days = [](std::uint64_t normal, std::uint64_t floor, bool pressure) {
        return pressure && floor != 0 && (normal == 0 || floor < normal) ? floor : normal;
    };
    const auto ages_for = [&](const VolumeGeneration& e) {
        auto raw = policy.raw_days, index = policy.index_days;
        if (policy.raw_pressure_days != 0 && (e.reclamation.expired & 1U) == 0) {
            const auto loc = impl_->retention_location(e, true, false);
            raw = days(raw, policy.raw_pressure_days, under_pressure(*loc));
        }
        if (policy.index_pressure_days != 0 && (e.reclamation.expired & 2U) == 0) {
            const auto loc = impl_->retention_location(e, false, false);
            index = days(index, policy.index_pressure_days, under_pressure(*loc));
        }
        return RetentionAgePolicy{raw * retention_day_ms, index * retention_day_ms, policy.revision};
    };
    if (ordinal == count - 1) {
        // A low-rate source may never fill a generation. Seal an aged nonempty
        // active pair only after all pending rows are projected. No active unlink.
        const auto& owner = impl_->required_active_owner();
        const auto raw = owner.impl_->load();
        if (raw->records.empty() || raw->head_pending || raw->committed != raw->records.size() ||
            owner.impl_->read_index(*raw).size() != raw->committed) return {StoreStatus::Ok};
        std::uint64_t newest{};
        for (const auto& record : raw->records) newest = std::max(newest, record.received_ms);
        require(newest != 0 && newest <= now_ms, StoreStatus::Invalid);
        const auto rdays = days(policy.raw_days, policy.raw_pressure_days,
            policy.raw_pressure_days != 0 && under_pressure(owner.impl_->raw_location));
        const auto idays = days(policy.index_days, policy.index_pressure_days,
            policy.index_pressure_days != 0 && under_pressure(*owner.impl_->index_location));
        const auto elapsed = now_ms - newest;
        if ((rdays == 0 || elapsed < rdays * retention_day_ms) &&
            (idays == 0 || elapsed < idays * retention_day_ms)) return {StoreStatus::Ok};
        if (!authorize || !authorize()) return {StoreStatus::IoError};
        const auto status = rotate({entry.raw_slot, entry.index_slot,
            impl_->raw_pool.at(entry.raw_slot), impl_->index_pool.at(entry.index_slot)});
        cursor = 0;
        return {status, 0, status == StoreStatus::Ok};
    }
    if (entry.reclamation.expired == 3 || entry.protection.references.size() >= generation_reference_limit) return {StoreStatus::Ok};
    const auto ages = ages_for(entry);
    const auto assessment = assess_retention_age(ordinal, now_ms, ages);
    if (!assessment.value) return {assessment.status};
    const auto& a = *assessment.value;
    const unsigned roles = (a.raw_age_elapsed && !a.raw_protected ? 1U : 0U) |
        (a.index_age_elapsed && !a.index_protected ? 2U : 0U);
    if (roles == 0 || a.records == 0) return {StoreStatus::Ok};
    // A previously persisted decision is never reused by the scheduler, even
    // after restart or policy reversion. All current protection is rechecked.
    if (a.expiration.assessed_ms > now_ms) return {StoreStatus::Stale};
    if (!authorize || !authorize()) return {StoreStatus::IoError};
    auto status = backfill_sealed_receipts(ordinal);
    if (status != StoreStatus::Ok) return {status};
    status = prepare_sealed_index(ordinal);
    if (status != StoreStatus::Ok) return {status};
    const auto latest = impl_->entries.at(ordinal);
    const auto fresh = ages_for(latest);
    if (fresh.raw_age_ms != ages.raw_age_ms || fresh.index_age_ms != ages.index_age_ms) return {StoreStatus::Stale};
    status = set_expiration_authority(ordinal, a.expiration.revision, a.holds.revision,
        a.protection.revision, roles, now_ms, ages);
    if (status != StoreStatus::Ok) return {status};
    const auto final_ages = ages_for(impl_->entries.at(ordinal));
    if (final_ages.raw_age_ms != ages.raw_age_ms || final_ages.index_age_ms != ages.index_age_ms) return {StoreStatus::Stale};
    status = reclaim_generation(ordinal, a.expiration.revision + 1, roles, now_ms, ages);
    return {status, status == StoreStatus::Ok ? roles : 0U, false};
} catch (const Failure& e) { return {e.status}; }
  catch (const std::runtime_error&) { return {StoreStatus::Unavailable}; }
std::vector<std::size_t> VolumeEventStore::circular_order(std::size_t active, std::size_t count) {
    if (count == 0 || count > 128 || active >= count) return {};
    std::vector<std::size_t> result;
    for (std::size_t n = 1; n < count; ++n) result.push_back((active + n) % count);
    return result;
}
} // namespace knetsentry::storage
