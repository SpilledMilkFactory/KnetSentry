// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/storage/direct_object_store.hpp>
#include <knetsentry/agent/journal.hpp>
#include <knetsentry/storage/network_mount_policy.hpp>
#include <linux/magic.h>
#include <sys/statfs.h>
#include <sstream>
#include <openssl/evp.h>
#include <linux/openat2.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <dirent.h>
#include <unistd.h>
#include <array>
#include <cerrno>
#include <stdexcept>
#include <utility>

namespace knetsentry::storage {
namespace {
struct Failure { StoreStatus status; };
void require(bool ok, StoreStatus status = StoreStatus::IntegrityFailure) {
    if (!ok) throw Failure{status};
}
class Fd final {
public:
    explicit Fd(int fd) : fd_(fd) { if (fd < 0) throw Failure{StoreStatus::Unavailable}; }
    ~Fd() { close(fd_); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    [[nodiscard]] int get() const { return fd_; }
private:
    int fd_;
};
int safe_open(int parent, const char* name, std::uint64_t flags, std::uint64_t mode, bool local) {
    struct open_how how{};
    how.flags = flags; how.mode = mode;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    if (local) how.resolve |= RESOLVE_NO_XDEV;
    return static_cast<int>(syscall(SYS_openat2, parent, name, &how, sizeof(how)));
}
int directory(const std::string& path) {
    require(geteuid() != 0 && agent::valid_journal_directory(path), StoreStatus::Invalid);
    return safe_open(AT_FDCWD, path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, false);
}
struct Identity {
    std::uint64_t device{}, inode{}, mount{};
    bool operator==(const Identity&) const = default;
};
Identity identity(int fd, bool dir) {
    if (fd < 0) throw Failure{StoreStatus::Unavailable};
    struct stat st{}; struct statx sx{};
    require(fstat(fd, &st) == 0 && st.st_uid == geteuid() &&
        (dir ? S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 0700 :
            S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0600 && st.st_nlink == 1) &&
        statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID_UNIQUE, &sx) == 0 &&
        (sx.stx_mask & STATX_MNT_ID_UNIQUE) != 0 && sx.stx_mnt_id != 0,
        StoreStatus::Unavailable);
    return {static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino), sx.stx_mnt_id};
}
std::string hex(const unsigned char* data, std::size_t size) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result; result.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        result.push_back(digits[data[i] >> 4U]); result.push_back(digits[data[i] & 15U]);
    }
    return result;
}
std::string hash(std::string_view data) {
    std::array<unsigned char, 32> out{}; std::size_t size{};
    require(EVP_Q_digest(nullptr, "SHA256", nullptr, data.data(), data.size(), out.data(), &size) == 1 &&
        size == out.size(), StoreStatus::IoError);
    return hex(out.data(), out.size());
}
constexpr std::string_view prefix = "ks-object-";
std::string object_name() {
    std::array<unsigned char, 16> bytes{};
    require(getrandom(bytes.data(), bytes.size(), 0) == static_cast<ssize_t>(bytes.size()), StoreStatus::IoError);
    return std::string(prefix) + hex(bytes.data(), bytes.size());
}
bool hex_string(std::string_view text, std::size_t size) {
    return text.size() == size && text.find_first_not_of("0123456789abcdef") == text.npos;
}
bool valid(const DirectObjectReference& ref) {
    return ref.name.starts_with(prefix) && hex_string(std::string_view(ref.name).substr(prefix.size()), 32) &&
        hex_string(ref.sha256, 64) && ref.bytes > 0 && ref.bytes <= DirectObjectDirectory::object_cap;
}
// Use the kernel descriptor's mount ID, never a path-prefix or user-supplied
// server name. Re-read bounded metadata at each qualification verification.
NetworkProfile nfs_profile(int fd) {
    struct statfs fs{}; struct statx sx{};
    require(fstatfs(fd, &fs) == 0 && fs.f_type == NFS_SUPER_MAGIC &&
        statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &sx) == 0 &&
        (sx.stx_mask & STATX_MNT_ID) != 0, StoreStatus::Unavailable);
    const Fd info(open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    constexpr std::size_t cap = 1024U * 1024U;
    std::array<char, 4096> buffer{}; std::string bytes;
    for (;;) {
        const auto n = ::read(info.get(), buffer.data(), buffer.size());
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 || static_cast<std::size_t>(n) > cap - bytes.size()) throw Failure{StoreStatus::Unavailable};
        if (n == 0) break;
        bytes.append(buffer.data(), static_cast<std::size_t>(n));
    }
    std::istringstream input(bytes); std::string row;
    const auto prefix_id = std::to_string(sx.stx_mnt_id) + ' ';
    NetworkProfile result = NetworkProfile::Unsafe; bool found = false;
    while (std::getline(input, row)) {
        if (!row.starts_with(prefix_id)) continue;
        require(!found, StoreStatus::Unavailable); found = true;
        const auto split = row.find(" - ");
        if (split == row.npos) throw Failure{StoreStatus::Unavailable};
        std::istringstream left(row.substr(0, split)), right(row.substr(split + 3));
        std::string id, parent, dev, root, mountpoint, options, name, source, super, extra;
        require(static_cast<bool>(left >> id >> parent >> dev >> root >> mountpoint >> options) &&
            static_cast<bool>(right >> name >> source >> super) && !(right >> extra), StoreStatus::Unavailable);
        result = network_mount_profile(name, options, super);
    }
    // NFSv3 NLM/statd and recovery are not qualified in this increment.
    require(found && result == NetworkProfile::Nfs4, StoreStatus::Unavailable);
    return result;
}
constexpr auto claim_name = "ks-owner-v1";
void require_empty_claim_directory(int parent) {
    const int scan = safe_open(parent, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, true);
    if (scan < 0) throw Failure{StoreStatus::Unavailable};
    auto* stream = fdopendir(scan);
    if (stream == nullptr) { close(scan); throw Failure{StoreStatus::Unavailable}; }
    bool empty = true;
    for (;;) {
        errno = 0;
        const auto* entry = readdir(stream);
        if (entry == nullptr) { empty = errno == 0; break; }
        const std::string_view name(entry->d_name);
        if (name != "." && name != "..") { empty = false; break; }
    }
    const auto closed = closedir(stream);
    require(empty && closed == 0, StoreStatus::Invalid);
}
} // namespace
struct NetworkOwnerClaim::Impl {
    int directory_fd;
    Identity pin;
    std::string token;
    Fd file;
    Identity file_pin;
    mutable bool poisoned{};
    static int acquire(int parent, std::string_view value, bool initialize) {
        require(geteuid() != 0 && hex_string(value, 64), StoreStatus::Invalid);
        static_cast<void>(identity(parent, true));
        if (initialize) require_empty_claim_directory(parent);
        return safe_open(parent, claim_name, static_cast<std::uint64_t>(O_RDWR | O_NONBLOCK | O_CLOEXEC |
            (initialize ? O_CREAT | O_EXCL : 0)), initialize ? 0600U : 0U, true);
    }
    Impl(int parent, std::string value, bool initialize) : directory_fd(parent), pin(identity(parent, true)),
        token(std::move(value)), file(acquire(parent, token, initialize)), file_pin(identity(file.get(), false)) {
        require(file_pin.mount == pin.mount && file_pin.device == pin.device &&
            flock(file.get(), LOCK_EX | LOCK_NB) == 0, StoreStatus::Unavailable);
        if (initialize) {
            // Never unlink an uncertain claim, including an interrupted create.
            require(write(file.get(), token.data(), token.size()) == static_cast<ssize_t>(token.size()) &&
                fsync(file.get()) == 0 && fsync(directory_fd) == 0, StoreStatus::IoError);
        }
        check();
        require(fsync(file.get()) == 0 && fsync(directory_fd) == 0, StoreStatus::IoError);
        check();
    }
    void check() const {
        require(!poisoned, StoreStatus::Unavailable);
        struct stat st{}; std::array<char, 65> bytes{};
        // Do not open a second lease descriptor or reacquire a lost lock here.
        // A server reboot/partition is not proven fenced by this mechanism.
        require(identity(directory_fd, true) == pin && identity(file.get(), false) == file_pin &&
            fstatat(directory_fd, claim_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode) &&
            st.st_uid == geteuid() && (st.st_mode & 07777) == 0600 && st.st_nlink == 1 &&
            static_cast<std::uint64_t>(st.st_dev) == file_pin.device &&
            static_cast<std::uint64_t>(st.st_ino) == file_pin.inode && st.st_size == 64 &&
            pread(file.get(), bytes.data(), bytes.size(), 0) == 64 &&
            std::string_view(bytes.data(), 64) == token, StoreStatus::Unavailable);
    }
};
NetworkOwnerClaim::NetworkOwnerClaim(int fd, std::string token, bool initialize) try
    : impl_(std::make_unique<Impl>(fd, std::move(token), initialize)) {}
catch (const Failure&) { throw std::runtime_error("network owner claim rejected"); }
NetworkOwnerClaim::~NetworkOwnerClaim() = default;
StoreStatus NetworkOwnerClaim::verify() const try {
    impl_->check(); return StoreStatus::Ok;
} catch (const Failure& e) { impl_->poisoned = true; return e.status; }
struct DirectObjectDirectory::Impl {
    std::string path;
    Fd fd;
    Identity pin;
    std::unique_ptr<NetworkOwnerClaim> remote_claim;
    mutable bool remote_failed{};
    explicit Impl(const std::string& value, std::optional<DirectMountIdentity> expected, const std::optional<NfsQualification>& nfs)
        : path(value), fd(directory(path)), pin(identity(fd.get(), true)) {
        require(!expected || (pin.device == expected->device && pin.inode == expected->inode && pin.mount == expected->mount), StoreStatus::Unavailable);
        struct statfs fs{};
        require(fstatfs(fd.get(), &fs) == 0, StoreStatus::Unavailable);
        if (nfs) {
            static_cast<void>(nfs_profile(fd.get()));
            remote_claim = std::make_unique<NetworkOwnerClaim>(fd.get(), nfs->owner_token, nfs->initialize_claim);
        } else {
            require(fs.f_type != NFS_SUPER_MAGIC && fs.f_type != CIFS_SUPER_MAGIC &&
                fs.f_type != SMB2_SUPER_MAGIC && fs.f_type != SMB_SUPER_MAGIC, StoreStatus::Unavailable);
            require(flock(fd.get(), LOCK_EX | LOCK_NB) == 0, StoreStatus::Unavailable);
        }
        verify();
    }
    void verify() const try {
        require(!remote_failed, StoreStatus::Unavailable);
        const Fd current(directory(path));
        require(identity(fd.get(), true) == pin && identity(current.get(), true) == pin, StoreStatus::Unavailable);
        if (remote_claim) {
            static_cast<void>(nfs_profile(fd.get()));
            require(remote_claim->verify() == StoreStatus::Ok, StoreStatus::Unavailable);
        }
    } catch (const Failure&) { if (remote_claim) remote_failed = true; throw; }
    void failed(StoreStatus status) const {
        if (remote_claim && status != StoreStatus::Invalid && status != StoreStatus::Capacity) remote_failed = true;
    }
    Identity file_identity(int file) const {
        const auto id = identity(file, false);
        require(id.mount == pin.mount && id.device == pin.device, StoreStatus::Unavailable);
        return id;
    }
    std::string load(const DirectObjectReference& ref) const {
        require(valid(ref), StoreStatus::Invalid); verify();
        const Fd file(safe_open(fd.get(), ref.name.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0, true));
        const auto id = file_identity(file.get());
        struct stat st{};
        require(fstat(file.get(), &st) == 0 && st.st_size == static_cast<off_t>(ref.bytes));
        std::string data(ref.bytes, '\0'); std::size_t offset{};
        while (offset < data.size()) {
            const auto n = ::read(file.get(), data.data() + offset, data.size() - offset);
            if (n < 0 && errno == EINTR) continue;
            require(n > 0, StoreStatus::IoError); offset += static_cast<std::size_t>(n);
        }
        char extra{}; require(::read(file.get(), &extra, 1) == 0 && hash(data) == ref.sha256);
        const Fd current(safe_open(fd.get(), ref.name.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0, true));
        require(file_identity(file.get()) == id && file_identity(current.get()) == id);
        verify(); return data;
    }
};
DirectObjectDirectory::DirectObjectDirectory(const std::string& path, std::optional<DirectMountIdentity> expected,
    std::optional<NfsQualification> nfs) try : impl_(std::make_unique<Impl>(path, expected, nfs)) {}
catch (const Failure&) { throw std::runtime_error("direct object directory lease rejected"); }
DirectObjectDirectory::~DirectObjectDirectory() = default;
ReadResult<DirectObjectReference> DirectObjectDirectory::prepare(std::string_view data) try {
    require(!data.empty() && data.size() <= object_cap, StoreStatus::Invalid);
    impl_->verify(); struct statvfs space{};
    if (fstatvfs(impl_->fd.get(), &space) != 0 || space.f_frsize == 0 || (space.f_flag & ST_RDONLY) != 0)
        throw Failure{StoreStatus::Unavailable};
    const auto blocks = data.size() / space.f_frsize + (data.size() % space.f_frsize != 0 ? 1U : 0U);
    require(space.f_bavail >= blocks, StoreStatus::Capacity);
    DirectObjectReference ref{object_name(), hash(data), data.size()};
    // Do not rename, overwrite or delete an object. A failed preparation may
    // leave an unreferenced partial file; only trusted authority can reclaim it.
    const int descriptor = safe_open(impl_->fd.get(), ref.name.c_str(),
        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600, true);
    if (descriptor < 0) throw Failure{errno == ENOSPC || errno == EDQUOT ? StoreStatus::Capacity : StoreStatus::IoError};
    const Fd file(descriptor);
    const auto id = impl_->file_identity(file.get());
    std::size_t offset{};
    while (offset < data.size()) {
        const auto n = write(file.get(), data.data() + offset, data.size() - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) throw Failure{n < 0 && (errno == ENOSPC || errno == EDQUOT) ? StoreStatus::Capacity : StoreStatus::IoError};
        offset += static_cast<std::size_t>(n);
    }
    if (fsync(file.get()) != 0 || fsync(impl_->fd.get()) != 0)
        throw Failure{errno == ENOSPC || errno == EDQUOT ? StoreStatus::Capacity : StoreStatus::IoError};
    const Fd published(safe_open(impl_->fd.get(), ref.name.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0, true));
    require(impl_->file_identity(published.get()) == id && impl_->load(ref) == data);
    return {StoreStatus::Ok, std::move(ref)};
} catch (const Failure& e) { impl_->failed(e.status); return {e.status, std::nullopt}; }
ReadResult<std::string> DirectObjectDirectory::read(const DirectObjectReference& reference) const try {
    return {StoreStatus::Ok, impl_->load(reference)};
} catch (const Failure& e) { impl_->failed(e.status); return {e.status, std::nullopt}; }
StoreStatus DirectObjectDirectory::synchronize(const DirectObjectReference& reference) const try {
    static_cast<void>(impl_->load(reference));
    const Fd file(safe_open(impl_->fd.get(), reference.name.c_str(),
        static_cast<std::uint64_t>((impl_->remote_claim ? O_RDWR : O_RDONLY) | O_NONBLOCK | O_CLOEXEC), 0, true));
    const auto before = impl_->file_identity(file.get());
    require(fsync(file.get()) == 0 && fsync(impl_->fd.get()) == 0, StoreStatus::IoError);
    const Fd current(safe_open(impl_->fd.get(), reference.name.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0, true));
    require(impl_->file_identity(current.get()) == before);
    static_cast<void>(impl_->load(reference));
    return StoreStatus::Ok;
} catch (const Failure& e) { impl_->failed(e.status); return e.status; }
} // namespace knetsentry::storage
