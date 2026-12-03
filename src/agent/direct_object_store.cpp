// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/storage/direct_object_store.hpp>
#include <knetsentry/agent/journal.hpp>
#include <linux/magic.h>
#include <sys/statfs.h>
#include <openssl/evp.h>
#include <linux/openat2.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <fcntl.h>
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
} // namespace
struct DirectObjectDirectory::Impl {
    std::string path;
    Fd fd;
    Identity pin;
    explicit Impl(const std::string& value, std::optional<DirectMountIdentity> expected)
        : path(value), fd(directory(path)), pin(identity(fd.get(), true)) {
        require(!expected || (pin.device == expected->device && pin.inode == expected->inode && pin.mount == expected->mount), StoreStatus::Unavailable);
        struct statfs fs{};
        require(fstatfs(fd.get(), &fs) == 0, StoreStatus::Unavailable);
        // Network evidence ownership is deferred; retain explicit refusal.
        require(fs.f_type != NFS_SUPER_MAGIC && fs.f_type != CIFS_SUPER_MAGIC &&
            fs.f_type != SMB2_SUPER_MAGIC && fs.f_type != SMB_SUPER_MAGIC, StoreStatus::Unavailable);
        require(flock(fd.get(), LOCK_EX | LOCK_NB) == 0, StoreStatus::Unavailable);
        verify();
    }
    void verify() const {
        const Fd current(directory(path));
        require(identity(fd.get(), true) == pin && identity(current.get(), true) == pin, StoreStatus::Unavailable);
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
DirectObjectDirectory::DirectObjectDirectory(const std::string& path, std::optional<DirectMountIdentity> expected) try : impl_(std::make_unique<Impl>(path, expected)) {}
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
} catch (const Failure& e) { return {e.status, std::nullopt}; }
ReadResult<std::string> DirectObjectDirectory::read(const DirectObjectReference& reference) const try {
    return {StoreStatus::Ok, impl_->load(reference)};
} catch (const Failure& e) { return {e.status, std::nullopt}; }
StoreStatus DirectObjectDirectory::synchronize(const DirectObjectReference& reference) const try {
    static_cast<void>(impl_->load(reference));
    const Fd file(safe_open(impl_->fd.get(), reference.name.c_str(),
        O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0, true));
    const auto before = impl_->file_identity(file.get());
    require(fsync(file.get()) == 0 && fsync(impl_->fd.get()) == 0, StoreStatus::IoError);
    const Fd current(safe_open(impl_->fd.get(), reference.name.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC, 0, true));
    require(impl_->file_identity(current.get()) == before);
    static_cast<void>(impl_->load(reference));
    return StoreStatus::Ok;
} catch (const Failure& e) { return e.status; }
} // namespace knetsentry::storage
