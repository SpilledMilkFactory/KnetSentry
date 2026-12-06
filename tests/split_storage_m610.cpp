// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "retention_fixture.hpp"
#include <knetsentry/storage/split_event_store.hpp>
#include <knetsentry/storage/direct_object_store.hpp>
#include <knetsentry/storage/location_policy.hpp>
#include <knetsentry/storage/split_receipt_sink.hpp>
#include "../apps/manager/storage_approval.hpp"
#include <sqlite3.h>
#include <openssl/evp.h>
#include <sstream>
#include <chrono>
#include <algorithm>
#include <array>
#include <optional>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/statfs.h>
#include <sys/mount.h>
#include <sched.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <cerrno>
#include <cstdarg>
#include <cstring>
#include <dirent.h>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace {
unsigned writes_until_enospc{};
unsigned syncs_until_failure{};
bool fail_next_rename{};
bool restrict_available_blocks{};
bool report_zero_fragment_size{};
bool fail_directory_open{};
bool emulate_ntfs3{};
// Test executable only: emulate the already-existing development overlay
// exception for the exact direct-role directory inodes, not native controls.
using DirectoryIdentity = std::pair<dev_t, ino_t>;
std::array<std::optional<DirectoryIdentity>, 2> direct_fixture_directories{};
std::optional<DirectoryIdentity> fail_direct_inventory_open;
unsigned invalid_directory_stream_calls{};
long direct_fixture_magic{OVERLAYFS_SUPER_MAGIC};
std::array<std::optional<DirectoryIdentity>, 2> pressure_fixture_directories{};
std::array<unsigned, 2> pressure_fixture_percent{1, 80};
// Non-owning test hook; only a live scoped fixture may install its paths.
using DirectVolumeFixtureParents = std::array<std::string, 2>;
const DirectVolumeFixtureParents* direct_volume_fixture_parents{};
bool fail_manifest_rename{};
unsigned reclamation_unlinks_until_failure{}, manifest_renames_until_failure{};
bool report_exhausted_ntfs3_inodes{};
bool fail_directory_stream{};
unsigned directory_stream_calls{};
int failed_stream_fd{-1};
}
extern "C" ssize_t __real_write(int fd, const void* buffer, size_t count);
extern "C" ssize_t __wrap_write(int fd, const void* buffer, size_t count) {
    if (writes_until_enospc != 0 && --writes_until_enospc == 0) {
        errno = ENOSPC;
        return -1;
    }
    return __real_write(fd, buffer, count);
}
extern "C" int __real_fsync(int fd);
extern "C" int __wrap_fsync(int fd) {
    if (syncs_until_failure != 0 && --syncs_until_failure == 0) {
        errno = EIO;
        return -1;
    }
    return __real_fsync(fd);
}
extern "C" int __real_renameat(int olddir, const char* oldname, int newdir, const char* newname);
extern "C" int __wrap_renameat(int olddir, const char* oldname, int newdir, const char* newname) {
    if (fail_next_rename || (std::strcmp(newname, "volumes.v1") == 0 &&
        (fail_manifest_rename || (manifest_renames_until_failure != 0 && --manifest_renames_until_failure == 0)))) {
        fail_manifest_rename = false;
        fail_next_rename = false;
        errno = ENOSPC;
        return -1;
    }
    return __real_renameat(olddir, oldname, newdir, newname);
}
extern "C" int __real_unlinkat(int fd, const char* name, int flags);
extern "C" int __wrap_unlinkat(int fd, const char* name, int flags) {
    const std::string_view file(name);
    if (reclamation_unlinks_until_failure != 0 && (file.starts_with("ks-object-") || file.starts_with("event-") || file == "head" || file == "store.id" || file == "projection.sqlite3" || file == "retention-index.v1") && --reclamation_unlinks_until_failure == 0) { errno = EIO; return -1; }
    return __real_unlinkat(fd, name, flags);
}
extern "C" int __real_fstatvfs(int fd, struct statvfs* value);
extern "C" int __wrap_fstatvfs(int fd, struct statvfs* value) {
    const auto result = __real_fstatvfs(fd, value);
    if (result == 0 && report_zero_fragment_size) value->f_frsize = 0;
    if (result == 0 && restrict_available_blocks && value->f_bavail > 1) value->f_bavail = 1;
    if (result == 0 && (pressure_fixture_directories[0] || pressure_fixture_directories[1])) {
        struct stat st{};
        if (fstat(fd, &st) == 0) {
            for (std::size_t n = 0; n < pressure_fixture_directories.size(); ++n) {
                if (pressure_fixture_directories[n] == DirectoryIdentity{st.st_dev, st.st_ino}) {
                    value->f_blocks = 100000000;
                    value->f_bavail = 1000000 * pressure_fixture_percent[n];
                }
            }
        }
    }
    // Match the NTFS3 kernel statfs convention instead of retaining the
    // development filesystem's positive inode counters.
    if (result == 0 && emulate_ntfs3) {
        value->f_files = report_exhausted_ntfs3_inodes ? 100U : 0U;
        value->f_ffree = 0;
        value->f_favail = 0;
    }
    return result;
}
extern "C" int __real_fstatfs(int fd, struct statfs* value);
extern "C" int __wrap_fstatfs(int fd, struct statfs* value) {
    const int result = __real_fstatfs(fd, value);
    if (result == 0 && emulate_ntfs3) value->f_type = knetsentry::storage::ntfs3_magic;
    if (result == 0 && (direct_fixture_directories[0] || direct_fixture_directories[1])) {
        struct stat st{};
        if (fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
            const DirectoryIdentity identity{st.st_dev, st.st_ino};
            for (const auto& selected : direct_fixture_directories) {
                if (selected && *selected == identity) value->f_type = direct_fixture_magic;
            }
        }
    }
    if (result == 0 && direct_volume_fixture_parents != nullptr) {
        // Test-only classification of descendants in a private disposable
        // fixture. Actual mounted-driver modes never enable this override.
        std::array<char, 4096> buffer{};
        const auto link = "/proc/self/fd/" + std::to_string(fd);
        const auto length = readlink(link.c_str(), buffer.data(), buffer.size());
        if (length > 0 && static_cast<std::size_t>(length) < buffer.size()) {
            const std::string path(buffer.data(), static_cast<std::size_t>(length));
            for (const auto& parent : *direct_volume_fixture_parents)
                if (path == parent || path.starts_with(parent + '/')) value->f_type = OVERLAYFS_SUPER_MAGIC;
        }
    }
    return result;
}
extern "C" int __real_openat(int dirfd, const char* path, int flags, ...);
extern "C" int __wrap_openat(int dirfd, const char* path, int flags, ...) {
    if (fail_direct_inventory_open && flags == (O_RDONLY | O_DIRECTORY | O_CLOEXEC) && std::strcmp(path, ".") == 0) {
        struct stat st{};
        if (fstat(dirfd, &st) == 0 && *fail_direct_inventory_open == DirectoryIdentity{st.st_dev, st.st_ino}) {
            fail_direct_inventory_open.reset();
            errno = EMFILE;
            return -1;
        }
    }
    if (fail_directory_open && flags == (O_RDONLY | O_DIRECTORY | O_CLOEXEC) && std::strcmp(path, ".") == 0) {
        fail_directory_open = false;
        errno = EMFILE;
        return -1;
    }
    if ((flags & O_CREAT) != 0 || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        const auto mode = va_arg(args, mode_t);
        va_end(args);
        return __real_openat(dirfd, path, flags, mode);
    }
    return __real_openat(dirfd, path, flags);
}
extern "C" DIR* __real_fdopendir(int fd);
extern "C" DIR* __wrap_fdopendir(int fd) {
    ++directory_stream_calls;
    if (fd < 0) ++invalid_directory_stream_calls;
    if (fail_directory_stream) {
        fail_directory_stream = false;
        failed_stream_fd = fd;
        errno = EMFILE;
        return nullptr;
    }
    return __real_fdopendir(fd);
}
namespace {
using namespace knetsentry::storage;
namespace fs = std::filesystem;
void require(bool ok, const char* message) { if (!ok) { throw std::runtime_error(message); } }
class Fixture final {
public:
    Fixture() {
        char pattern[] = "/var/tmp/ks-m610-XXXXXX";
        const auto* p = mkdtemp(pattern); require(p != nullptr, "fixture"); root = p;
        require(mkdir(raw().c_str(), 0700) == 0 && mkdir(index().c_str(), 0700) == 0, "directories");
    }
    ~Fixture() { std::error_code ec; fs::remove_all(root, ec); }
    Fixture(const Fixture&) = delete;
    Fixture& operator=(const Fixture&) = delete;
    [[nodiscard]] std::string raw() const { return root + "/raw"; }
    [[nodiscard]] std::string index() const { return root + "/index"; }
    [[nodiscard]] SplitStorageConfig config() const {
        SplitStorageConfig c{inspect_storage_location(raw(), true), inspect_storage_location(index(), true)};
        c.policy.record_limit = 4; return c;
    }
    std::string root;
};
// The reference is deliberately kept by the trusted caller, not recovered
// by enumerating objects. This exercises preparation, not receipt admission.
void direct_object_contract(const std::string& path, bool negative_aliases) {
    DirectObjectReference original, next;
    const std::string first("raw\0evidence", 12);
    {
        DirectObjectDirectory owner(path);
        bool competing = false;
        try { DirectObjectDirectory other(path); }
        catch (const std::runtime_error&) { competing = true; }
        require(competing, "direct competing owner refusal");
        const auto a = owner.prepare(first);
        require(a.status == StoreStatus::Ok && a.value.has_value(), "direct prepare original");
        original = a.value.value();
        const auto b = owner.prepare("replacement projection");
        require(b.status == StoreStatus::Ok && b.value.has_value(), "direct prepare replacement");
        next = b.value.value();
        require(original.name != next.name && owner.read(original).value == first &&
            owner.read(next).value == "replacement projection", "direct immutable old/new references");
        require(owner.prepare("").status == StoreStatus::Invalid, "direct empty refusal");
        auto bad = original; bad.name = "../escape";
        require(owner.read(bad).status == StoreStatus::Invalid, "direct traversal refusal");
        bad = original; bad.bytes = DirectObjectDirectory::object_cap + 1;
        require(owner.read(bad).status == StoreStatus::Invalid, "direct cap refusal");
        bad = original; bad.sha256[0] = bad.sha256[0] == 'a' ? 'b' : 'a';
        require(!owner.read(bad).value.has_value(), "direct untrusted digest refusal");
        writes_until_enospc = 1;
        const auto failed = owner.prepare("uncommitted partial object");
        require(failed.status != StoreStatus::Ok && !failed.value.has_value(), "direct failed write no reference");
        for (unsigned n : {1U, 2U}) {
            syncs_until_failure = n;
            const auto unsynced = owner.prepare("uncommitted unsynchronized object");
            require(unsynced.status != StoreStatus::Ok && !unsynced.value.has_value(), "direct failed sync no reference");
        }
        require(owner.read(original).value == first && owner.read(next).value == "replacement projection", "direct failure preserves references");
    }
    DirectObjectDirectory reopened(path);
    require(reopened.read(original).value == first && reopened.read(next).value == "replacement projection", "direct trusted references after reopen");
    const auto file = path + '/' + original.name;
    const int fd = open(file.c_str(), O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    require(fd >= 0, "direct corruption fixture");
    const char changed = 'X';
    require(pwrite(fd, &changed, 1, 0) == 1 && close(fd) == 0, "direct corruption write");
    require(!reopened.read(original).value.has_value() && reopened.read(next).value == "replacement projection", "direct digest detects corruption");
    if (negative_aliases) {
        const auto alias = path + "/alias";
        const auto next_file = path + '/' + next.name;
        require(link(next_file.c_str(), alias.c_str()) == 0, "direct hard link fixture");
        require(!reopened.read(next).value.has_value(), "direct hard link refusal");
        require(unlink(alias.c_str()) == 0 && reopened.read(next).value == "replacement projection", "direct alias restored");
        require(rename(next_file.c_str(), alias.c_str()) == 0 && symlink(alias.c_str(), next_file.c_str()) == 0, "direct symbolic link fixture");
        require(!reopened.read(next).value.has_value(), "direct symbolic link refusal");
        require(unlink(next_file.c_str()) == 0 && rename(alias.c_str(), next_file.c_str()) == 0 && reopened.read(next).value == "replacement projection", "direct symlink restored");
        require(rename(path.c_str(), (path + "-original").c_str()) == 0 && mkdir(path.c_str(), 0700) == 0, "direct path replacement fixture");
        require(!reopened.read(next).value.has_value() && !reopened.prepare("must not publish").value.has_value(), "direct substituted directory refusal");
        require(fs::is_empty(path), "direct substitution untouched");
    }
    std::cout << "UX19 direct immutable object preparation, fault refusal and trusted reference verification: PASS\n";
}
void direct_authority_seed(const std::string& state, const std::string& media, bool overlay) {
    {
        DirectObjectAuthority owner(state, media, true, overlay);
        require(owner.revision() == 0 && owner.read("head").status == StoreStatus::NotFound, "direct initial empty authority");
        require(owner.put("head", "first head", 0).value == 1 && owner.put("projection.sqlite3", "first projection", 1).value == 2, "direct initial authority publication");
        require(owner.put("head", "stale overwrite", 1).status == StoreStatus::Stale, "direct stale writer refusal");
        require(owner.read("head").value == "first head", "direct stale head unchanged");
        syncs_until_failure = 1;
        require(!owner.put("head", "unsynchronized head", 2).value.has_value() && owner.read("head").value == "first head", "direct object fault preserves authority");
        fail_next_rename = true;
        require(!owner.put("head", "second head", 2).value.has_value() && !owner.read("head").value.has_value(), "direct uncertain native authority publication no result");
    }
    require(fs::exists(state + "/direct.v1.pending"), "direct pending publication retained");
    DirectObjectAuthority recovered(state, media, false, overlay);
    require(recovered.revision() == 3 && recovered.read("head").value == "second head" &&
        recovered.read("projection.sqlite3").value == "first projection" && !fs::exists(state + "/direct.v1.pending"), "direct verified linked publication recovery");
}
void direct_authority_reopen(const std::string& state, const std::string& media, bool overlay) {
    DirectObjectAuthority owner(state, media, false, overlay);
    require(owner.revision() == 3 && owner.read("head").value == "second head" &&
        owner.read("projection.sqlite3").value == "first projection", "direct authoritative reopen");
    require(owner.put("projection.sqlite3", "second projection", 3).value == 4 &&
        owner.read("projection.sqlite3").value == "second projection", "direct logical replacement");
    std::cout << "UX19 direct native authority verified replacement and reopen: PASS\n";
}
void direct_authority_contract() {
    Fixture fixture;
    direct_authority_seed(fixture.raw(), fixture.index(), true);
    // Native control survives; an empty substitute medium is not initialized.
    require(rename(fixture.index().c_str(), (fixture.index() + "-original").c_str()) == 0 && mkdir(fixture.index().c_str(), 0700) == 0, "direct substitute medium");
    bool refused = false;
    try { DirectObjectAuthority owner(fixture.raw(), fixture.index(), false, true); }
    catch (const std::runtime_error&) { refused = true; }
    require(refused && fs::is_empty(fixture.index()), "direct missing marker refuses substitute medium");
    require(rmdir(fixture.index().c_str()) == 0 && rename((fixture.index() + "-original").c_str(), fixture.index().c_str()) == 0, "direct restore original medium");
    direct_authority_reopen(fixture.raw(), fixture.index(), true);
    {
        DirectObjectAuthority owner(fixture.raw(), fixture.index(), false, true);
        syncs_until_failure = 4; // object file, object dir, control file, control dir
        require(!owner.put("head", "third head", 4).value.has_value() &&
            !owner.read("head").value.has_value(), "direct uncertain control directory sync");
    }
    DirectObjectAuthority recovered(fixture.raw(), fixture.index(), false, true);
    require(recovered.revision() == 5 && recovered.read("head").value == "third head", "direct control sync recovery");
}
std::string wire(std::string_view cursor) {
    return std::string(cursor) + "\t1795000000123456\t42\t" + std::string(32, 'c') + '\t' +
        std::string(32, 'd') + "\tssh.service\tssh-failed\n";
}
AppendResult append(SplitStoreOwner& store, std::string_view row, std::uint64_t received = 100) {
    return store.append({std::string(96, 'a'), "ssh.service", row, knetsentry::agent::JournalMode::Authentication, received});
}
bool rejected(const SplitStorageConfig& config, SplitOpenMode mode) {
    try { SplitEventStore store(config, mode); } catch (const std::runtime_error&) { return true; } return false;
}
SplitStorageConfig direct_pair_config(const std::string& root, const std::string& raw,
    const std::string& index, bool overlay, bool direct_raw = true, bool direct_index = true) {
    SplitStorageConfig c{
        direct_raw ? inspect_direct_storage_location(raw, overlay) : inspect_storage_location(raw, overlay),
        direct_index ? inspect_direct_storage_location(index, overlay) : inspect_storage_location(index, overlay)};
    c.policy.record_limit = 3;
    c.reserve_bytes = 64 * 1024;
    if (direct_raw) c.raw_authority = root + "/raw-authority";
    if (direct_index) c.index_authority = root + "/index-authority";
    return c;
}
void direct_pair_seed(const std::string& root, const std::string& raw_path, const std::string& index_path,
    bool overlay, bool direct_raw = true, bool direct_index = true) {
    auto c = direct_pair_config(root, raw_path, index_path, overlay, direct_raw, direct_index);
    if (direct_raw) require(mkdir(c.raw_authority.c_str(), 0700) == 0, "direct raw control directory");
    if (direct_index) require(mkdir(c.index_authority.c_str(), 0700) == 0, "direct index control directory");
    {
        SplitEventStore owner(c, SplitOpenMode::CreateNew);
        const auto first = append(owner, wire("direct-pair-1"));
        require(first.status == StoreStatus::Ok && first.id == 1 && first.durability == Durability::Durable, "direct pair first ACK");
        require(owner.pending(0, {}, 32).ids == std::vector<EventId>{1}, "direct raw-first pending");
        require(owner.index(1).durability == Durability::Durable && owner.search({}).events.size() == 1, "direct paired index");
        require(owner.append({std::string(32, 'a') + std::string(64, 'b'), "ssh.service", wire("direct-pair-1"), knetsentry::agent::JournalMode::Authentication, 101}).status == StoreStatus::Conflict, "direct conflicting receipt");
        if (direct_raw) {
            // First raw object is synchronized; second object write fails.
            writes_until_enospc = 2;
            const auto failure = append(owner, wire("direct-pair-2"));
            require(failure.durability == Durability::None && failure.id == 0 &&
                owner.raw(2).status == StoreStatus::NotFound, "direct atomic raw/head preparation failure");
            require(owner.pending(0, {}, 32).ids.empty(), "direct failed batch leaves no pending receipt");
            fail_next_rename = true;
            const auto uncertain = append(owner, wire("direct-pair-2"));
            require(uncertain.durability == Durability::None && uncertain.id == 0 &&
                owner.raw(2).status != StoreStatus::Ok, "direct uncertain batch no ACK");
        } else require(append(owner, wire("direct-pair-2")).durability == Durability::Durable, "mixed native raw ACK");
    }
    {
        SplitEventStore owner(c, SplitOpenMode::Existing);
        const auto retry = append(owner, wire("direct-pair-2"));
        require(retry.status == StoreStatus::ExactRetry && retry.id == 2 && retry.durability == Durability::Durable, "direct pair exact recovery");
        require(owner.index(2).durability == Durability::Durable && owner.search({}).events.size() == 2, "direct pair second projection");
        syncs_until_failure = 1;
        require(append(owner, wire("direct-pair-1")).durability == Durability::None, "direct retry sync failure");
        require(append(owner, wire("direct-pair-1")).durability == Durability::Durable, "direct retry re-sync");
        if (direct_index) {
            fail_next_rename = true;
            require(append(owner, wire("direct-pair-3")).durability == Durability::None,
                "direct uncertain third commit");
            // For a native raw role the injected rename failure belongs to the
            // native head; it is recovered by the existing native protocol.
        } else require(append(owner, wire("direct-pair-3")).durability == Durability::Durable, "mixed direct raw third ACK");
    }
}
void direct_pair_reopen(const std::string& root, const std::string& raw_path, const std::string& index_path,
    bool overlay, bool direct_raw = true, bool direct_index = true) {
    auto c = direct_pair_config(root, raw_path, index_path, overlay, direct_raw, direct_index);
    SplitEventStore owner(c, SplitOpenMode::Existing);
    const auto retry = append(owner, wire("direct-pair-3"));
    require(retry.status == StoreStatus::ExactRetry && retry.id == 3 && retry.durability == Durability::Durable, "direct third retry");
    require(owner.pending(0, {}, 32).ids == std::vector<EventId>{3}, "direct pending after reopen");
    if (direct_index) {
        fail_next_rename = true;
        require(owner.index(3).durability == Durability::None, "direct uncertain projection publication");
    } else require(owner.index(3).durability == Durability::Durable, "mixed native index");
}
void direct_pair_final(const std::string& root, const std::string& raw_path, const std::string& index_path,
    bool overlay, bool direct_raw = true, bool direct_index = true) {
    auto c = direct_pair_config(root, raw_path, index_path, overlay, direct_raw, direct_index);
    SplitEventStore owner(c, SplitOpenMode::Existing);
    const auto result = owner.index(3);
    require(result.status == StoreStatus::ExactRetry && result.durability == Durability::Durable, "direct exact projection recovery");
    require(owner.search({}).events.size() == 3 && owner.pending(0, {}, 32).ids.empty(), "direct complete historical projection");
    require(append(owner, wire("direct-pair-4")).status == StoreStatus::Capacity, "direct record quota");
    const auto cap = owner.capacity(); require(cap.status == StoreStatus::Ok && cap.value.has_value() && cap.value->admission_full, "direct admission full");
}
// The host's /var/tmp need not be overlayfs. Limit synthetic filesystem
// classification to this scoped test and the selected direct directory inodes.
// The actual-driver command modes never instantiate this helper.
class DirectPairFixtureMagic final {
public:
    DirectPairFixtureMagic() = default;
    ~DirectPairFixtureMagic() {
        direct_fixture_directories = {};
        direct_fixture_magic = OVERLAYFS_SUPER_MAGIC;
    }
    DirectPairFixtureMagic(const DirectPairFixtureMagic&) = delete;
    DirectPairFixtureMagic& operator=(const DirectPairFixtureMagic&) = delete;
    void select(const Fixture& f, bool raw, bool index) const {
        const auto identity = [](const std::string& path) {
            struct stat st{};
            require(stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode), "direct fixture directory identity");
            return DirectoryIdentity{st.st_dev, st.st_ino};
        };
        direct_fixture_directories = {};
        if (raw) direct_fixture_directories[0] = identity(f.raw());
        if (index) direct_fixture_directories[1] = identity(f.index());
    }
};
void direct_pair_contract() {
    for (const auto& roles : {std::pair{true, true}, std::pair{true, false}, std::pair{false, true}}) {
        Fixture f;
        DirectPairFixtureMagic fixture_magic;
        fixture_magic.select(f, roles.first, roles.second);
        const auto path = roles.first ? f.raw() : f.index();
        // Reproduce the reported classification failure even on overlayfs.
        // The explicit development flag must not authorize a native magic.
        direct_fixture_magic = EXT4_SUPER_MAGIC;
        bool native_refused = false;
        try { (void)inspect_direct_storage_location(path, true); }
        catch (const std::runtime_error& error) {
            native_refused = std::string_view(error.what()) == "direct storage location rejected";
        }
        require(native_refused, "direct fixture native classification refusal");
        // Check isolation while the synthetic native magic differs from the
        // implementation environment's overlay magic.
        std::vector<std::string> native_paths{f.root};
        if (!roles.first) native_paths.push_back(f.raw());
        if (!roles.second) native_paths.push_back(f.index());
        for (const auto& native : native_paths) {
            const int fd = open(native.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            require(fd >= 0, "direct fixture native control descriptor");
            struct statfs actual{}, wrapped{};
            const bool unchanged = __real_fstatfs(fd, &actual) == 0 && fstatfs(fd, &wrapped) == 0 &&
                actual.f_type == wrapped.f_type;
            close(fd);
            require(unchanged, "direct fixture native classification unchanged");
        }
        direct_fixture_magic = OVERLAYFS_SUPER_MAGIC;
        bool production_refused = false;
        try { (void)inspect_direct_storage_location(path, false); }
        catch (const std::runtime_error&) { production_refused = true; }
        require(production_refused, "direct fixture overlay must remain development only");
        direct_pair_seed(f.root, f.raw(), f.index(), true, roles.first, roles.second);
        direct_pair_reopen(f.root, f.raw(), f.index(), true, roles.first, roles.second);
        direct_pair_final(f.root, f.raw(), f.index(), true, roles.first, roles.second);
        const auto state = f.root + "/volume-state";
        require(mkdir(state.c_str(), 0700) == 0, "direct pair volume refusal state");
        bool volume_refused = false;
        try { VolumeEventStore owner(state, direct_pair_config(f.root, f.raw(), f.index(), true, roles.first, roles.second)); }
        catch (const std::runtime_error&) { volume_refused = true; }
        require(volume_refused && fs::is_empty(state), "direct pair cannot be adopted without persisted volume authority");
        require(rename(path.c_str(), (path + "-original").c_str()) == 0 && mkdir(path.c_str(), 0700) == 0, "direct pair replacement");
        fixture_magic.select(f, roles.first, roles.second);
        auto c = direct_pair_config(f.root, f.raw(), f.index(), true, roles.first, roles.second);
        require(rejected(c, SplitOpenMode::Existing) && fs::is_empty(path), "direct pair substitute refusal");
        require(rmdir(path.c_str()) == 0 && rename((path + "-original").c_str(), path.c_str()) == 0, "direct pair restore");
        fixture_magic.select(f, roles.first, roles.second);
        direct_pair_final(f.root, f.raw(), f.index(), true, roles.first, roles.second);
    }
    require(!direct_fixture_directories[0] && !direct_fixture_directories[1] &&
        direct_fixture_magic == OVERLAYFS_SUPER_MAGIC, "direct fixture classification restored");
    std::cout << "UX19 direct pair portable fixture classification and production refusal: PASS\n";
    std::cout << "UX19 direct split pair atomic receipt, mixed roles, projection and restart: PASS\n";
}
void inspect_index(const Fixture& f) {
    sqlite3* db{};
    const auto rc = sqlite3_open_v2((f.index() + "/projection.sqlite3").c_str(), &db, SQLITE_OPEN_READONLY, nullptr);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> guard(db, sqlite3_close);
    require(rc == SQLITE_OK, "open persisted index");
    sqlite3_stmt* stmt{};
    const auto prepared = sqlite3_prepare_v2(db, "SELECT id,unit,status_id FROM projection ORDER BY id", -1, &stmt, nullptr);
    const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> query(stmt, sqlite3_finalize);
    require(prepared == SQLITE_OK && sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 1 && sqlite3_column_int(stmt, 2) == 2 && sqlite3_step(stmt) == SQLITE_DONE, "persisted projection");
    std::ifstream file(f.index() + "/projection.sqlite3", std::ios::binary);
    std::string bytes; char byte{};
    while (file.get(byte)) { bytes.push_back(byte); }
    require(file.eof() && !file.bad(), "read persisted index");
    require(bytes.find("private-cursor") == bytes.npos && bytes.find(std::string(96, 'a')) == bytes.npos && bytes.find(wire("private-cursor")) == bytes.npos, "raw fields in index");
}
void personal_storage_contract() {
    Fixture f;
    require(chmod(f.raw().c_str(), 0755) == 0 && chmod(f.index().c_str(), 0755) == 0, "normal directories");
    const auto c = personal_storage_locations(f.raw(), f.index(), true);
    require(c.raw.path == f.raw() + "/.knetsentry-raw" && c.index.path == f.index() + "/.knetsentry-index", "private children");
    std::string pair;
    {
        SplitEventStore store(c, SplitOpenMode::OpenOrCreate);
        pair = store.pair_id();
        require(append(store, wire("personal-1")).durability == Durability::Durable, "personal receipt");
        require(store.index(1).durability == Durability::Durable, "personal projection");
    }
    {
        SplitEventStore store(personal_storage_locations(f.raw(), f.index(), true), SplitOpenMode::OpenOrCreate);
        require(store.pair_id() == pair && store.search({}).events.size() == 1, "personal reopening");
    }
    fs::remove_all(c.index.path);
    require(rejected(personal_storage_locations(f.raw(), f.index(), true), SplitOpenMode::OpenOrCreate), "partial pair recreated");
    std::cout << "UX14 personal storage initialization, reopening and partial pair refusal: PASS\n";
}
void operational_receipt_contract() {
    Fixture f; const auto config = f.config();
    knetsentry::enrollment::EndpointId endpoint{}, other{};
    knetsentry::identity::Fingerprint manager{};
    endpoint[0] = 17; other[0] = 18; manager[0] = 42;
    const auto binding = knetsentry::agent::delivery_binding(endpoint, manager);
    using Mode = knetsentry::agent::JournalMode;
    {
        SplitEventStore store(config, SplitOpenMode::CreateNew);
        SplitReceiptSink sink(store, endpoint, manager, Mode::Authentication, "ssh.service");
        require(!sink.commit(other, binding, wire("wrong-peer")) &&
            !sink.commit(endpoint, std::string(96, 'a'), wire("wrong-binding")) &&
            !sink.commit(endpoint, binding, "malformed"), "invalid receipt acknowledged");
        require(store.capacity().value->usage.records == 0, "refused receipt wrote raw");
        require(sink.commit(endpoint, binding, wire("receipt-1")), "durable raw receipt");
        require(store.search({}).events.empty() && store.capacity().value->usage.pending == 1, "ACK implied index");
        require(sink.commit(endpoint, binding, wire("receipt-1")) &&
            store.capacity().value->usage.records == 1, "exact retry duplicated raw");
        auto conflict = wire("receipt-1"); conflict.replace(conflict.find("ssh-failed"), 10, "ssh-accepted");
        require(!sink.commit(endpoint, binding, conflict), "conflicting receipt acknowledged");
        require(store.index(1).durability == Durability::Durable, "first projection");
        fs::rename(f.index(), f.index() + "-saved"); require(mkdir(f.index().c_str(), 0700) == 0, "replacement index");
        require(sink.commit(endpoint, binding, wire("receipt-2")), "index outage prevented durable raw receipt");
        require(store.capacity().status != StoreStatus::Ok && fs::is_empty(f.index()), "false capacity or fallback");
        fs::remove(f.index()); fs::rename(f.index() + "-saved", f.index());
    }
    {
        SplitEventStore store(config, SplitOpenMode::Existing);
        SplitReceiptSink sink(store, endpoint, manager, Mode::Authentication, "ssh.service");
        require(store.pending(0, {}, 1).ids == std::vector<EventId>{2}, "restart lost pending receipt");
        require(store.index(2).durability == Durability::Durable, "restart projection");
        require(sink.commit(endpoint, binding, wire("receipt-3")) && sink.commit(endpoint, binding, wire("receipt-4")), "fill quota");
        const auto capacity = store.capacity();
        require(capacity.status == StoreStatus::Ok && capacity.value && capacity.value->admission_full &&
            capacity.value->usage.record_warning && capacity.value->usage.pending == 2, "capacity not reported");
        require(!sink.commit(endpoint, binding, wire("receipt-5")) && sink.commit(endpoint, binding, wire("receipt-1")), "quota or retry behavior");
        require(store.index(3).durability == Durability::Durable && store.index(4).durability == Durability::Durable &&
            store.capacity().value->usage.records == 4 && store.capacity().value->usage.pending == 0 &&
            store.search({}).events.size() == 4, "full raw quota prevented backlog drain or removed evidence");
    }
    std::cout << "UX11 split receipt, restart projection, capacity refusal and exact retry: PASS\n";
}
void approval_contract() {
    Fixture f;
    const auto c = f.config();
    const auto bytes = encode_approval(c);
    const auto parsed = decode_approval(bytes);
    require(parsed.has_value(), "approval parse");
    auto expected = c.raw;
    expected.development_overlay = false;
    require(parsed->raw == expected && !parsed->index.development_overlay, "approval identity");
    require(!decode_approval(bytes + "extra\n") && !decode_approval("KSP1\n/a\n/b\n"), "malformed approval");
    auto bad = c;
    bad.index = bad.raw;
    require(!decode_approval(encode_approval(bad)), "overlapping approval");
    bad = c; bad.raw.mount_id = 0;
    require(!decode_approval(encode_approval(bad)), "missing mount identity");
    const auto untrusted = f.root + "/approval";
    std::ofstream(untrusted) << bytes;
    require(!load_approval(untrusted), "untrusted ancestry accepted");
    require(fs::is_empty(f.raw()) && fs::is_empty(f.index()), "approval parsing wrote evidence");
    std::cout << "UX10 canonical approval and untrusted configuration refusal: PASS\n";
}
void persistent_approval_contract() {
    Fixture f; auto c = f.config();
    {
        SplitEventStore store(c, SplitOpenMode::CreateNew);
        c.expected_pair = store.pair_id();
        require(append(store, wire("persistent")).status == StoreStatus::Ok &&
            store.index(1).durability == Durability::Durable, "persistent approval seed");
    }
    const auto parsed = decode_approval(encode_approval(c));
    require(parsed && parsed->expected_pair == c.expected_pair, "KSA2 canonical round trip");
    auto wrong = c; wrong.expected_pair = std::string(32, '0');
    require(rejected(wrong, SplitOpenMode::Existing) && rejected(c, SplitOpenMode::CreateNew), "pair pin or create refusal");
    { SplitEventStore store(c, SplitOpenMode::Existing); require(store.search({}).events.size() == 1, "pinned query"); }
    // Deterministic identity transition, not an actual host reboot.
    auto old = *parsed; auto raw = old.raw; auto index = old.index;
    raw.filesystem_id = {11, 22}; index.filesystem_id = {33, 44};
    old.raw = raw; old.index = index;
    old.raw.boot_id = old.index.boot_id = "00000000-0000-0000-0000-000000000000";
    if (raw.boot_id == old.raw.boot_id) old.raw.boot_id = old.index.boot_id = "ffffffff-ffff-ffff-ffff-ffffffffffff";
    ++raw.mount_id; ++index.mount_id; ++raw.device; ++index.device;
    const auto rebound = rebind_existing_approval(old, raw, index);
    require(rebound && rebound->raw == raw && rebound->index == index && rebound->expected_pair == c.expected_pair,
        "prior boot stable identity rebind");
    auto changed = raw; ++changed.inode;
    require(!rebind_existing_approval(old, changed, index), "different directory inode");
    changed = raw; changed.filesystem_id[0] ^= 1;
    require(!rebind_existing_approval(old, changed, index), "different filesystem identity");
    changed = raw; changed.development_overlay = true;
    require(!rebind_existing_approval(old, changed, index), "overlay rebind");
    old.raw.boot_id = raw.boot_id; old.index.boot_id = index.boot_id;
    require(!rebind_existing_approval(old, raw, index), "same boot mount change");
    std::cout << "UX13 pinned pair, prior-boot rebind and replacement refusal: PASS\n";
}
void exercise() {
    Fixture f; const auto c = f.config();
    auto invalid = c; ++invalid.raw.mount_id;
    require(rejected(invalid, SplitOpenMode::CreateNew), "mount mismatch");
    invalid = c; invalid.raw.boot_id = "wrong";
    require(rejected(invalid, SplitOpenMode::CreateNew), "boot mismatch");
    invalid = c; invalid.raw.filesystem_id[0] ^= 1;
    require(rejected(invalid, SplitOpenMode::CreateNew), "filesystem mismatch");
    invalid = c; invalid.index = c.raw;
    require(rejected(invalid, SplitOpenMode::CreateNew), "same directory");
    invalid = c; invalid.reserve_bytes = std::uint64_t{1} << 50U;
    require(rejected(invalid, SplitOpenMode::CreateNew) && fs::is_empty(f.raw()) && fs::is_empty(f.index()), "reserve refusal");
    require(rejected(c, SplitOpenMode::Existing), "implicit initialization");
    const auto alias = f.root + "/alias";
    require(symlink(f.raw().c_str(), alias.c_str()) == 0, "directory alias");
    try { static_cast<void>(inspect_storage_location(alias, true)); throw std::logic_error("directory symlink accepted"); }
    catch (const std::runtime_error&) { }
    fs::remove(alias);
    {
        SplitEventStore store(c, SplitOpenMode::CreateNew);
        require(rejected(c, SplitOpenMode::Existing), "concurrent ownership");
        require(append(store, "malformed").status == StoreStatus::Invalid, "invalid input");
        const auto first = append(store, wire("private-cursor"));
        require(first.status == StoreStatus::Ok && first.id == 1 && first.durability == Durability::Durable, "raw admission");
        require(store.search({}).status == StoreStatus::Ok && store.search({}).events.empty(), "premature visibility");
        require(store.pending(0, {}, 32).ids == std::vector<EventId>{1}, "pending raw");
        const auto original = store.raw(1); require(original.value && original.value->integrity && original.value->canonical_row == wire("private-cursor"), "raw provenance");
        require(store.index(1).status == StoreStatus::Ok && store.search({}).events.size() == 1, "publish index");
        inspect_index(f);
        require(append(store, wire("private-cursor"), 200).status == StoreStatus::ExactRetry && store.raw(1).value->received_ms == 100, "retry");
        fs::rename(f.index(), f.index() + "-saved"); require(mkdir(f.index().c_str(), 0700) == 0, "replacement index");
        const auto second = append(store, wire("pending")); require(second.id == 2 && second.durability == Durability::Durable, "raw survives index outage");
        require(store.index(2).durability == Durability::None && store.search({}).status != StoreStatus::Ok && fs::is_empty(f.index()), "index fallback");
        fs::remove(f.index()); fs::rename(f.index() + "-saved", f.index());
        require(store.pending(0, {}, 32).ids == std::vector<EventId>{2}, "restored pending");
        fs::rename(f.raw(), f.raw() + "-saved"); require(mkdir(f.raw().c_str(), 0700) == 0, "replacement raw");
        require(append(store, wire("blocked")).durability == Durability::None && store.search({}).status != StoreStatus::Ok && fs::is_empty(f.raw()), "raw fallback");
        fs::remove(f.raw()); fs::rename(f.raw() + "-saved", f.raw());
        require(chmod(f.raw().c_str(), 0755) == 0 && append(store, wire("blocked")).durability == Durability::None, "unsafe permissions");
        require(chmod(f.raw().c_str(), 0700) == 0, "restore permissions");
        require(symlink("/dev/null", (f.raw() + "/event-3.raw").c_str()) == 0, "symlink fixture");
        require(append(store, wire("blocked")).durability == Durability::None, "symlink accepted");
        fs::remove(f.raw() + "/event-3.raw");
    }
    require(rejected(c, SplitOpenMode::CreateNew), "implicit overwrite");
    {
        SplitEventStore store(c, SplitOpenMode::Existing);
        require(store.pending(0, {}, 32).ids == std::vector<EventId>{2}, "pending restart");
        require(store.index(2).status == StoreStatus::Ok && store.search({}).events.size() == 2, "pending replay");
        SearchQuery q; q.limit = 1; q.descending = true; const auto page = store.search(q);
        require(page.events.size() == 1 && page.events.front().id == 2 && page.more, "page");
        require(append(store, wire("third")).status == StoreStatus::Ok, "third raw");
        q.after = 2; q.revision = page.revision; require(store.search(q).status == StoreStatus::Stale, "stale page");
        require(append(store, wire("fourth")).status == StoreStatus::Ok && append(store, wire("full")).status == StoreStatus::Capacity, "quota");
        fs::remove(f.raw() + "/event-4.raw");
        require(append(store, wire("replacement")).status == StoreStatus::IntegrityFailure, "active suffix deletion");
    }
    { std::fstream file(f.raw() + "/event-1.raw", std::ios::in | std::ios::out | std::ios::binary); file.put('z'); }
    require(rejected(c, SplitOpenMode::Existing), "tampered raw accepted");
    std::cout << "M6.10 explicit placement, raw-first persistence, index outage, restart, quota and integrity: PASS\n";
}
void mount_fixture() {
    // Refuse before changing any mount unless a private namespace is available.
    require(unshare(CLONE_NEWNS) == 0 && mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0, "private mount namespace unavailable");
    Fixture f; const auto backing = f.root + "/backing";
    require(mkdir(backing.c_str(), 0700) == 0, "mount backing directory");
    require(mount(backing.c_str(), f.raw().c_str(), nullptr, MS_BIND, nullptr) == 0, "bind mount");
    try {
        const auto c = f.config(); SplitEventStore store(c, SplitOpenMode::CreateNew);
        require(append(store, wire("mounted")).status == StoreStatus::Ok, "mounted append");
        require(umount2(f.raw().c_str(), MNT_DETACH) == 0, "detach raw mount");
        require(append(store, wire("fallback")).durability == Durability::None && fs::is_empty(f.raw()), "unmount fallback");
        require(mount(backing.c_str(), f.raw().c_str(), nullptr, MS_BIND, nullptr) == 0, "new bind mount");
        require(append(store, wire("replacement")).durability == Durability::None, "new mount identity accepted");
        require(umount2(f.raw().c_str(), MNT_DETACH) == 0, "detach replacement mount");
    } catch (...) { static_cast<void>(umount2(f.raw().c_str(), MNT_DETACH)); throw; }
    std::cout << "M6.10 actual private bind mount detach, replacement and no fallback: PASS\n";
}
void index_integrity() {
    Fixture a; Fixture b; const auto ca = a.config(); const auto cb = b.config();
    { SplitEventStore store(ca, SplitOpenMode::CreateNew); require(append(store, wire("a")).status == StoreStatus::Ok && store.index(1).status == StoreStatus::Ok, "seed a"); }
    { SplitEventStore store(cb, SplitOpenMode::CreateNew); }
    auto wrong = ca; wrong.index = cb.index;
    require(rejected(wrong, SplitOpenMode::Existing), "wrong paired index");
    {
        SplitEventStore store(ca, SplitOpenMode::Existing);
        const auto db_path = a.index() + "/projection.sqlite3";
        sqlite3* db{}; const auto rc = sqlite3_open_v2(db_path.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr);
        const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> guard(db, sqlite3_close);
        require(rc == SQLITE_OK && sqlite3_exec(db, "UPDATE projection SET status_id=1", nullptr, nullptr, nullptr) == SQLITE_OK, "tamper index fixture");
        require(store.search({}).status == StoreStatus::IntegrityFailure && store.raw(1).status == StoreStatus::Ok, "corrupt index disclosure");
    }
    require(rejected(ca, SplitOpenMode::Existing), "corrupt index restart");
    std::cout << "M6.10 paired-store and projection integrity refusal: PASS\n";
}
void two_volumes(const std::string& raw, const std::string& index) {
    const SplitStorageConfig c{inspect_storage_location(raw), inspect_storage_location(index)};
    require(c.raw.device != c.index.device && c.raw.mount_id != c.index.mount_id, "distinct mounted filesystems required");
    { SplitEventStore store(c, SplitOpenMode::CreateNew); require(append(store, wire("two-volumes")).durability == Durability::Durable && store.search({}).events.empty() && store.index(1).durability == Durability::Durable, "two-volume admission"); }
    { SplitEventStore store(c, SplitOpenMode::Existing); require(store.raw(1).value.has_value() && store.search({}).events.size() == 1, "two-volume restart"); }
    std::cout << "M6.10 explicitly approved distinct local filesystems and restart: PASS\n";
}
void audit_projection() {
    Fixture f; const auto c = f.config();
    const auto row = "audit-cursor\t1795000000123456\t42\t" + std::string(32, 'c') + '\t' + std::string(32, 'd') + "\taudit\t1305\t9\n";
    {
        SplitEventStore store(c, SplitOpenMode::CreateNew);
        const auto admission = store.append({std::string(96, 'a'), "audit", row, knetsentry::agent::JournalMode::Audit, 100});
        require(admission.status == StoreStatus::Ok && store.index(admission.id).status == StoreStatus::Ok, "Audit admission and indexing");
    }
    {
        SplitEventStore store(c, SplitOpenMode::Existing);
        SearchQuery q; q.source_unit = "audit";
        const auto page = store.search(q);
        require(page.status == StoreStatus::Ok && page.events.size() == 1 && page.events.front().audit_type == 1305, "Audit projection after split-store restart");
    }
}
void head_recovery() {
    Fixture f; const auto c = f.config(); const auto head = f.raw() + "/head";
    {
        SplitEventStore store(c, SplitOpenMode::CreateNew);
        fs::copy_file(head, f.root + "/old-head");
        require(append(store, wire("recover")).status == StoreStatus::Ok, "head seed");
    }
    // Fixture reconstructs the one-record window between raw publication and head publication.
    fs::copy_file(f.root + "/old-head", head, fs::copy_options::overwrite_existing);
    {
        SplitEventStore store(c, SplitOpenMode::Existing);
        require(append(store, wire("recover")).status == StoreStatus::ExactRetry && store.pending(0, {}, 32).ids == std::vector<EventId>{1}, "head recovery");
    }
    fs::remove(f.raw() + "/event-1.raw");
    require(rejected(c, SplitOpenMode::Existing), "committed suffix loss across restart");
    std::cout << "M6.10 raw head recovery window and committed suffix deletion refusal: PASS\n";
}
void write_failure() {
    Fixture f; const auto c = f.config();
    { SplitEventStore store(c, SplitOpenMode::CreateNew); require(append(store, wire("committed")).status == StoreStatus::Ok, "seed"); }
    const auto pid = fork(); require(pid >= 0, "fork");
    if (pid == 0) {
        try {
            SplitEventStore store(c, SplitOpenMode::Existing);
            struct rlimit limit{}; require(getrlimit(RLIMIT_FSIZE, &limit) == 0, "getrlimit"); limit.rlim_cur = 0;
            require(signal(SIGXFSZ, SIG_IGN) != SIG_ERR && setrlimit(RLIMIT_FSIZE, &limit) == 0, "rlimit");
            const auto result = append(store, wire("failed")); require(result.id == 0 && result.durability == Durability::None, "false durable");
            require(store.index(1).durability == Durability::None, "false index durable");
            _exit(0);
        } catch (...) { _exit(1); }
    }
    int status{}; require(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0, "child failure");
    SplitEventStore store(c, SplitOpenMode::Existing);
    require(store.pending(0, {}, 32).ids == std::vector<EventId>{1} && store.raw(2).status == StoreStatus::NotFound, "write rollback");
    require(store.index(1).status == StoreStatus::Ok && append(store, wire("retry")).id == 2, "retry after failure");
    std::cout << "M6.10 isolated actual file-write failures, no false durability and replay: PASS\n";
}
// Test-only filesystem-magic injection exercises the exact production named
// publication path on the local fixture; it does not qualify an NTFS driver.
void named_publication_contract() {
    Fixture f;
    struct Reset { ~Reset() { emulate_ntfs3 = false; report_exhausted_ntfs3_inodes = false; restrict_available_blocks = false; report_zero_fragment_size = false; } } reset;
    emulate_ntfs3 = true;
    auto c = f.config(); c.head_reserve = true;
    const auto capacity_refused = [&](const char* diagnostic) {
        try { SplitEventStore store(c, SplitOpenMode::CreateNew); }
        catch (const std::runtime_error& error) {
            require(std::string_view(error.what()).find(diagnostic) != std::string_view::npos &&
                fs::is_empty(f.raw()) && fs::is_empty(f.index()), "UX19.1 precise capacity refusal before publication");
            return;
        }
        throw std::runtime_error("UX19.1 expected capacity refusal");
    };
    report_zero_fragment_size = true;
    capacity_refused("unavailable (storage operation)");
    report_zero_fragment_size = false;
    std::cout << "UX19 zero filesystem fragment size refusal before publication: PASS\n";
    report_exhausted_ntfs3_inodes = true;
    capacity_refused("capacity (reported inode capacity)");
    report_exhausted_ntfs3_inodes = false;
    restrict_available_blocks = true;
    capacity_refused("capacity (available byte capacity)");
    restrict_available_blocks = false;
    const auto stage = f.raw() + "/.knetsentry-stage";
    const auto row = wire("ntfs3-first"), second = wire("ntfs3-second");
    {
        SplitEventStore store(c, SplitOpenMode::CreateNew);
        require(append(store, row).durability == Durability::Durable &&
            store.index(1).durability == Durability::Durable, "UX19.1 named publication");
        { std::ofstream orphan(stage); orphan << "uncommitted partial"; }
        require(chmod(stage.c_str(), 0600) == 0, "UX19.1 private stage");
        require(store.search({}).events.size() == 1 && fs::exists(stage), "UX19.1 query does not publish stage");
        writes_until_enospc = 1;
        require(append(store, second).durability == Durability::None && !fs::exists(stage), "UX19.1 prepublication ENOSPC cleanup");
        fail_next_rename = true;
        require(append(store, second).durability == Durability::None && !fail_next_rename &&
            fs::exists(f.raw() + "/head.pending"), "UX19.1 pending head interruption");
    }
    {
        SplitEventStore store(c, SplitOpenMode::Existing);
        require(append(store, second).status == StoreStatus::ExactRetry &&
            store.index(2).durability == Durability::Durable && store.search({}).events.size() == 2,
            "UX19.1 pending recovery and exact retry");
        require(symlink("head", stage.c_str()) == 0, "UX19.1 symlink fixture");
        require(store.search({}).status != StoreStatus::Ok && append(store, row).durability == Durability::None &&
            fs::is_symlink(stage), "UX19.1 stage symlink refusal");
        fs::remove(stage);
        require(link((f.raw() + "/head").c_str(), stage.c_str()) == 0, "UX19.1 hard link fixture");
        require(store.search({}).status != StoreStatus::Ok && append(store, row).durability == Durability::None &&
            fs::exists(stage), "UX19.1 stage hardlink refusal");
        fs::remove(stage);
        require(append(store, row).status == StoreStatus::ExactRetry, "UX19.1 original receipt recovery");
    }
    std::cout << "UX19.1 named staging, interruption, cleanup and alias refusal: PASS\n";
    // Configured rollover must also accept the unspecified inventory through
    // eligible_volume, not only the direct SplitEventStore::space check.
    Fixture first, spare;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "UX19.1 manifest directory");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
    auto policy = StoragePolicy{}; policy.record_limit = 1;
    const auto input = [](std::string_view bytes) {
        return RawInput{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ssh.service", bytes, knetsentry::agent::JournalMode::Authentication, 100};
    };
    const auto one = wire("ntfs3-configured-first"), two = wire("ntfs3-configured-second");
    {
        VolumeEventStore owner(state, raw, index, true, policy, 0, true);
        require(owner.append(input(one)).durability == Durability::Durable &&
            owner.index(1).durability == Durability::Durable, "UX19.1 configured initial commit");
        report_exhausted_ntfs3_inodes = true;
        require(owner.rotate_slots(1, 0) == StoreStatus::Capacity && owner.active().raw_slot == 0,
            "UX19.1 fixed exhausted alternate refusal");
        report_exhausted_ntfs3_inodes = false;
        const auto next = owner.append(input(two));
        require(next.id == StoragePolicy::record_ceiling + 1 && next.durability == Durability::Durable &&
            owner.active().raw_slot == 1 && owner.active().index_slot == 0 &&
            owner.index(next.id).durability == Durability::Durable, "UX19.1 zero-inventory automatic rollover");
    }
    {
        VolumeEventStore owner(state, raw, index, false, policy, 0, true);
        const auto retry = owner.append(input(one));
        require(retry.status == StoreStatus::ExactRetry && retry.id == 1 && retry.durability == Durability::Durable &&
            owner.search({}).events.size() == 2, "UX19.1 zero-inventory restart and receipt preservation");
    }
    std::cout << "UX19.1 NTFS3 unspecified inode inventory, capacity refusal and configured rollover: PASS\n";
}
void volume_generations() {
    Fixture first; Fixture spare; Fixture third;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "manifest directory");
    // Use child-layout paths so an unchanged role can receive a new generation
    // without introducing files into an existing pair's private directory.
    auto c = personal_storage_locations(first.raw(), first.index(), true);
    c.policy.record_limit = 2;
    const auto initial = wire("volume-first");
    const auto input = [](std::string_view row) {
        return RawInput{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
    };
    { SplitEventStore store(c, SplitOpenMode::CreateNew); require(store.append(input(initial)).id == 1, "legacy seed"); }
    std::string manifest;
    EventId second_id{}, third_id{};
    {
        VolumeEventStore store(state, c); manifest = store.manifest_id();
        require(store.rotate({1, 0, spare.raw(), first.index()}) == StoreStatus::IndexPending, "pending rotation refused");
        require(store.index(1).durability == Durability::Durable, "legacy pending index");
        require(store.rotate({1, 0, spare.raw(), first.index()}) == StoreStatus::Ok, "independent raw rotation");
        require(store.active().raw_slot == 1 && store.active().index_slot == 0, "raw active slots");
        const auto retry = store.append(input(initial));
        require(retry.status == StoreStatus::ExactRetry && retry.id == 1 && retry.durability == Durability::Durable, "global retry");
        auto conflict = input(initial); conflict.binding = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        require(store.append(conflict).status == StoreStatus::Conflict, "cross-volume conflict");
        const auto row = wire("volume-second");
        const auto appended = store.append(input(row)); second_id = appended.id;
        require(appended.durability == Durability::Durable && second_id == StoragePolicy::record_ceiling + 1 &&
            store.index(second_id).durability == Durability::Durable, "global second ID");
        SearchQuery page_query; page_query.limit = 1;
        const auto before = store.search(page_query);
        require(before.status == StoreStatus::Ok && before.events.size() == 1 && before.events.front().id == 1 && before.more, "merged page");
        page_query.after = 1; page_query.revision = before.revision;
        require(store.search(page_query).events.front().id == second_id, "merged cursor");
        require(store.rotate({1, 1, spare.raw(), spare.index()}) == StoreStatus::Ok, "independent index rotation");
        require(store.active().raw_slot == 1 && store.active().index_slot == 1 && store.search(page_query).status == StoreStatus::Stale, "index active and stale page");
        const auto row3 = wire("volume-third");
        third_id = store.append(input(row3)).id;
        require(third_id == 2 * StoragePolicy::record_ceiling + 1 && store.index(third_id).durability == Durability::Durable, "third record");
        const auto row4 = wire("volume-fourth");
        const auto fourth = store.append(input(row4));
        require(fourth.id == third_id + 1 && store.index(fourth.id).durability == Durability::Durable, "quota seed");
        const auto row5 = wire("volume-overflow");
        require(store.append_with_overflow(input(initial), {"", spare.raw()}, {first.index(), spare.index()}).status == StoreStatus::ExactRetry, "retry before rollover");
        const auto exhausted = store.append_with_overflow(input(row5), {"", spare.raw()}, {first.index(), spare.index()});
        require(exhausted.status == StoreStatus::Capacity && exhausted.durability == Durability::None && store.active().raw_slot == 1, "no spare capacity");
        require(store.rotate({2, 1, first.root + "/missing", spare.index()}) != StoreStatus::Ok && store.active().raw_slot == 1, "failed target retains primary");
        const auto overflow = store.append_with_overflow(input(row5), {first.raw(), spare.raw(), "", third.raw()}, {first.index(), spare.index()});
        require(overflow.durability == Durability::Durable && overflow.id == 3 * StoragePolicy::record_ceiling + 1 &&
            store.active().raw_slot == 3 && store.active().index_slot == 1, "circular quota overflow skipping empty slot");
        require(store.index(overflow.id).durability == Durability::Durable, "overflow index");
        require(VolumeEventStore::circular_order(2, 4) == std::vector<std::size_t>{3, 0, 1}, "wraparound includes zero");
        const auto row6 = wire("volume-sixth");
        const auto sixth = store.append(input(row6));
        require(sixth.durability == Durability::Durable && store.index(sixth.id).durability == Durability::Durable, "fill last slot");
        const auto row7 = wire("volume-wrap");
        const auto wrap = store.append_with_overflow(input(row7), {first.raw(), spare.raw(), "", third.raw()}, {first.index(), spare.index()});
        require(wrap.id == 4 * StoragePolicy::record_ceiling + 1 && wrap.durability == Durability::Durable &&
            store.active().raw_slot == 0 && store.active().index_slot == 1 && store.index(wrap.id).durability == Durability::Durable, "actual wrap to slot zero");
    }
    {
        VolumeEventStore store(state, c.policy, c.reserve_bytes, true);
        require(store.manifest_id() == manifest && store.active().raw_slot == 0 && store.active().index_slot == 1, "manifest reopen");
        const auto history = store.search({});
        require(history.status == StoreStatus::Ok && history.events.size() == 7 && store.raw(second_id).value.has_value(), "historical query after restart");
        SearchQuery newest; newest.descending = true; newest.limit = 2;
        const auto desc = store.search(newest);
        require(desc.events.size() == 2 && desc.events[0].id > desc.events[1].id && desc.more, "descending merge");
        require(store.append(input(initial)).id == 1, "restart exact retry");
        fs::rename(c.raw.path, c.raw.path + "-missing");
        require(store.search({}).status != StoreStatus::Ok && store.append(input(initial)).durability == Durability::None, "missing old volume refuses partial history and ACK");
    }
    bool refused = false;
    try { VolumeEventStore store(state, c.policy, c.reserve_bytes, true); }
    catch (const std::runtime_error&) { refused = true; }
    require(refused, "missing historical pair restart refused");
    fs::rename(c.raw.path + "-missing", c.raw.path);
    {
        VolumeEventStore store(state, c.policy, c.reserve_bytes, true);
        bool busy = false;
        try { VolumeEventStore second(state, c.policy, c.reserve_bytes, true); }
        catch (const std::runtime_error&) { busy = true; }
        require(busy, "exclusive manifest owner");
        const auto file = state + "/volumes.v1";
        fs::copy_file(file, state + "/volumes.v1.pending");
        require(store.search({}).status != StoreStatus::Ok, "unexpected manifest publication state refuses query");
        fs::remove(state + "/volumes.v1.pending");
        require(store.search({}).events.size() == 7, "unchanged committed history");
    }
    const auto manifest_path = state + "/volumes.v1";
    fs::copy_file(manifest_path, state + "/volumes.v1.pending");
    refused = false;
    try { VolumeEventStore store(state, c.policy, c.reserve_bytes, true); }
    catch (const std::runtime_error&) { refused = true; }
    require(refused, "ambiguous interrupted manifest fails closed at reopen");
    fs::remove(state + "/volumes.v1.pending");
    { std::fstream file(manifest_path, std::ios::in | std::ios::out); require(file.good(), "manifest fixture"); file.put('!'); }
    refused = false;
    try { VolumeEventStore store(state, c.policy, c.reserve_bytes, true); }
    catch (const std::runtime_error&) { refused = true; }
    require(refused, "corrupt manifest refused");
    std::cout << "UX18 native generations, manifest, global retries, queries and quota rollover: PASS\n";
}
// The same configured-volume contract runs on synthetic development storage
// and on the actual mounted NTFS-3G/FAT drivers. Direct parents are explicit.
void configured_direct_volume_contract(const std::string& state, const std::vector<std::string>& raw,
    const std::vector<std::string>& index, bool overlay) {
    const std::vector<std::string> direct{raw.at(0), index.at(0)};
    auto policy = StoragePolicy{}; policy.record_limit = 1;
    const auto second = StoragePolicy::record_ceiling + 1;
    const auto third = 2 * StoragePolicy::record_ceiling + 1;
    VolumeGeneration first;
    {
        VolumeEventStore owner(state, raw, index, true, policy, 0, overlay, overlay ? direct : std::vector<std::string>{}, !overlay);
        first = owner.active();
        require(first.raw_binding.starts_with("d:") && first.index_binding.starts_with("d:"), "direct initial catalog bindings");
        const auto a = append(owner, wire("direct-volume-a"));
        require(a.id == 1 && a.durability == Durability::Durable && owner.index(1).durability == Durability::Durable, "direct volume initial receipt");
        const auto b = append(owner, wire("direct-volume-b"));
        require(b.id == second && b.durability == Durability::Durable && owner.active().raw_slot == 1 && owner.active().index_slot == 0, "direct quota rollover");
        require(owner.rotate_slots(1, 1) == StoreStatus::Ok && owner.active().index_slot == 1 && owner.pending(0, {}, 1).ids.empty(), "direct pending projection relocation to native");
        const auto retry = append(owner, wire("direct-volume-a"));
        require(retry.status == StoreStatus::ExactRetry && retry.id == 1 && retry.durability == Durability::Durable, "direct historical exact retry");
        require(owner.search({}).events.size() == 2, "direct historical search");
        const auto assessment = owner.assess_retention_age(0, 200, {100, 101});
        require(assessment.status == StoreStatus::Ok && assessment.value && assessment.value->pair == first.pair &&
            assessment.value->records == 1 && assessment.value->raw_age_elapsed && !assessment.value->index_age_elapsed,
            "UX20-A direct sealed generation age assessment");
        const auto row = wire("direct-volume-a"); const std::string binding(96, 'a');
        const auto proof = owner.inspect_sealed_receipt({binding, "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 500});
        require(proof.value && proof.value->id == 1 && proof.value->matches, "direct sealed receipt proof");
        require(owner.backfill_sealed_receipts(0) == StoreStatus::Ok, "direct verified backfill");
        require(owner.set_generation_holds(0, 0, true, false) == StoreStatus::Ok, "direct raw hold");
        require(owner.set_protected_reference(0, 0, std::string(64, 'a'), 1) == StoreStatus::Ok, "direct reference");
        require(owner.set_expiration_authority(0, 0, 1, 1, 1, 200, {100, 100, 1}) == StoreStatus::Invalid &&
            owner.set_expiration_authority(0, 0, 1, 1, 2, 200, {100, 100, 1}) == StoreStatus::Ok, "direct independent expiry decision");
        require(owner.prepare_sealed_index(0) == StoreStatus::Ok, "direct independent index migration");
        const auto independent = owner.search_sealed_index(0, {});
        require(independent.value && independent.value->page.events.size() == 1 &&
            independent.value->page.events.front().id == 1, "direct independent index query");
    }
    // Missing active native index: reconstruct onto the direct index parent.
    const auto index_saved = index.at(1) + "-original";
    require(rename(index.at(1).c_str(), index_saved.c_str()) == 0 && mkdir(index.at(1).c_str(), 0700) == 0, "detach active index");
    {
        VolumeEventStore owner(state, raw, index, false, policy, 0, overlay, overlay ? direct : std::vector<std::string>{}, !overlay);
        require(owner.recover_locations() == StoreStatus::Ok && owner.active().index_slot == 0 && owner.active().index_binding.starts_with("d:"), "direct index reconstruction from verified raw");
        require(owner.search({}).events.size() == 2 && owner.pending(0, {}, 1).ids.empty(), "reconstructed projection complete");
        require(fs::is_empty(index.at(1)), "no writes to substitute index parent");
        require(rmdir(index.at(1).c_str()) == 0 && rename(index_saved.c_str(), index.at(1).c_str()) == 0, "restore original index parent");
        require(owner.rotate_slots(0, 1) == StoreStatus::Ok, "manual direct raw and native index handoff");
        const auto c = append(owner, wire("direct-volume-c"));
        require(c.id == third && c.durability == Durability::Durable && owner.index(third).durability == Durability::Durable, "direct mixed active receipt");
        require(owner.search({}).events.size() == 3, "three configured historical receipts");
        // A failed manifest rename may have published the pending manifest.
        fail_manifest_rename = true;
        require(owner.rotate_slots(1, 0) == StoreStatus::IoError && !fail_manifest_rename, "interrupted direct catalog publication");
        require(append(owner, wire("direct-volume-noack")).durability == Durability::None, "uncertain catalog blocks admission");
        require(!owner.assess_retention_age(0, 200, {1, 1}).value, "UX20-A uncertain catalog retention refusal");
    }
    {
        VolumeEventStore owner(state, raw, index, false, policy, 0, overlay, overlay ? direct : std::vector<std::string>{}, !overlay);
        require(owner.recover_locations() == StoreStatus::Ok && owner.active().raw_slot == 1 && owner.active().index_slot == 0, "recover direct catalog extension");
        require(owner.search({}).events.size() == 3 && owner.transition_count() == 5, "direct catalog history after reopen");
        const auto held = owner.assess_retention_age(0, 200, {100, 100, 1});
        require(held.value && held.value->holds == GenerationHoldState{1, true, false} &&
            held.value->current_expiration_roles == 2, "direct hold and decision survive rollover and recovery");
        require(owner.set_generation_holds(0, 1, false, true) == StoreStatus::Ok, "direct independent index hold");
        const auto protected_roles = owner.assess_retention_age(0, 200, {1, 1});
        require(protected_roles.value && protected_roles.value->raw_protected && protected_roles.value->index_protected &&
            protected_roles.value->protection.revision == 1, "direct reference survives handoff and explicit hold release");
    }
    // Detach a historical direct parent and present a private substitute.
    const auto raw_saved = raw.at(0) + "-original";
    require(rename(raw.at(0).c_str(), raw_saved.c_str()) == 0 && mkdir(raw.at(0).c_str(), 0700) == 0, "detach direct raw parent");
    {
        VolumeEventStore owner(state, raw, index, false, policy, 0, overlay, {}, true);
        require(owner.recover_locations() == StoreStatus::Unavailable && owner.search({}).status == StoreStatus::Unavailable, "direct history substitution refusal");
        require(!owner.assess_retention_age(0, 200, {1, 1}).value, "UX20-A direct substitute retention refusal");
        require(owner.backfill_sealed_receipts(0) == StoreStatus::Unavailable, "direct substitute backfill refusal");
        require(owner.set_generation_holds(0, 2, false, false) == StoreStatus::Unavailable, "direct substitute hold release refused");
        require(owner.set_protected_reference(0, 1, std::string(64, 'a'), 0) == StoreStatus::Unavailable, "direct substitute reference release refused");
        require(owner.set_expiration_authority(0, 1, 2, 1, 0, 0, {}) == StoreStatus::Unavailable,
            "direct substitute expiry mutation refused");
        require(append(owner, wire("direct-volume-a")).durability == Durability::None &&
            append(owner, wire("direct-volume-new")).durability == Durability::None && fs::is_empty(raw.at(0)), "no ACK or writes on direct substitute");
        require(rmdir(raw.at(0).c_str()) == 0 && rename(raw_saved.c_str(), raw.at(0).c_str()) == 0, "restore direct raw parent");
        require(owner.recover_locations() == StoreStatus::Ok && owner.search({}).events.size() == 3, "direct history restored");
        const auto independent = owner.search_sealed_index(0, {});
        require(independent.value && independent.value->page.events.size() == 1 &&
            independent.value->page.events.front().id == 1, "direct independent index survives substitution recovery");
        const auto retry = append(owner, wire("direct-volume-a"));
        require(retry.status == StoreStatus::ExactRetry && retry.id == 1 && retry.durability == Durability::Durable, "restored direct original receipt");
    }
    bool refused = false;
    try { VolumeEventStore owner(state, raw, index, false, policy, 0, overlay); }
    catch (const std::runtime_error&) { refused = true; }
    require(refused, "direct catalog cannot downgrade to native mode");
    std::cout << "UX19 configured direct parent and generation authority, rollover, projection recovery and restart: PASS\n";
    std::cout << "UX20-A direct sealed generation retention age and substitution refusal: PASS\n";
    std::cout << "UX20-B.1 direct sealed receipt commitment: PASS\n";
    std::cout << "UX20-B.2 direct generation commitment backfill: PASS\n";
    std::cout << "UX20-B.3.1 direct durable role holds and substitution refusal: PASS\n";
    std::cout << "UX20-B.3.2 direct protected reference continuity: PASS\n";
    std::cout << "UX20-B.3 direct expiration authority and substitution refusal: PASS\n";
    std::cout << "UX20-C direct independent index and restart: PASS\n";
}
// Reuse the configured pair across four successive cohorts. The logical
// clock is fixture-only; the real manager workload uses its real clock.
void sustained_retention_cycles(VolumeEventStore& owner, const std::vector<std::string>& raw,
    const std::vector<std::string>& indexed) {
    const auto allocated = [](const std::string& directory) {
        std::uint64_t total{};
        for (const auto& file : fs::directory_iterator(directory)) {
            struct stat st{};
            require(lstat(file.path().c_str(), &st) == 0 && st.st_blocks >= 0, "retention fixture inventory");
            if (S_ISREG(st.st_mode)) total += static_cast<std::uint64_t>(st.st_blocks) * 512U;
        }
        return total;
    };
    require(owner.rotate({0, 0, raw.front(), indexed.front()}) == StoreStatus::Ok, "sustained fresh active generation");
    constexpr std::size_t cycles = 4;
    const OperationalRetentionPolicy policy{7, 1, 2, 0, 0, 0};
    std::array<EventId, cycles> ids{};
    for (std::size_t n = 0; n < cycles; ++n) {
        const auto row = wire("ux20f-cycle-" + std::to_string(n));
        const auto received = 1000U + n * 3U * retention_day_ms;
        const auto committed = append(owner, row, received);
        require(committed.durability == Durability::Durable && owner.index(committed.id).durability == Durability::Durable,
            "sustained new committed and indexed receipt");
        ids[n] = committed.id;
        const auto generation = owner.active();
        const auto slot = (n + 1) % 2;
        require(owner.rotate({slot, slot, raw.at(slot), indexed.at(slot)}) == StoreStatus::Ok, "sustained sealed cohort");
        const auto ordinal = static_cast<std::size_t>((committed.id - 1) / StoragePolicy::record_ceiling);
        const auto raw_bytes = allocated(generation.raw_path);
        std::size_t cursor = ordinal;
        unsigned authorized{};
        const auto permit = [&] { ++authorized; return true; };
        const auto now = received + retention_day_ms;
        require(owner.set_generation_holds(ordinal, 0, true, false) == StoreStatus::Ok, "sustained hold");
        const auto protected_cycle = owner.maintain_retention(cursor, now, policy, permit);
        require(protected_cycle.status == StoreStatus::Ok && protected_cycle.reclaimed == 0 && authorized == 0 &&
            owner.raw(committed.id).value.has_value(), "sustained held raw preserved");
        require(owner.set_generation_holds(ordinal, 1, false, false) == StoreStatus::Ok, "sustained hold release");
        cursor = ordinal;
        const auto raw_cycle = owner.maintain_retention(cursor, now, policy, permit);
        require(raw_cycle.status == StoreStatus::Ok && raw_cycle.reclaimed == 1 && authorized == 1 &&
            !owner.raw(committed.id).value && allocated(generation.raw_path) < raw_bytes, "sustained raw allocation reclaimed");
        SearchQuery query{};
        const auto retained = owner.search(query);
        require(retained.status == StoreStatus::Ok && std::ranges::any_of(retained.events,
            [&](const auto& event) { return event.id == committed.id; }),
            "sustained retained indexed ID");
        const auto index_bytes = allocated(generation.index_path);
        cursor = ordinal;
        const auto index_cycle = owner.maintain_retention(cursor, now + retention_day_ms, policy, permit);
        require(index_cycle.status == StoreStatus::Ok && index_cycle.reclaimed == 2 && authorized == 2 &&
            allocated(generation.index_path) < index_bytes, "sustained index allocation reclaimed");
        const auto expired = owner.search(query);
        require(expired.status == StoreStatus::Ok && std::ranges::none_of(expired.events,
            [&](const auto& event) { return event.id == committed.id; }), "sustained expired indexed ID absent");
        require(owner.recover_locations() == StoreStatus::Ok, "sustained recovery after expiry");
        for (std::size_t i = 0; i <= n; ++i) {
            const auto earlier = wire("ux20f-cycle-" + std::to_string(i));
            const auto retry = append(owner, earlier, now + retention_day_ms);
            require(retry.status == StoreStatus::ExactRetry && retry.id == ids[i] && retry.durability == Durability::Durable,
                "sustained expired receipt identity");
            auto conflict = earlier;
            conflict.replace(conflict.find("1795000000123456"), 16, "1795000000123457");
            require(append(owner, conflict, now + retention_day_ms).status == StoreStatus::Conflict,
                "sustained expired conflicting content refusal");
        }
    }
    std::cout << "UX20-F four local reuse cycles, allocated evidence reclamation and receipt continuity: PASS\n";
}
void configured_direct_volume_remount(const std::string& state, const std::vector<std::string>& raw,
    const std::vector<std::string>& index, bool detached) {
    auto policy = StoragePolicy{}; policy.record_limit = 1;
    VolumeEventStore owner(state, raw, index, false, policy, 0, false, {}, true);
    if (detached) {
        require(owner.recover_locations() == StoreStatus::Unavailable && owner.search({}).status == StoreStatus::Unavailable &&
            append(owner, wire("direct-volume-a")).durability == Durability::None &&
            append(owner, wire("direct-volume-absent")).durability == Durability::None, "direct actual detached history refusal");
        std::cout << "UX19 configured direct actual media detached refusal: PASS\n";
        return;
    }
    require(owner.recover_locations() == StoreStatus::Ok && owner.search({}).events.size() == 3, "direct actual remount history");
    const auto independent = owner.search_sealed_index(0, {});
    require(independent.value && independent.value->page.events.size() == 1 && independent.value->page.events.front().id == 1,
        "direct actual remount independent index");
    const auto retry = append(owner, wire("direct-volume-a"));
    require(retry.id == 1 && retry.status == StoreStatus::ExactRetry && retry.durability == Durability::Durable, "direct actual remount exact receipt");
    const auto next = append(owner, wire("direct-volume-after-remount"));
    require(next.id == 3 * StoragePolicy::record_ceiling + 1 && next.durability == Durability::Durable &&
        owner.index(next.id).durability == Durability::Durable && owner.search({}).events.size() == 4, "direct actual remount new receipt");
    require(owner.set_protected_reference(0, 1, std::string(64, 'a'), 0) == StoreStatus::Ok &&
        owner.set_generation_holds(0, 2, false, false) == StoreStatus::Ok &&
        owner.set_expiration_authority(0, 1, 3, 2, 3, 200, {100, 100, 1}) == StoreStatus::Ok, "actual direct reclamation authority");
    require(owner.reclaim_generation(0, 2, 1, 200, {100, 100, 1}) == StoreStatus::Ok &&
        owner.search({}).events.size() == 4 && !owner.raw(1).value &&
        append(owner, wire("direct-volume-a")).durability == Durability::Durable, "actual direct raw reclamation");
    require(owner.reclaim_generation(0, 2, 2, 200, {100, 100, 1}) == StoreStatus::Ok &&
        owner.search({}).events.size() == 3, "actual direct index reclamation");
    std::cout << "UX20-D actual direct reclamation: PASS\n";
    std::size_t retention_cursor = 1;
    const auto scheduled = owner.maintain_retention(retention_cursor, retention_day_ms + 100, {2, 1, 2, 0, 0, 0}, [] { return true; });
    require(scheduled.status == StoreStatus::Ok && scheduled.reclaimed == 1 && owner.search({}).events.size() == 3, "actual direct scheduled retention");
    std::cout << "UX20-E actual direct scheduled retention: PASS\n";
    sustained_retention_cycles(owner, raw, index);
    std::cout << "UX19 configured direct actual media remount and receipt continuity: PASS\n";
}
class DirectVolumeFixtureScope final {
public:
    explicit DirectVolumeFixtureScope(const Fixture& fixture)
        : parents_{fixture.raw(), fixture.index()} {
        require(direct_volume_fixture_parents == nullptr, "nested direct volume fixture refused");
        direct_volume_fixture_parents = &parents_;
    }
    ~DirectVolumeFixtureScope() {
        direct_volume_fixture_parents = nullptr;
        fail_manifest_rename = false;
    }
    DirectVolumeFixtureScope(const DirectVolumeFixtureScope&) = delete;
    DirectVolumeFixtureScope& operator=(const DirectVolumeFixtureScope&) = delete;
private:
    const DirectVolumeFixtureParents parents_;
};
void configured_direct_volume_selftest() {
    Fixture first, spare;
    const auto state = first.root + "/volume-control";
    require(mkdir(state.c_str(), 0700) == 0, "configured direct control");
    // Exercise unwinding before the operational regression; no evidence writes.
    struct ScopeProbe final {};
    try {
        const DirectVolumeFixtureScope scope(first);
        const auto* installed = direct_volume_fixture_parents;
        require(installed != nullptr, "direct volume fixture scope installed");
        bool nested_refused = false;
        try { const DirectVolumeFixtureScope nested(spare); }
        catch (const std::runtime_error&) { nested_refused = true; }
        require(nested_refused && direct_volume_fixture_parents == installed,
            "direct volume fixture nested scope preserves original");
        fail_manifest_rename = true;
        throw ScopeProbe{};
    } catch (const ScopeProbe&) {}
    require(direct_volume_fixture_parents == nullptr && !fail_manifest_rename,
        "direct volume fixture exceptional scope reset");
    {
        const DirectVolumeFixtureScope scope(first);
        configured_direct_volume_contract(state, {first.raw(), spare.raw()}, {first.index(), spare.index()}, true);
    }
    require(direct_volume_fixture_parents == nullptr && !fail_manifest_rename,
        "direct volume fixture normal scope reset");
    std::cout << "UX19 configured direct fixture scoped classification lifetime: PASS\n";
}
void live8_network_contract() {
    namespace a = knetsentry::agent;
    Fixture first, spare;
    const auto state = first.root + "/live8-control";
    require(mkdir(state.c_str(), 0700) == 0, "LIVE8 state");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, indexed{first.index(), spare.index()};
    const knetsentry::core::live_lan::Binding binding{"eth0", 7, 0xc0a8010aU, 0xffffff00U};
    const auto packet = std::string("KSNET/1 P 100 7 3232235796 3232235806 17 41001 443 80 3 0\n");
    const auto row = a::encode_network_evidence(1, binding, packet);
    const auto second = a::encode_network_evidence(2, binding, packet, true);
    const auto arp = a::encode_network_evidence(3, binding, "KSNET/1 A 100 7 3232235796 3232235806 2199023255559 0 1 1\n", true);
    const auto discovery = a::encode_network_evidence(4, binding, "KSNET/1 D 100 7 3232235796 443 1\n");
    const auto ipv6 = a::encode_network_evidence(5, binding, "KSNET/1 V 100 7 4244635648 0 0 20 4244635648 0 0 30 17 41007 443 60 3 0\n", true, "fd00::/64");
    const auto vlan = a::encode_network_evidence(6, binding, "KSNET/2 P 100 7 3232235796 3232235806 17 41001 443 80 3 0 33024 42\n", true);
    const auto vlan_metadata = a::parse_network_evidence(vlan);
    require(vlan_metadata && vlan_metadata->packet.vlan == a::live_packet::VlanTag{33024, 42}, "LIVE9 VLAN wire");
    const auto ndp = a::encode_network_evidence(7, binding, "KSNET/1 N 100 7 4244635648 0 0 20 4278321152 0 1 4278190110 4244635648 0 0 30 135 64 2\n", true, "fd00::/64");
    const auto service = a::encode_network_evidence(8, binding, "KSNET/2 E 100 7 4244635648 0 0 10 4244635648 0 0 20 22 1 1\n", false, "fd00::/64");
    const auto neighbor = a::encode_network_evidence(9, binding, "KSNET/1 H 100 7 3232235796 2199023255559\n");
    require(!ndp.empty() && service.starts_with("KSNE/8 ") && neighbor.starts_with("KSNE/5 "), "LIVE9 new typed wire");
    require(ipv6.starts_with("KSNE/7 "), "LIVE9 IPv6 wire");
    require(!row.empty() && !second.empty() && !arp.empty() && arp.starts_with("KSNE/4 ") && discovery.starts_with("KSNE/5 "), "LIVE8 wire");
    const auto push = [&](SplitStoreOwner& owner, std::string_view bytes, std::uint64_t now = 100) {
        return owner.append({std::string(96, 'a'), a::network_source, bytes, a::JournalMode::NetworkObservation, now});
    };
    const auto open = [&](bool create) { return std::make_unique<VolumeEventStore>(state, raw, indexed, create, StoragePolicy{}, 0, true); };
    EventId id{}, second_id{}, arp_id{}, discovery_id{}, ipv6_id{}, vlan_id{}, ndp_id{}, service_id{}, neighbor_id{};
    SearchQuery query; query.source_mode = a::JournalMode::NetworkObservation; query.source_unit = a::network_source;
    {
        auto owner = open(true);
        require(append(*owner, wire("1")).id == 1 && owner->index(1).durability == Durability::Durable, "LIVE8 legacy coexistence");
        const auto result = push(*owner, row); id = result.id;
        require(id > 1 && result.durability == Durability::Durable && owner->index(id).durability == Durability::Durable, "LIVE8 raw/index commit");
        require(push(*owner, row, 101).id == id && push(*owner, row, 101).status == StoreStatus::ExactRetry, "LIVE8 exact retry");
        auto changed = packet; changed.replace(changed.find("41001"), 5, "41002");
        require(push(*owner, a::encode_network_evidence(1, binding, changed)).durability != Durability::Durable, "LIVE8 sequence conflict");
        require(push(*owner, a::encode_network_evidence(1, binding, packet, true)).durability != Durability::Durable,
            "LIVE9 conflicting mirror provenance");
        second_id = push(*owner, second).id;
        require(second_id > id && owner->index(second_id).durability == Durability::Durable, "LIVE8 repeated packet distinct evidence");
        arp_id = push(*owner, arp).id;
        require(arp_id > second_id && owner->index(arp_id).durability == Durability::Durable &&
            push(*owner, a::encode_network_evidence(3, binding, packet, true)).durability != Durability::Durable,
            "LIVE9 ARP durable admission and cross-type receipt conflict");
        discovery_id = push(*owner, discovery).id;
        require(discovery_id > arp_id && owner->index(discovery_id).durability == Durability::Durable &&
            push(*owner, a::encode_network_evidence(4, binding, packet)).durability != Durability::Durable,
            "LIVE9 discovery durable admission and cross-type receipt conflict");
        ipv6_id = push(*owner, ipv6).id;
        require(ipv6_id > discovery_id && owner->index(ipv6_id).durability == Durability::Durable, "LIVE9 IPv6 durable admission");
        vlan_id = push(*owner, vlan).id;
        require(vlan_id > ipv6_id && owner->index(vlan_id).durability == Durability::Durable &&
            push(*owner, a::encode_network_evidence(6, binding, packet, true)).durability != Durability::Durable, "LIVE9 VLAN durable admission and conflict refusal");
        ndp_id = push(*owner, ndp).id;
        service_id = push(*owner, service).id;
        neighbor_id = push(*owner, neighbor).id;
        require(ndp_id > vlan_id && service_id > ndp_id && neighbor_id > service_id &&
            owner->index(ndp_id).durability == Durability::Durable && owner->index(service_id).durability == Durability::Durable &&
            owner->index(neighbor_id).durability == Durability::Durable, "LIVE9 typed evidence admission");
        require(owner->search(query).events.size() == 9, "LIVE8 active search");
        const auto delta = owner->catalog_delta(0);
        require(delta.page.status == StoreStatus::Ok && !delta.pending && delta.expired_indexes == 0 &&
            delta.page.events.size() == 9 && delta.page.events.back().id == neighbor_id, "LIVE10 verified catalog backfill");
        require(owner->rotate_slots(1, 1) == StoreStatus::Ok && owner->backfill_sealed_receipts(0) == StoreStatus::Ok &&
            owner->prepare_sealed_index(0) == StoreStatus::Ok, "LIVE8 sealed index");
        const RetentionAgePolicy ages{100, 100, 1};
        require(owner->set_generation_holds(0, 0, true, false) == StoreStatus::Ok &&
            owner->set_protected_reference(0, 0, std::string(64, 'a'), 1) == StoreStatus::Ok &&
            owner->set_expiration_authority(0, 0, 1, 1, 1, 200, ages) != StoreStatus::Ok &&
            owner->set_generation_holds(0, 1, false, false) == StoreStatus::Ok &&
            owner->set_protected_reference(0, 1, std::string(64, 'a'), 0) == StoreStatus::Ok &&
            owner->set_expiration_authority(0, 0, 2, 2, 1, 200, ages) == StoreStatus::Ok &&
            owner->reclaim_generation(0, 1, 1, 200, ages) == StoreStatus::Ok, "LIVE8 protection and raw expiry");
    }
    {
        auto owner = open(false);
        const auto page = owner->search(query);
        require(page.status == StoreStatus::Ok && page.events.size() == 9 && page.events.front().id == id &&
            page.events.front().network == a::parse_network_evidence(row) && page.events.at(1).id == second_id &&
            page.events.at(1).network == a::parse_network_evidence(second) && page.events.at(2).id == arp_id &&
            page.events.at(2).network == a::parse_network_evidence(arp) && page.events.at(3).id == discovery_id &&
            page.events.at(3).network == a::parse_network_evidence(discovery) && page.events.at(4).id == ipv6_id &&
            page.events.at(4).network == a::parse_network_evidence(ipv6) && page.events.at(5).id == vlan_id && page.events.at(5).network == a::parse_network_evidence(vlan) &&
            page.events.at(6).id == ndp_id && page.events.at(6).network == a::parse_network_evidence(ndp) &&
            page.events.at(7).id == service_id && page.events.at(7).network == a::parse_network_evidence(service) &&
            page.events.at(8).id == neighbor_id && page.events.at(8).network == a::parse_network_evidence(neighbor), "LIVE8 independent historical metadata");
        auto filtered = query; filtered.network = {NetworkKind::Discovery, "fd00::14"};
        const auto services = owner->search(filtered);
        require(services.status == StoreStatus::Ok && services.events.size() == 1 && services.events.front().id == service_id,
            "LIVE10 sealed index exact discovery query");
        filtered.network = {NetworkKind::Traffic, "192.168.1.20"};
        const auto traffic = owner->search(filtered);
        require(traffic.status == StoreStatus::Ok && traffic.events.size() == 3 && traffic.events.front().id == id &&
            traffic.events.back().id == vlan_id, "LIVE10 sealed index packet filter");
        filtered.network = {NetworkKind::Inventory, {}};
        filtered.received_from_ms = 100; filtered.received_through_ms = 100;
        require(owner->search(filtered).events.size() == 5, "LIVE10 retained inventory independent of traffic");
        filtered.received_from_ms = 101; filtered.received_through_ms = 200;
        require(owner->search(filtered).events.empty(), "LIVE10 sealed receiver-time boundary");
        require(!owner->raw(id).value && push(*owner, row, 500).id == id &&
            !owner->raw(arp_id).value && push(*owner, arp, 500).id == arp_id &&
            !owner->raw(discovery_id).value && push(*owner, discovery, 500).id == discovery_id &&
            !owner->raw(vlan_id).value && push(*owner, vlan, 500).id == vlan_id, "LIVE8 expired receipt proof");
        const auto retained_delta = owner->catalog_delta(0);
        require(retained_delta.page.status == StoreStatus::Ok && retained_delta.expired_indexes == 0 &&
            retained_delta.page.events.size() == 9, "LIVE10 catalog reads independently retained indexes");
        const auto new_wire = a::encode_network_evidence(10, binding, packet);
        const auto new_id = push(*owner, new_wire, 300).id;
        require(new_id > neighbor_id && owner->catalog_delta(neighbor_id).page.status == StoreStatus::IndexPending,
            "LIVE10 no high-water advancement across pending publication");
        require(owner->index(new_id).durability == Durability::Durable, "LIVE10 pending catalog publication fixture");
        const auto incremental = owner->catalog_delta(neighbor_id);
        require(incremental.page.status == StoreStatus::Ok && incremental.page.events.size() == 1 &&
            incremental.page.events.front().id == new_id, "LIVE10 catalog continuation across admission revisions");
        const RetentionAgePolicy ages{100, 100, 1};
        require(owner->set_expiration_authority(0, 1, 2, 2, 2, 500, ages) == StoreStatus::Ok &&
            owner->reclaim_generation(0, 2, 2, 500, ages) == StoreStatus::Ok, "LIVE10 index expiry fixture");
        const auto expired = owner->catalog_delta(0);
        require(expired.page.status == StoreStatus::Ok && expired.expired_indexes == 1 &&
            expired.page.events.size() == 1 && expired.page.events.front().id == new_id, "LIVE10 expiry epoch and retained catalog exclusion");
    }
    std::cout << "LIVE8 mixed durable evidence, rollover, raw expiry, independent index and receipt continuity: PASS\n";
    const auto mirror_metadata = a::parse_network_evidence(second);
    const auto ordinary_metadata = a::parse_network_evidence(row);
    require(mirror_metadata && mirror_metadata->addressless && ordinary_metadata && !ordinary_metadata->addressless,
        "LIVE9 mirror provenance round trip");
    std::cout << "LIVE9 durable addressless provenance and conflicting receipt refusal: PASS\n";
    std::cout << "LIVE9 ARP durable typed evidence and independent index recovery: PASS\n";
    std::cout << "LIVE9 discovery durable evidence and independent index recovery: PASS\n";
    std::cout << "LIVE9 IPv6 durable evidence and independent index recovery: PASS\n";
    std::cout << "LIVE9 VLAN durable evidence and independent index recovery: PASS\n";
    std::cout << "LIVE9 NDP, IPv6 service and neighbor durable evidence recovery: PASS\n";
    std::cout << "LIVE10 sealed index exact address and discovery filtering: PASS\n";
    std::cout << "LIVE10 retained inventory and receiver-time filter: PASS\n";
    std::cout << "LIVE10 verified catalog delta, pending barrier and index expiry: PASS\n";
}
void reclamation_contract(bool direct) {
    Fixture first, spare;
    const auto state = first.root + "/reclamation-control";
    require(mkdir(state.c_str(), 0700) == 0, "reclamation state");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, indexed{first.index(), spare.index()};
    std::unique_ptr<DirectVolumeFixtureScope> scope;
    if (direct) scope = std::make_unique<DirectVolumeFixtureScope>(first);
    const auto open = [&](bool create) {
        return std::make_unique<VolumeEventStore>(state, raw, indexed, create, StoragePolicy{}, 0, true,
            direct ? std::vector<std::string>{raw.front(), indexed.front()} : std::vector<std::string>{});
    };
    const auto a = wire("reclaim-a"), b = wire("reclaim-b");
    const RetentionAgePolicy ages{100, 100, 1};
    const unsigned role = direct ? 2U : 1U, other = 3U ^ role;
    VolumeGeneration original;
    {
        auto owner = open(true); original = owner->active();
        require(append(*owner, a).id == 1 && append(*owner, b).id == 2 &&
            owner->index(1).durability == Durability::Durable && owner->index(2).durability == Durability::Durable, "reclaim seed");
        require(owner->reclaim_generation(0, 0, role, 200, ages) != StoreStatus::Ok, "active reclaim refused");
        require(owner->rotate_slots(1, 1) == StoreStatus::Ok && owner->backfill_sealed_receipts(0) == StoreStatus::Ok &&
            owner->prepare_sealed_index(0) == StoreStatus::Ok && owner->set_expiration_authority(0, 0, 0, 0, 3, 200, ages) == StoreStatus::Ok, "reclaim authority");
        require(owner->reclaim_generation(0, 0, role, 200, ages) != StoreStatus::Ok &&
            owner->reclaim_generation(0, 1, role, 200, {100, 100, 2}) != StoreStatus::Ok &&
            owner->reclaim_generation(0, 1, role, 199, ages) != StoreStatus::Ok, "stale reclaim refused");
        require(owner->set_generation_holds(0, 0, true, true) == StoreStatus::Ok &&
            owner->reclaim_generation(0, 1, role, 200, ages) != StoreStatus::Ok &&
            owner->set_generation_holds(0, 1, false, false) == StoreStatus::Ok &&
            owner->reclaim_generation(0, 1, role, 200, ages) != StoreStatus::Ok &&
            owner->set_expiration_authority(0, 1, 2, 0, 3, 200, ages) == StoreStatus::Ok, "protection change invalidates reclaim");
        if (direct) {
            // Target the sealed direct index generation, not unrelated native
            // directory reads while validating its authority and receipts.
            struct stat st{};
            require(stat(original.index_path.c_str(), &st) == 0, "direct inventory directory identity");
            const auto inventory = [&] {
                std::vector<std::string> names;
                for (const auto& file : fs::directory_iterator(original.index_path))
                    names.push_back(file.path().filename().string());
                std::ranges::sort(names);
                return names;
            };
            const auto before = inventory();
            const auto invalid_before = invalid_directory_stream_calls;
            fail_direct_inventory_open = DirectoryIdentity{st.st_dev, st.st_ino};
            const auto status = owner->reclaim_generation(0, 2, role, 200, ages);
            require(!fail_direct_inventory_open && status == StoreStatus::Unavailable &&
                invalid_directory_stream_calls == invalid_before && inventory() == before,
                "direct inventory open failure must refuse reclamation without invalid stream or deletion");
            const auto unchanged = owner->assess_retention_age(0, 200, ages);
            require(unchanged.value && unchanged.value->reclamation.pending == 0 &&
                unchanged.value->reclamation.expired == 0 && owner->search({}).events.size() == 2,
                "direct inventory failure preserves authority and historical evidence");
            std::cout << "LIVE8 direct reclamation inventory descriptor refusal: PASS\n";
        }
        fail_manifest_rename = true;
        require(owner->reclaim_generation(0, 2, role, 200, ages) != StoreStatus::Ok && !fail_manifest_rename, "intent publication interrupted");
    }
    {
        auto owner = open(false);
        const auto foreign = (direct ? original.index_path : original.raw_path) + "/unrelated-file";
        { std::ofstream file(foreign); file << "not evidence"; }
        require(chmod(foreign.c_str(), 0600) == 0, "foreign file mode");
        require(owner->recover_locations() != StoreStatus::Ok && fs::exists(foreign), "unlisted file refusal without deletion");
        require(unlink(foreign.c_str()) == 0, "restore exact inventory");
        reclamation_unlinks_until_failure = 2;
        const auto interrupted = owner->recover_locations();
        require(interrupted != StoreStatus::Ok && reclamation_unlinks_until_failure == 0, "partial unlink interruption");
        require(owner->search({}).status != StoreStatus::Ok && append(*owner, a).durability != Durability::Durable, "pending blocks normal operation");
    }
    {
        auto owner = open(false);
        require(owner->recover_locations() == StoreStatus::Ok, "resume reclamation");
        const auto age = owner->assess_retention_age(0, 200, ages);
        require(age.value && age.value->reclamation.expired == role && age.value->reclamation.pending == 0, "completed expiry state");
        require(owner->search({}).status == StoreStatus::Ok && owner->search({}).events.size() == (direct ? 0U : 2U), "retained search");
        require(static_cast<bool>(owner->raw(1).value) == direct, "retained raw availability");
        const auto retry = append(*owner, a, 500);
        require(retry.id == 1 && retry.status == StoreStatus::ExactRetry && retry.durability == Durability::Durable, "expired exact retry");
        auto changed = a; changed.replace(changed.find("1795000000123456"), 16, "1795000000123457");
        require(append(*owner, changed).durability != Durability::Durable, "expired conflict");
    }
    if (!direct) {
        // The raw role has durably expired, so the retained snapshot is the
        // independent source of indexed classifications. Rehash the malformed
        // synthetic snapshot and catalog to exercise parsing, not just digest
        // mismatch refusal. This is not a test of control-store authentication.
        const auto manifest = state + "/volumes.v1", history = state + "/transition-history/";
        const auto snapshot = original.index_path + "/retention-index.v1";
        const auto read = [](const std::string& path) {
            std::ifstream file(path, std::ios::binary); require(file.good(), "retired enum fixture read");
            std::ostringstream out; out << file.rdbuf(); return out.str();
        };
        const auto write = [](const std::string& path, const std::string& bytes) {
            std::ofstream file(path, std::ios::binary | std::ios::trunc); file << bytes;
            require(file.good(), "retired enum fixture write"); file.close();
            require(chmod(path.c_str(), 0600) == 0, "retired enum fixture mode");
        };
        const auto lines = [](const std::string& bytes) {
            std::vector<std::string> out; std::istringstream file(bytes);
            for (std::string line; std::getline(file, line);) out.push_back(line);
            return out;
        };
        const auto join = [](const std::vector<std::string>& rows) {
            std::string out; for (const auto& row : rows) out += row + '\n'; return out;
        };
        const auto checksum = [](const std::string& body) {
            std::array<unsigned char, 32> sha{}; std::size_t length{};
            require(EVP_Q_digest(nullptr, "SHA256", nullptr, body.data(), body.size(), sha.data(), &length) == 1 &&
                length == sha.size(), "retired enum fixture checksum");
            std::string hex; constexpr std::string_view digits = "0123456789abcdef";
            for (const auto byte : sha) { hex += digits[byte >> 4U]; hex += digits[byte & 15U]; }
            return hex;
        };
        const auto good_manifest = read(manifest), good_snapshot = read(snapshot);
        const auto original_manifest = lines(good_manifest);
        const auto original_catalog = lines(read(history + original_manifest.at(6)));
        const auto original_generation = lines(read(history + original_catalog.at(3)));
        require(original_generation.front() == "KNETSENTRY-GENERATION-9", "retired enum V9 fixture");
        const auto name = std::ranges::find(original_generation, "retention-index.v1");
        require(name != original_generation.end(), "retired enum snapshot reference");
        const auto ref = static_cast<std::size_t>(name - original_generation.begin());
        // All seven domain-specific invalid values were within the former
        // shared <= 3002 check. Unsupported JournalMode is also not evidence.
        constexpr std::array<unsigned, 7> invalid{1, 3, 3, 5, 1, 7, 3};
        for (std::size_t n = 0; n < invalid.size(); ++n) {
            auto rows = lines(good_snapshot); rows.at(8 + n) = std::to_string(invalid[n]);
            const auto forged = join(rows); write(snapshot, forged);
            auto generation = original_generation;
            generation.at(ref + 1) = checksum(forged); generation.at(ref + 2) = std::to_string(forged.size());
            const auto generation_bytes = join(generation);
            auto catalog = original_catalog; catalog.at(3) = checksum(generation_bytes);
            write(history + catalog.at(3), generation_bytes);
            const auto catalog_bytes = join(catalog);
            auto candidate = original_manifest; candidate.at(6) = checksum(catalog_bytes);
            write(history + candidate.at(6), catalog_bytes);
            candidate.erase(candidate.begin()); const auto body = join(candidate);
            const auto forged_manifest = checksum(body) + '\n' + body;
            write(manifest, forged_manifest);
            bool refused = false;
            try {
                auto owner = open(false);
                refused = owner->search({}).status != StoreStatus::Ok &&
                    owner->recover_locations() != StoreStatus::Ok && append(*owner, a).durability != Durability::Durable;
            } catch (const std::runtime_error&) { refused = true; }
            require(refused && read(manifest) == forged_manifest, "retired malformed enum refuses read, recovery and ACK");
            write(snapshot, good_snapshot); write(manifest, good_manifest);
        }
        {
            auto owner = open(false);
            require(owner->recover_locations() == StoreStatus::Ok && owner->search({}).events.size() == 2 &&
                append(*owner, a).durability == Durability::Durable, "restored retained snapshot and receipt");
        }
        std::cout << "UX20-D retained index enum domain refusal: PASS\n";
    }
    {
        auto owner = open(false);
        require(owner->recover_locations() == StoreStatus::Ok, "verified first-role expiry before second");
        manifest_renames_until_failure = 2;
        require(owner->reclaim_generation(0, 2, other, 200, ages) != StoreStatus::Ok && manifest_renames_until_failure == 0,
            "second role completion interrupted");
    }
    {
        auto owner = open(false);
        require(owner->recover_locations() == StoreStatus::Ok && owner->search({}).status == StoreStatus::Ok &&
            owner->search({}).events.empty() && !owner->raw(1).value, "both roles expired restart");
        const auto retry = append(*owner, a);
        require(retry.id == 1 && retry.durability == Durability::Durable, "both expired receipt continuity");
        const auto next = append(*owner, wire("reclaim-new"));
        require(next.durability == Durability::Durable && owner->index(next.id).durability == Durability::Durable &&
            owner->search({}).events.size() == 1, "new admission after reclaim");
    }
    std::cout << (direct ? "UX20-D direct reclamation and restart: PASS\n" : "UX20-D native reclamation and restart: PASS\n");
}
void operational_retention_contract(bool direct) {
    Fixture first, spare;
    const auto state = first.root + "/retention-control";
    require(mkdir(state.c_str(), 0700) == 0, "operational retention state");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, indexed{first.index(), spare.index()};
    std::unique_ptr<DirectVolumeFixtureScope> scope;
    if (direct) scope = std::make_unique<DirectVolumeFixtureScope>(first);
    const auto open = [&](bool create) {
        return std::make_unique<VolumeEventStore>(state, raw, indexed, create, StoragePolicy{}, 0, true,
            direct ? std::vector<std::string>{raw.front(), indexed.front()} : std::vector<std::string>{});
    };
    const auto row = wire("scheduled-retention");
    const auto now = retention_day_ms + 100;
    const OperationalRetentionPolicy policy{1, 1, 2, 0, 0, 0};
    require(decode_retention_policy(encode_retention_policy(policy)) == policy &&
        !decode_retention_policy("0:1:0:0:0:0") && !decode_retention_policy("1:01:0:0:0:0") &&
        !decode_retention_policy("1:1:0:2:0:10") && !decode_retention_policy("1:0:0:1:0:0"), "retention policy domain");
    std::size_t cursor{}; unsigned authorized{};
    std::string original_raw;
    const auto permit = [&] { ++authorized; return true; };
    {
        auto owner = open(true);
        require(append(*owner, row).id == 1 && owner->index(1).durability == Durability::Durable, "retention seed");
        require(owner->maintain_retention(cursor, now, {}, permit).status == StoreStatus::Ok && authorized == 0, "disabled retention");
        require(owner->maintain_retention(cursor, now - 1, policy, permit).status == StoreStatus::Ok && authorized == 0, "young active preserved");
        require(owner->maintain_retention(cursor, now, policy, [] { return false; }).status == StoreStatus::IoError && owner->raw(1).value.has_value(), "audit refusal prevents rotation");
        original_raw = owner->active().raw_path;
        const auto sealed = owner->maintain_retention(cursor, now, policy, permit);
        require(sealed.status == StoreStatus::Ok && sealed.rotated && authorized == 1, "seal aged active generation");
        require(owner->set_generation_holds(0, 0, true, false) == StoreStatus::Ok &&
            owner->set_protected_reference(0, 0, std::string(64, 'a'), 1) == StoreStatus::Ok, "scheduled protection");
        cursor = 0;
        require(owner->maintain_retention(cursor, now, policy, permit).reclaimed == 0 && owner->raw(1).value.has_value() && authorized == 1, "hold and reference respected");
        require(owner->set_generation_holds(0, 1, false, false) == StoreStatus::Ok, "release explicit hold");
        cursor = 0;
        require(owner->maintain_retention(cursor, now, policy, permit).reclaimed == 0 && owner->raw(1).value.has_value(), "independent reference respected");
        require(owner->set_protected_reference(0, 1, std::string(64, 'a'), 0) == StoreStatus::Ok, "release reference");
        cursor = 0;
        require(owner->maintain_retention(cursor, now, policy, [] { return false; }).status == StoreStatus::IoError && owner->raw(1).value.has_value(), "audit gate protects evidence");
        cursor = 0;
        const auto expired = owner->maintain_retention(cursor, now, policy, permit);
        require(expired.status == StoreStatus::Ok && expired.reclaimed == 1 && !owner->raw(1).value && owner->search({}).events.size() == 1, "scheduled raw-only expiry");
        require(append(*owner, row).id == 1 && append(*owner, row).durability == Durability::Durable, "scheduled exact retry");
    }
    {
        auto owner = open(false); cursor = 0;
        const auto remaining = owner->maintain_retention(cursor, now + retention_day_ms, policy, permit);
        require(remaining.status == StoreStatus::Ok && remaining.reclaimed == 2 && owner->search({}).events.empty(), "scheduled index expiry after restart");
        require(append(*owner, row).id == 1 && append(*owner, row).durability == Durability::Durable, "expired exact retry");
        const auto unexpected = original_raw + "/unexpected-ux20f";
        { std::ofstream stream(unexpected); stream << "unexpected"; }
        require(chmod(unexpected.c_str(), 0600) == 0, "expired slot negative fixture");
        require(owner->rotate({0, 0, raw.front(), indexed.front()}) != StoreStatus::Ok &&
            fs::exists(unexpected), "expired slot refuses unexpected object without deleting it");
        require(fs::remove(unexpected), "remove negative fixture object");
        sustained_retention_cycles(*owner, raw, indexed);
    }
    std::cout << (direct ? "UX20-E direct scheduled retention and protection: PASS\n" : "UX20-E native scheduled retention and protection: PASS\n");
}
void operational_pressure_contract() {
    Fixture first, spare;
    const auto state = first.root + "/pressure-control";
    require(mkdir(state.c_str(), 0700) == 0, "pressure state");
    VolumeEventStore owner(state, {first.raw(), spare.raw()}, {first.index(), spare.index()}, true, StoragePolicy{}, 0, true);
    const auto row = wire("pressure-retention");
    require(append(owner, row).id == 1 && owner.index(1).durability == Durability::Durable, "pressure seed");
    const auto generation = owner.active();
    const auto identity = [](const std::string& path) {
        struct stat st{};
        require(stat(path.c_str(), &st) == 0, "pressure fixture identity");
        return DirectoryIdentity{st.st_dev, st.st_ino};
    };
    require(owner.rotate({1, 1, spare.raw(), spare.index()}) == StoreStatus::Ok, "pressure seal");
    struct ResetPressure { ~ResetPressure() { pressure_fixture_directories = {}; pressure_fixture_percent = {1, 80}; } } reset;
    pressure_fixture_directories = {identity(generation.raw_path), identity(generation.index_path)};
    const OperationalRetentionPolicy policy{1, 3, 3, 1, 1, 10};
    std::size_t cursor{};
    unsigned authorized{};
    const auto permit = [&] { ++authorized; return true; };
    const auto now = retention_day_ms + 100;
    require(owner.maintain_retention(cursor, now - 1, policy, permit).status == StoreStatus::Ok && authorized == 0, "pressure floor respected");
    cursor = 0;
    const auto raw = owner.maintain_retention(cursor, now, policy, permit);
    require(raw.status == StoreStatus::Ok && raw.reclaimed == 1 && !owner.raw(1).value && owner.search({}).events.size() == 1, "pressure is role-local");
    cursor = 0;
    require(owner.maintain_retention(cursor, now, policy, permit).reclaimed == 0 && authorized == 1, "healthy index retained");
    pressure_fixture_percent[1] = 1;
    cursor = 0;
    const auto index = owner.maintain_retention(cursor, now, policy, permit);
    require(index.status == StoreStatus::Ok && index.reclaimed == 2 && owner.search({}).events.empty() && append(owner, row).id == 1, "index pressure expiry and receipt");
    std::cout << "UX20-E role-local pressure floor and independent expiry: PASS\n";
}
void retention_age_contract() {
    Fixture first, spare;
    const auto state = first.root + "/retention-control";
    require(mkdir(state.c_str(), 0700) == 0, "retention state");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
    const auto a = wire("retention-later"), b = wire("retention-earlier");
    VolumeGeneration original;
    std::string manifest_id;
    {
        VolumeEventStore owner(state, raw, index, true, {}, 0, true);
        original = owner.active(); manifest_id = owner.manifest_id();
        require(owner.assess_retention_age(0, 300, {100, 200}).status == StoreStatus::Invalid,
            "retention active refused");
        require(append(owner, a, 200).id == 1 && append(owner, b, 100).id == 2 &&
            owner.index(1).durability == Durability::Durable && owner.index(2).durability == Durability::Durable,
            "retention nonmonotonic receiver timestamps");
        require(owner.rotate_slots(1, 1) == StoreStatus::Ok, "retention seal publication");
        require(owner.rotate_slots(0, 0) == StoreStatus::Ok, "retention empty generation seal");
        const auto empty = owner.assess_retention_age(1, 300, {1, 1});
        require(empty.status == StoreStatus::Ok && empty.value && empty.value->records == 0 &&
            !empty.value->raw_age_elapsed && !empty.value->index_age_elapsed, "retention empty not elapsed");
        const auto result = owner.assess_retention_age(0, 300, {100, 101});
        require(result.status == StoreStatus::Ok && result.value && result.value->ordinal == 0 &&
            result.value->manifest == manifest_id && result.value->pair == original.pair &&
            result.value->seal.size() == 64 && result.value->records == 2 &&
            result.value->oldest_received_ms == 100 && result.value->newest_received_ms == 200 &&
            result.value->raw_age_elapsed && !result.value->index_age_elapsed, "retention independent age boundary");
        const auto disabled = owner.assess_retention_age(0, 300, {0, 100});
        require(disabled.value && !disabled.value->raw_age_elapsed && disabled.value->index_age_elapsed,
            "retention zero disables role");
        const auto too_young = owner.assess_retention_age(0, 200, {300, 300});
        require(too_young.value && !too_young.value->raw_age_elapsed && !too_young.value->index_age_elapsed,
            "retention age subtraction safe");
        require(!owner.assess_retention_age(0, 199, {1, 1}).value &&
            !owner.assess_retention_age(0, 0, {1, 1}).value &&
            owner.assess_retention_age(3, 300, {1, 1}).status == StoreStatus::NotFound &&
            !owner.assess_retention_age(2, 300, {1, 1}).value, "retention invalid clock and ordinals");
        require(owner.search({}).events.size() == 2 && owner.raw(1).value &&
            append(owner, a, 200).status == StoreStatus::ExactRetry, "retention no evidence or receipt changes");
        const std::string binding(96, 'a');
        const RawInput retry_input{binding, "ssh.service", a, knetsentry::agent::JournalMode::Authentication, 999};
        const auto proof = owner.inspect_sealed_receipt(retry_input);
        require(proof.value && proof.value->id == 1 && proof.value->matches, "receipt proof ignores retry receiver time");
        const std::string changed = std::string(32, 'a') + std::string(64, 'b');
        auto conflict = retry_input; conflict.binding = changed;
        const auto mismatch = owner.inspect_sealed_receipt(conflict);
        require(mismatch.value && mismatch.value->id == 1 && !mismatch.value->matches, "same endpoint/cursor changed binding conflicts");
        auto altered = a; altered.replace(altered.find("1795000000123456"), 16, "1795000000123457");
        conflict = retry_input; conflict.canonical_row = altered;
        const auto content = owner.inspect_sealed_receipt(conflict);
        require(content.value && !content.value->matches, "changed valid canonical row conflicts");
        auto invalid = retry_input; invalid.received_ms = 0;
        require(owner.inspect_sealed_receipt(invalid).status == StoreStatus::Invalid, "invalid receiver time refused");
        const auto file = original.raw_path + "/event-1.raw", saved = first.root + "/saved-raw";
        require(rename(file.c_str(), saved.c_str()) == 0, "retention remove verified record");
        require(!owner.assess_retention_age(0, 300, {1, 1}).value && !fs::exists(file),
            "retention missing raw refused without repair");
        require(owner.backfill_sealed_receipts(0) == StoreStatus::Unavailable && !fs::exists(file),
            "missing raw backfill refused without repair");
        const auto detached_proof = owner.inspect_sealed_receipt(retry_input);
        require(detached_proof.value && detached_proof.value->id == 1 && detached_proof.value->matches && !fs::exists(file),
            "historical comparison independent of raw bytes, not admission");
        require(rename(saved.c_str(), file.c_str()) == 0, "retention restore verified record");
        require(owner.assess_retention_age(0, 300, {1, 1}).value.has_value(), "retention restored evidence");
        require(owner.set_generation_holds(2, 0, true, true) == StoreStatus::Invalid, "active hold refused");
        require(owner.set_generation_holds(0, 0, true, false) == StoreStatus::Ok, "hold before backfill");
        require(owner.set_generation_holds(0, 0, false, false) == StoreStatus::Stale, "stale hold release refused");
        require(owner.set_expiration_authority(0, 0, 1, 0, 2, 300, {1, 1, 1}) == StoreStatus::Invalid, "expiry needs verified backfill");
        require(owner.backfill_sealed_receipts(0) == StoreStatus::Ok && owner.backfill_sealed_receipts(1) == StoreStatus::Ok,
            "multi-record and empty generation commitment backfill");
        require(owner.inspect_sealed_receipt(retry_input).value && owner.inspect_sealed_receipt(retry_input).value->matches,
            "backfilled multi-record comparison");
        require(rename(file.c_str(), saved.c_str()) == 0, "detach backfilled raw");
        require(owner.inspect_sealed_receipt(retry_input).value && owner.inspect_sealed_receipt(retry_input).value->matches &&
            !owner.assess_retention_age(0, 300, {1, 1}).value, "backfilled comparison is not expiry authority");
        require(rename(saved.c_str(), file.c_str()) == 0, "restore backfilled raw");
        require(owner.set_handoff(VolumeHandoff{1, 1}) == StoreStatus::Ok &&
            !owner.assess_retention_age(0, 300, {1, 1}).value, "retention queued handoff refused");
        require(!owner.inspect_sealed_receipt(retry_input).value, "receipt proof queued handoff refusal");
        require(owner.set_generation_holds(0, 1, false, false) == StoreStatus::Unavailable, "queued handoff hold release refused");
        require(owner.set_handoff(std::nullopt) == StoreStatus::Ok, "retention clear handoff");
        const auto held = owner.assess_retention_age(0, 300, {1, 1});
        require(held.value && held.value->holds == GenerationHoldState{1, true, false} &&
            held.value->raw_age_elapsed && held.value->index_age_elapsed, "hold survives backfill; age remains observation");
        require(owner.set_generation_holds(0, 1, true, false) == StoreStatus::Ok, "idempotent hold");
        fail_manifest_rename = true;
        require(owner.set_generation_holds(0, 1, true, true) == StoreStatus::IoError && !fail_manifest_rename &&
            !owner.assess_retention_age(0, 300, {1, 1}).value && owner.set_generation_holds(0, 1, false, false) == StoreStatus::Unavailable,
            "uncertain hold publication blocks further assessment and hold changes");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        const auto result = owner.assess_retention_age(0, 300, {100, 100});
        require(result.value && result.value->manifest == manifest_id && result.value->pair == original.pair &&
            result.value->raw_age_elapsed && result.value->index_age_elapsed && owner.search({}).events.size() == 2,
            "retention assessment survives restart without changing history");
        const std::string binding(96, 'a');
        const auto proof = owner.inspect_sealed_receipt({binding, "ssh.service", a, knetsentry::agent::JournalMode::Authentication, 1000});
        require(proof.value && proof.value->id == 1 && proof.value->matches, "committed proof survives restart");
        require(result.value->holds == GenerationHoldState{2, true, true}, "interrupted hold recovery");
        require(owner.set_generation_holds(0, 1, false, false) == StoreStatus::Stale &&
            owner.set_generation_holds(0, 2, false, true) == StoreStatus::Ok &&
            owner.set_generation_holds(0, 3, false, false) == StoreStatus::Ok, "explicit independent releases");
        require(owner.set_generation_holds(0, 4, false, false) == StoreStatus::Ok &&
            owner.assess_retention_age(0, 300, {1, 1}).value->holds == GenerationHoldState{4, false, false}, "released hold revision retained");
        require(owner.set_generation_holds(0, 0, true, true) == StoreStatus::Stale && owner.raw(1).value &&
            owner.search({}).events.size() == 2 && append(owner, a).status == StoreStatus::ExactRetry, "release does not expire evidence or receipts");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        const auto released = owner.assess_retention_age(0, 300, {1, 1});
        require(released.value && released.value->holds == GenerationHoldState{4, false, false}, "released hold survives restart");
        const std::string ref_a(64, 'a'), ref_b(64, 'b');
        require(owner.set_protected_reference(2, 0, ref_a, 1) == StoreStatus::Invalid &&
            owner.set_protected_reference(0, 0, "invalid", 1) == StoreStatus::Invalid &&
            owner.set_protected_reference(0, 0, ref_a, 4) == StoreStatus::Invalid, "invalid reference refusal");
        require(owner.set_protected_reference(0, 0, ref_a, 3) == StoreStatus::Ok &&
            owner.set_protected_reference(0, 1, ref_b, 1) == StoreStatus::Ok &&
            owner.set_protected_reference(0, 1, ref_a, 0) == StoreStatus::Stale, "independent references and stale release");
        require(owner.set_protected_reference(0, 2, ref_a, 0) == StoreStatus::Ok, "release one reference");
        const auto protected_roles = owner.assess_retention_age(0, 300, {1, 1});
        require(protected_roles.value && protected_roles.value->raw_protected && !protected_roles.value->index_protected &&
            protected_roles.value->protection.references.size() == 1 &&
            protected_roles.value->protection.references.front().id == ref_b &&
            protected_roles.value->protection.references.front().roles == 1, "other reference still protects raw");
        require(owner.set_protected_reference(0, 3, ref_b, 1) == StoreStatus::Ok, "reference no-op");
        fail_manifest_rename = true;
        require(owner.set_protected_reference(0, 3, ref_b, 0) == StoreStatus::IoError && !fail_manifest_rename,
            "interrupted final reference release");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        const auto released = owner.assess_retention_age(0, 300, {1, 1});
        require(released.value && released.value->protection.revision == 4 && released.value->protection.references.empty() &&
            !released.value->raw_protected && !released.value->index_protected && owner.raw(1).value && owner.search({}).events.size() == 2,
            "reference release recovery preserves evidence and revision");
        require(owner.set_expiration_authority(0, 0, 4, 3, 1, 300, {100, 200, 1}) == StoreStatus::Stale &&
            owner.set_expiration_authority(0, 0, 4, 4, 2, 300, {100, 200, 1}) == StoreStatus::Invalid &&
            owner.set_expiration_authority(0, 0, 4, 4, 1, 199, {1, 1, 1}) == StoreStatus::Invalid &&
            owner.set_expiration_authority(1, 0, 0, 0, 1, 300, {1, 1, 1}) == StoreStatus::Invalid &&
            owner.set_expiration_authority(2, 0, 0, 0, 1, 300, {1, 1, 1}) == StoreStatus::Invalid,
            "expiry stale, young, future, empty and active refusal");
        fail_manifest_rename = true;
        require(owner.set_expiration_authority(0, 0, 4, 4, 1, 300, {100, 200, 1}) == StoreStatus::IoError && !fail_manifest_rename,
            "interrupted expiry authorization");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        const auto authorized = owner.assess_retention_age(0, 300, {100, 200, 1});
        require(authorized.value && authorized.value->expiration.revision == 1 && authorized.value->current_expiration_roles == 1 &&
            owner.raw(1).value && owner.search({}).events.size() == 2, "recovered expiry decision never deletes evidence");
        const auto changed_policy = owner.assess_retention_age(0, 300, {101, 200, 1});
        const auto changed_epoch = owner.assess_retention_age(0, 300, {100, 200, 2});
        const auto regressed_time = owner.assess_retention_age(0, 299, {100, 200, 1});
        require(changed_policy.value && changed_policy.value->current_expiration_roles == 0 &&
            changed_epoch.value && changed_epoch.value->current_expiration_roles == 0 &&
            regressed_time.value && regressed_time.value->current_expiration_roles == 0, "policy or clock change refuses decision");
        require(owner.set_generation_holds(0, 4, true, false) == StoreStatus::Ok &&
            owner.set_expiration_authority(0, 1, 5, 4, 1, 300, {100, 200, 1}) == StoreStatus::Invalid &&
            owner.set_generation_holds(0, 5, false, false) == StoreStatus::Ok, "hold blocks authorization");
        const auto stale = owner.assess_retention_age(0, 300, {100, 200, 1});
        require(stale.value && stale.value->current_expiration_roles == 0, "hold cycle cannot revive old decision");
        require(owner.set_expiration_authority(0, 1, 6, 4, 3, 400, {100, 200, 1}) == StoreStatus::Ok, "both roles authorized independently");
        const std::string expiry_ref(64, 'c');
        require(owner.set_protected_reference(0, 4, expiry_ref, 2) == StoreStatus::Ok &&
            owner.set_expiration_authority(0, 2, 6, 5, 2, 400, {100, 200, 1}) == StoreStatus::Invalid &&
            owner.set_protected_reference(0, 5, expiry_ref, 0) == StoreStatus::Ok, "reference blocks authorization");
        const auto stale_ref = owner.assess_retention_age(0, 400, {100, 200, 1});
        require(stale_ref.value && stale_ref.value->current_expiration_roles == 0, "reference cycle cannot revive old decision");
        require(owner.set_expiration_authority(0, 2, 6, 6, 0, 0, {}) == StoreStatus::Ok &&
            owner.set_expiration_authority(0, 2, 6, 6, 1, 400, {100, 200, 1}) == StoreStatus::Stale,
            "explicit cancellation preserves revision");
        const auto cancelled = owner.assess_retention_age(0, 400, {100, 200, 1});
        require(cancelled.value && cancelled.value->expiration.revision == 3 && cancelled.value->current_expiration_roles == 0 &&
            owner.raw(1).value && owner.search({}).events.size() == 2 && append(owner, a).status == StoreStatus::ExactRetry,
            "cancellation does not change evidence or receipts");
        // Exercise the bound on actual nonempty evidence. Even an otherwise
        // eligible unheld role must not be authorized at reference capacity.
        const std::string digits = "0123456789abcdef";
        for (std::size_t n = 0; n < generation_reference_limit; ++n) {
            std::string ref(64, '0'); ref[62] = digits.at(n / 16); ref[63] = digits.at(n % 16);
            require(owner.set_protected_reference(0, 6 + n, ref, 1) == StoreStatus::Ok, "fill reference bound");
        }
        const auto full = owner.assess_retention_age(0, 400, {100, 200, 1});
        require(full.value && full.value->protection.references.size() == generation_reference_limit &&
            owner.set_protected_reference(0, 6 + generation_reference_limit, std::string(64, 'f'), 2) == StoreStatus::Capacity,
            "full reference inventory refuses without eviction");
        require(owner.set_expiration_authority(0, 3, 6, 6 + generation_reference_limit, 2, 400, {100, 200, 1}) == StoreStatus::Invalid,
            "full reference inventory refuses otherwise unheld role authorization");
        const auto after = owner.assess_retention_age(0, 400, {100, 200, 1});
        require(after.value && after.value->protection == full.value->protection && after.value->raw_protected &&
            !after.value->index_protected, "capacity refusal preserves every reference");
        require(owner.set_protected_reference(0, 6 + generation_reference_limit, std::string(64, '0'), 0) == StoreStatus::Ok &&
            owner.set_protected_reference(0, 7 + generation_reference_limit, std::string(64, 'f'), 2) == StoreStatus::Ok,
            "release permits explicit new reference");
    }
    std::cout << "UX20-B.3.1 durable role holds, stale release and interrupted recovery: PASS\n";
    std::cout << "UX20-B.3.2 independent references and interrupted release: PASS\n";
    std::cout << "UX20-B.3 durable expiration authority and stale decision refusal: PASS\n";
    std::cout << "UX20-A sealed generation retention age assessment and refusal: PASS\n";
    std::cout << "UX20-B.1 sealed receipt commitment and read-only comparison: PASS\n";
}
void independent_index_contract() {
    Fixture first, spare;
    const auto state = first.root + "/index-control", mf = state + "/volumes.v1", hist = state + "/transition-history/";
    require(mkdir(state.c_str(), 0700) == 0, "index control");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
    const std::string binding(96, 'a');
    const auto a = wire("index-proof-a"), b = wire("index-proof-b");
    const RawInput retry{binding, "ssh.service", a, knetsentry::agent::JournalMode::Authentication, 500};
    VolumeGeneration original;
    const auto read = [](const std::string& path) { std::ifstream f(path, std::ios::binary); require(f.good(), "index object read"); std::ostringstream out; out << f.rdbuf(); return out.str(); };
    const auto write = [](const std::string& path, const std::string& bytes) { std::ofstream f(path, std::ios::binary | std::ios::trunc); f << bytes; require(f.good(), "index object write"); f.close(); require(chmod(path.c_str(), 0600) == 0, "index object mode"); };
    const auto lines = [](const std::string& bytes) { std::vector<std::string> out; std::istringstream f(bytes); for (std::string line; std::getline(f, line);) out.push_back(line); return out; };
    const auto join = [](const std::vector<std::string>& rows) { std::string out; for (const auto& row : rows) out += row + '\n'; return out; };
    const auto checksum = [](const std::string& body) {
        std::array<unsigned char, 32> sha{}; std::size_t length{};
        require(EVP_Q_digest(nullptr, "SHA256", nullptr, body.data(), body.size(), sha.data(), &length) == 1 && length == sha.size(), "index checksum");
        std::string hex; constexpr std::string_view digits = "0123456789abcdef";
        for (const auto byte : sha) { hex += digits[byte >> 4U]; hex += digits[byte & 15U]; }
        return hex;
    };
    {
        VolumeEventStore owner(state, raw, index, true, {}, 0, true);
        original = owner.active();
        require(owner.prepare_sealed_index(0) != StoreStatus::Ok, "active index migration refused");
        require(append(owner, a, 200).id == 1 && owner.index(1).durability == Durability::Durable &&
            append(owner, b, 100).id == 2 && owner.index(2).durability == Durability::Durable, "independent index seed");
        require(owner.rotate_slots(1, 1) == StoreStatus::Ok && owner.backfill_sealed_receipts(0) == StoreStatus::Ok &&
            owner.set_expiration_authority(0, 0, 0, 0, 1, 400, {100, 1000, 1}) == StoreStatus::Ok, "sealed expiry decision seed");
        require(!owner.search_sealed_index(0, {}).value, "uncommitted index proof refused");
        fail_manifest_rename = true;
        require(owner.prepare_sealed_index(0) == StoreStatus::IoError && !fail_manifest_rename &&
            !owner.search_sealed_index(0, {}).value, "uncertain index publication refuses proof");
    }
    const auto snapshot = original.index_path + "/retention-index.v1";
    const auto original_bytes = read(snapshot), good_pending = read(mf + ".pending"), old_manifest = read(mf);
    {
        // Internally consistent forged candidate with changed received time.
        auto bytes = lines(original_bytes); bytes.at(7) = "201";
        const auto forged = join(bytes); write(snapshot, forged);
        auto pending = lines(good_pending), cat = lines(read(hist + pending.at(6))), gen = lines(read(hist + cat.at(3)));
        require(gen.front() == "KNETSENTRY-GENERATION-8", "index snapshot record shape");
        gen.at(gen.size() - 2) = checksum(forged); gen.back() = std::to_string(forged.size());
        const auto gen_bytes = join(gen); cat[3] = checksum(gen_bytes); write(hist + cat[3], gen_bytes);
        const auto cat_bytes = join(cat); pending[6] = checksum(cat_bytes); write(hist + pending[6], cat_bytes);
        pending.erase(pending.begin()); const auto body = join(pending); write(mf + ".pending", checksum(body) + '\n' + body);
        bool refused = false;
        try { VolumeEventStore owner(state, raw, index, false, {}, 0, true); refused = !owner.search_sealed_index(0, {}).value && owner.recover_locations() != StoreStatus::Ok; } catch (const std::runtime_error&) { refused = true; }
        require(refused && read(mf) == old_manifest && fs::exists(mf + ".pending"), "forged index snapshot recovery refused");
        write(snapshot, original_bytes); write(mf + ".pending", good_pending);
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(!fs::exists(mf + ".pending"), "valid pending independent index recovered");
        const auto committed = read(mf);
        require(owner.prepare_sealed_index(0) == StoreStatus::Ok && read(mf) == committed, "idempotent index preparation");
        const auto original_page = owner.search({});
        const auto full = owner.search_sealed_index(0, {});
        require(full.value && full.value->pair == original.pair && full.value->ordinal == 0 && full.value->page.events.size() == 2 &&
            original_page.events.size() == 2, "independent summary inventory");
        const auto& row = original_page.events.front();
        SearchQuery q; q.binding = binding; q.source_unit = row.source_unit; q.source_mode = row.source_mode;
        q.class_uid = row.class_uid; q.status_id = row.status_id; q.category = row.category; q.severity = row.severity;
        q.activity = row.activity_id; q.mapping = row.mapping; q.from_ms = row.time_ms; q.through_ms = row.time_ms; q.limit = 1;
        const auto first_page = owner.search_sealed_index(0, q);
        require(first_page.value && first_page.value->page.events.size() == 1 && first_page.value->page.events.front().id == 1 &&
            first_page.value->page.events.front().received_ms == 200 && first_page.value->page.more, "independent conjunctive filters and cursor");
        q.after = 1; q.revision = first_page.value->page.revision;
        const auto second_page = owner.search_sealed_index(0, q);
        require(second_page.value && second_page.value->page.events.size() == 1 && second_page.value->page.events.front().id == 2 &&
            !second_page.value->page.more, "independent ascending cursor");
        q.after = 0; q.descending = true;
        const auto desc = owner.search_sealed_index(0, q);
        require(desc.value && desc.value->page.events.front().id == 2, "independent descending query");
        q.revision = 99; require(owner.search_sealed_index(0, q).status == StoreStatus::Stale, "independent stale cursor");
        const std::string other(96, 'b'); q.revision.reset(); q.binding = other;
        const auto filtered = owner.search_sealed_index(0, q);
        require(filtered.value && filtered.value->page.events.empty(), "binding hash mismatch excluded");
        const auto raw_file = original.raw_path + "/event-1.raw", saved = first.root + "/saved-index-raw";
        require(rename(raw_file.c_str(), saved.c_str()) == 0, "temporarily absent raw bytes");
        const auto absent = owner.search_sealed_index(0, {});
        const auto receipt = owner.inspect_sealed_receipt(retry);
        require(absent.value && absent.value->page.events.size() == 2 && receipt.value && receipt.value->matches && receipt.value->id == 1,
            "independent index and receipt proof with raw bytes absent");
        require(!owner.raw(1).value && owner.search({}).status != StoreStatus::Ok && owner.append(retry).durability == Durability::None,
            "ordinary evidence access does not infer authorized expiry or ACK");
        require(rename(saved.c_str(), raw_file.c_str()) == 0 && owner.recover_locations() == StoreStatus::Ok, "restore raw and recover");
        write(snapshot, "corrupt"); require(!owner.search_sealed_index(0, {}).value, "corrupt snapshot refused");
        write(snapshot, original_bytes);
        const auto sqlite = original.index_path + "/projection.sqlite3", sqlite_bytes = read(sqlite);
        write(sqlite, "corrupt"); require(!owner.search_sealed_index(0, {}).value, "corrupt original projection refused");
        write(sqlite, sqlite_bytes);
        require(owner.recover_locations() == StoreStatus::Ok && owner.search_sealed_index(0, {}).value.has_value(), "restored verified index");
        require(owner.rotate_slots(0, 0) == StoreStatus::Ok && owner.prepare_sealed_index(1) == StoreStatus::Ok, "empty sealed index");
        const auto empty = owner.search_sealed_index(1, {});
        require(empty.value && empty.value->page.events.empty(), "empty index has no synthetic events");
        const auto audit = "audit-cursor\t1795000000123456\t42\t" + std::string(32, 'c') + '\t' + std::string(32, 'd') + "\taudit\t1305\t9\n";
        const auto admitted = owner.append({binding, "audit", audit, knetsentry::agent::JournalMode::Audit, 300});
        require(admitted.id == 257 && owner.index(admitted.id).status == StoreStatus::Ok &&
            owner.rotate_slots(1, 1) == StoreStatus::Ok && owner.prepare_sealed_index(2) == StoreStatus::Ok, "sealed audit snapshot");
        SearchQuery audit_query; audit_query.source_unit = "audit"; audit_query.source_mode = knetsentry::agent::JournalMode::Audit;
        const auto audit_page = owner.search_sealed_index(2, audit_query);
        require(audit_page.value && audit_page.value->page.events.size() == 1 &&
            audit_page.value->page.events.front().audit_type == 1305 && audit_page.value->page.events.front().id == 257,
            "independent audit classification and global identity");
        require(original_bytes.find(a) == std::string::npos && original_bytes.find(binding) == std::string::npos &&
            original_bytes.find("index-proof-a") == std::string::npos, "index snapshot excludes original raw and receipt cursor");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.search_sealed_index(0, {}).value.has_value() && owner.search_sealed_index(1, {}).value.has_value() &&
            owner.search_sealed_index(2, {}).value.has_value() && owner.search({}).events.size() == 3 &&
            owner.append(retry).id == 1, "index snapshot restart continuity");
    }
    std::cout << "UX20-C independent sealed index and receipt proof, recovery and corruption refusal: PASS\n";
}
void configured_volume_contract() {
    Fixture first; Fixture spare;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "configured manifest directory");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
    auto policy = StoragePolicy{}; policy.record_limit = 1;
    knetsentry::enrollment::EndpointId endpoint{}; endpoint[0] = 17;
    knetsentry::identity::Fingerprint manager{}; manager[0] = 42;
    const auto binding = knetsentry::agent::delivery_binding(endpoint, manager);
    const auto manifest = state + "/volumes.v1";
    const auto pending = manifest + ".pending";
    std::string old_bytes, next_bytes;
    const auto read = [](const std::string& path) {
        std::ifstream file(path, std::ios::binary);
        std::string bytes; char byte{};
        while (file.get(byte)) bytes.push_back(byte);
        require(file.eof() && !file.bad(), "fixture read complete");
        return bytes;
    };
    {
        VolumeEventStore owner(state, raw, index, true, policy, 0, true);
        SplitStoreOwner& store = owner;
        SplitReceiptSink sink(store, endpoint, manager, knetsentry::agent::JournalMode::Authentication, "ssh.service");
        require(sink.commit(endpoint, binding, wire("configured-first")), "configured sink receipt");
        require(owner.rotate_slots(1, 0) == StoreStatus::IndexPending, "pending switch refused");
        require(store.index(1).durability == Durability::Durable, "configured projection");
        require(sink.commit(endpoint, binding, wire("configured-second")), "configured sink overflow");
        require(owner.active().raw_slot == 1 && owner.active().index_slot == 0, "configured automatic rollover");
        require(store.index(StoragePolicy::record_ceiling + 1).durability == Durability::Durable, "configured global index");
        require(sink.commit(endpoint, binding, wire("configured-first")) && store.search({}).events.size() == 2, "configured retry and historical search");
        old_bytes = read(manifest);
        require(owner.rotate_slots(1, 1) == StoreStatus::Ok, "configured manual index rotation");
        next_bytes = read(manifest);
    }
    // Model the interruption after durable pending publication, before rename.
    { std::ofstream file(manifest, std::ios::binary | std::ios::trunc); file << old_bytes; }
    { std::ofstream file(pending, std::ios::binary); file << next_bytes; }
    require(chmod(pending.c_str(), 0600) == 0, "pending fixture permissions");
    {
        VolumeEventStore owner(state, raw, index, false, policy, 0, true);
        require(!fs::exists(pending) && read(manifest) == next_bytes && owner.active().index_slot == 1 &&
            owner.search({}).events.size() == 2, "recover canonical pending extension");
        require(owner.rotate_slots(1, 1) == StoreStatus::ExactRetry, "idempotent active request");
        require(owner.rotate_slots(2, 1) == StoreStatus::Invalid, "unconfigured rotation refused");
    }
    bool refused = false;
    try { VolumeEventStore owner(state, raw, index, true, policy, 0, true); }
    catch (const std::runtime_error&) { refused = true; }
    require(refused, "manifest reinitialization refused");
    refused = false;
    try { VolumeEventStore owner(state, {first.raw()}, index, false, policy, 0, true); }
    catch (const std::runtime_error&) { refused = true; }
    require(refused, "historical slot removal refused");
    fs::copy_file(manifest, pending);
    refused = false;
    try { VolumeEventStore owner(state, raw, index, false, policy, 0, true); }
    catch (const std::runtime_error&) { refused = true; }
    require(refused && fs::exists(pending) && read(manifest) == next_bytes, "ambiguous configured pending refused without mutation");
    std::cout << "UX18-A configured owner receipt, rollover and interrupted manifest recovery: PASS\n";
}
void pending_relocation_contract() {
    Fixture first; Fixture spare;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "relocation state directory");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
    const auto policy = StoragePolicy{};
    const auto row1 = wire("relocation-first"), row2 = wire("relocation-pending"), row3 = wire("relocation-after");
    const auto input = [](std::string_view row) {
        return RawInput{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
    };
    const auto read = [](const std::string& path) {
        std::ifstream file(path, std::ios::binary);
        require(file.good(), "relocation fixture read");
        std::string bytes; char byte{};
        while (file.get(byte)) bytes.push_back(byte);
        require(file.eof() && !file.bad(), "fixture read complete");
        return bytes;
    };
    const auto manifest = state + "/volumes.v1";
    std::string old_bytes, next_bytes, old_projection, new_projection, original_image, new_image;
    VolumeGeneration original, relocated;
    {
        VolumeEventStore owner(state, raw, index, true, policy, 0, true);
        original = owner.active();
        require(owner.append(input(row1)).id == 1 && owner.index(1).durability == Durability::Durable, "relocation indexed seed");
        require(owner.append(input(row2)).id == 2, "relocation pending seed");
        old_projection = original.index_path + "/projection.sqlite3";
        original_image = read(old_projection);
        old_bytes = read(manifest);
        require(owner.pending(0, {}, 8).ids == std::vector<EventId>{2}, "relocation pending before");
        writes_until_enospc = 1;
        const auto no_spare = owner.index(2);
        require(writes_until_enospc == 0 && no_spare.status == StoreStatus::Capacity && no_spare.durability == Durability::None &&
            owner.active() == original && read(old_projection) == original_image, "index ENOSPC same-device refusal");
        require(owner.rotate_slots(1, 1) == StoreStatus::IndexPending, "combined pending switch atomic refusal");
        writes_until_enospc = 1;
        const auto failed = owner.rotate_slots(0, 1);
        require(writes_until_enospc == 0 && failed == StoreStatus::Capacity && owner.active() == original &&
            read(manifest) == old_bytes && read(old_projection) == original_image, "failed candidate leaves old projection and manifest");
        require(owner.rotate_slots(0, 1) == StoreStatus::Ok, "pending index relocation");
        relocated = owner.active();
        require(relocated.raw_path == original.raw_path && relocated.pair == original.pair && relocated.raw_slot == 0 &&
            relocated.index_slot == 1 && relocated.index_path != original.index_path, "relocation preserves identity");
        const auto retained = owner.raw(2);
        require(owner.pending(0, {}, 8).ids.empty() && owner.search({}).events.size() == 2 &&
            retained.value && retained.value->canonical_row == row2 && owner.append(input(row2)).status == StoreStatus::ExactRetry &&
            read(old_projection) == original_image, "relocation complete without raw migration");
        new_projection = relocated.index_path + "/projection.sqlite3";
        new_image = read(new_projection);
        next_bytes = read(manifest);
    }
    // Model the interrupted manifest publication boundary; reject a malformed
    // replacement, then recover the verified original candidate.
    const auto pending = manifest + ".pending";
    { std::ofstream file(manifest, std::ios::binary | std::ios::trunc); file << old_bytes; }
    { std::ofstream file(pending, std::ios::binary); file << next_bytes; }
    require(chmod(pending.c_str(), 0600) == 0, "relocation pending mode");
    { std::ofstream file(new_projection, std::ios::binary | std::ios::trunc); file << "invalid projection"; }
    bool refused = false;
    try { VolumeEventStore owner(state, raw, index, false, policy, 0, true); }
    catch (const std::runtime_error&) { refused = true; }
    require(refused && read(manifest) == old_bytes && read(pending) == next_bytes, "corrupt relocation refused without publication");
    { std::ofstream file(new_projection, std::ios::binary | std::ios::trunc); file << new_image; }
    {
        VolumeEventStore owner(state, raw, index, false, policy, 0, true);
        require(!fs::exists(pending) && read(manifest) == next_bytes && owner.active() == relocated &&
            owner.search({}).events.size() == 2, "interrupted relocation recovered");
        writes_until_enospc = 1;
        const auto absent = owner.append(input(row3));
        require(writes_until_enospc == 0 && absent.status == StoreStatus::Capacity && absent.durability == Durability::None &&
            owner.raw(3).status == StoreStatus::NotFound && owner.active() == relocated, "raw ENOSPC pre-publication refusal");
        // The second write is the raw head. Recover on the original generation.
        writes_until_enospc = 2;
        const auto recovered = owner.append(input(row3));
        require(writes_until_enospc == 0 && recovered.status == StoreStatus::ExactRetry && recovered.id == 3 &&
            recovered.durability == Durability::Durable && owner.active() == relocated, "raw head ENOSPC recovered on original generation");
        require(owner.index(3).durability == Durability::Durable && owner.search({}).events.size() == 3, "post-relocation admission and index");
    }
    std::cout << "UX18-C pending projection relocation, interrupted publication and ENOSPC receipt safety: PASS\n";
}
void linked_publication_recovery() {
    Fixture f; const auto c = f.config();
    const auto head = f.raw() + "/head", projection_file = f.index() + "/projection.sqlite3";
    const auto row = wire("linked-recovery-1"), second = wire("linked-recovery-2");
    {
        SplitEventStore store(c, SplitOpenMode::CreateNew);
        fail_next_rename = true;
        const auto result = append(store, row);
        require(!fail_next_rename && result.status == StoreStatus::IoError && result.durability == Durability::None &&
            fs::exists(head + ".pending"), "linked head failure no ACK");
        require(store.raw(1).status != StoreStatus::Ok, "query cannot expose uncommitted head");
        require(store.capacity().status == StoreStatus::Ok && !fs::exists(head + ".pending"), "live linked head recovered");
        const auto retry = append(store, row);
        require(retry.status == StoreStatus::ExactRetry && retry.id == 1 && retry.durability == Durability::Durable, "linked head retry");
        fail_next_rename = true;
        const auto indexed = store.index(1);
        require(!fail_next_rename && indexed.status == StoreStatus::IoError && indexed.durability == Durability::None &&
            fs::exists(projection_file + ".pending"), "linked index failure no durable result");
        require(store.search({}).status != StoreStatus::Ok, "query cannot publish pending projection");
    }
    {
        SplitEventStore store(c, SplitOpenMode::Existing);
        require(!fs::exists(projection_file + ".pending") && store.search({}).events.size() == 1 &&
            store.index(1).status == StoreStatus::ExactRetry, "linked projection restart recovery");
        require(append(store, second).id == 2, "second receipt");
        fail_next_rename = true;
        require(store.index(2).durability == Durability::None && !fail_next_rename, "second interrupted projection");
    }
    // A valid but non-extending candidate must not replace the committed image.
    fs::rename(projection_file + ".pending", f.root + "/good-index");
    fs::copy_file(projection_file, projection_file + ".pending");
    require(rejected(c, SplitOpenMode::Existing) && fs::exists(projection_file + ".pending"), "non-extending projection refused");
    fs::remove(projection_file + ".pending");
    fs::rename(f.root + "/good-index", projection_file + ".pending");
    {
        SplitEventStore store(c, SplitOpenMode::Existing);
        require(store.search({}).events.size() == 2, "restored valid projection recovery");
        fail_next_rename = true;
        require(append(store, wire("linked-recovery-3")).durability == Durability::None && !fail_next_rename,
            "third linked head failure");
    }
    fs::rename(head + ".pending", f.root + "/good-head");
    fs::copy_file(head, head + ".pending");
    require(rejected(c, SplitOpenMode::Existing) && fs::exists(head + ".pending"), "non-extending head refused");
    fs::remove(head + ".pending");
    fs::rename(f.root + "/good-head", head + ".pending");
    {
        SplitEventStore store(c, SplitOpenMode::Existing);
        const auto retry = append(store, wire("linked-recovery-3"));
        require(retry.status == StoreStatus::ExactRetry && retry.id == 3 && retry.durability == Durability::Durable &&
            store.pending(0, {}, 8).ids == std::vector<EventId>{3}, "linked head restart recovery");
        require(store.index(3).durability == Durability::Durable && store.search({}).events.size() == 3, "continued indexing");
    }
    {
        Fixture reserved; const auto config = reserved.config();
        SplitEventStore store(config, SplitOpenMode::CreateNew);
        const auto receipt = wire("reserved-head-recovery");
        writes_until_enospc = 2;
        require(append(store, receipt).durability == Durability::None && writes_until_enospc == 0,
            "unlinked head failure before reserve recovery");
        restrict_available_blocks = true;
        const auto recovered = store.capacity();
        const auto retry = append(store, receipt);
        const auto refused = append(store, wire("new-record-cannot-use-reserve"));
        restrict_available_blocks = false;
        require(recovered.status == StoreStatus::Ok && recovered.value && !recovered.value->raw_reserve_available &&
            retry.status == StoreStatus::ExactRetry && retry.id == 1 && retry.durability == Durability::Durable &&
            refused.status == StoreStatus::Capacity && refused.durability == Durability::None &&
            store.raw(2).status == StoreStatus::NotFound, "reserve restricted to existing head recovery");
    }
    std::cout << "UX18-D linked head and index publication recovery, exact retry and refusal: PASS\n";
}
class FixturePressure final {
public:
    explicit FixturePressure(const std::string& directory) : path_(directory + "/pressure.bin") {
        const int fd = ::open(path_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        require(fd >= 0, "isolated capacity fixture file");
        try {
            struct statvfs space{};
            require(fstatvfs(fd, &space) == 0 && space.f_frsize > 0 && space.f_blocks <= (32U * 1024U * 1024U) / space.f_frsize,
                "fixture filesystem size bounded");
            off_t offset{};
            while (true) {
                require(fstatvfs(fd, &space) == 0, "fixture free space");
                if (space.f_bavail <= (256U * 1024U) / space.f_frsize) break;
                const auto chunk = std::min<std::uint64_t>(256U * 1024U, (space.f_bavail - (128U * 1024U) / space.f_frsize) * space.f_frsize);
                require(chunk > 0 && offset < 32 * 1024 * 1024, "fixture pressure allocation bound");
                const int allocated = posix_fallocate(fd, offset, static_cast<off_t>(chunk));
                if (allocated == ENOSPC) break;
                require(allocated == 0, "fixture pressure allocation");
                offset += static_cast<off_t>(chunk);
            }
            require(fsync(fd) == 0 && fstatvfs(fd, &space) == 0 &&
                space.f_bavail < (1024U * 1024U) / space.f_frsize, "actual filesystem pressure below writer reserve");
        } catch (...) { ::close(fd); ::unlink(path_.c_str()); throw; }
        ::close(fd);
    }
    ~FixturePressure() { ::unlink(path_.c_str()); }
    FixturePressure(const FixturePressure&) = delete;
    FixturePressure& operator=(const FixturePressure&) = delete;
private:
    std::string path_;
};
void distinct_rollover(const std::string& root) {
    const std::vector<std::string> raw{root + "/a/raw0", root + "/a/raw-same", root + "/b/raw1"};
    const std::vector<std::string> index{root + "/b/index0", root + "/b/index-same", root + "/a/index1"};
    const auto a = inspect_storage_location(raw.front());
    const auto b = inspect_storage_location(raw.back());
    require(a.device != b.device && a.mount_id != b.mount_id, "distinct real filesystem devices");
    require(inspect_storage_location(raw[1]).device == a.device && inspect_storage_location(index[1]).device == b.device &&
        inspect_storage_location(index.back()).device == a.device && inspect_storage_location(index.front()).device == b.device,
        "same-device skip fixture layout");
    const auto state = root + "/state";
    const auto row1 = wire("distinct-1"), row2 = wire("distinct-2");
    const auto input = [](std::string_view row) {
        return RawInput{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
    };
    EventId second{};
    {
        VolumeEventStore owner(state, raw, index, true);
        require(owner.append(input(row1)).id == 1 && owner.index(1).durability == Durability::Durable, "distinct first receipt");
        writes_until_enospc = 1;
        const auto rolled = owner.append(input(row2));
        require(writes_until_enospc == 0 && rolled.durability == Durability::Durable && rolled.id == StoragePolicy::record_ceiling + 1,
            "automatic distinct raw rollover");
        second = rolled.id;
        require(owner.active().raw_slot == 2 && owner.active().index_slot == 0, "raw same-device spare skipped");
        writes_until_enospc = 1;
        require(owner.index(second).durability == Durability::Durable && writes_until_enospc == 0 &&
            owner.active().raw_slot == 2 && owner.active().index_slot == 2, "automatic distinct indexed rollover");
        const auto retry = owner.append(input(row1));
        require(retry.status == StoreStatus::ExactRetry && retry.id == 1 && retry.durability == Durability::Durable,
            "distinct historical retry");
        const auto page = owner.search({});
        require(page.status == StoreStatus::Ok && page.events.size() == 2 && page.events[0].id == 1 && page.events[1].id == second,
            "distinct cross-generation search");
    }
    {
        VolumeEventStore owner(state, raw, index, false);
        require(owner.active().raw_slot == 2 && owner.active().index_slot == 2 && owner.search({}).events.size() == 2 &&
            owner.raw(second).value.has_value(), "distinct restart");
    }
    {
        VolumeEventStore owner(state, raw, index, false);
        const auto row3 = wire("distinct-real-pressure");
        EventId third{};
        {
            FixturePressure pressure(root + "/b/pressure");
            const auto result = owner.append(input(row3));
            require(result.durability == Durability::Durable && owner.active().raw_slot == 0 && owner.active().index_slot == 2,
                "real raw capacity rollover");
            third = result.id;
        }
        {
            FixturePressure pressure(root + "/a/pressure");
            require(owner.index(third).durability == Durability::Durable && owner.active().raw_slot == 0 && owner.active().index_slot == 0,
                "real indexed capacity relocation");
        }
        require(owner.search({}).events.size() == 3 && owner.append(input(row3)).id == third, "real capacity history and retry");
    }
    std::cout << "UX18-E actual filesystem capacity pressure, raw and indexed rollover: PASS\n";
    std::cout << "UX18-D actual distinct filesystems, injected ENOSPC, raw/index rollover and restart: PASS\n";
}
// Actual disposable mounts only; no development overlay exception in this mode.
void native_filesystem_matrix(const std::string& root, std::string_view filesystem, std::string_view mode) {
    const auto expected = filesystem == "ext4" ? EXT4_SUPER_MAGIC : filesystem == "xfs" ? XFS_SUPER_MAGIC :
        filesystem == "btrfs" ? BTRFS_SUPER_MAGIC : filesystem == "f2fs" ? F2FS_SUPER_MAGIC : filesystem == "ntfs3" ? ntfs3_magic : 0L;
    require(expected != 0, "UX19 unknown native fixture type");
    const std::vector<std::string> raw{root + "/candidate/raw", root + "/control/raw"};
    const std::vector<std::string> indexed{root + "/candidate/index", root + "/control/index"};
    const auto input = [](std::string_view row) {
        return RawInput{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
    };
    const auto state = root + "/control/state";
    if (mode == "--ux19-native-detached") {
        VolumeEventStore owner(state, raw, indexed, false);
        const auto old = wire("ux19-first"), fresh = wire("ux19-detached");
        require(owner.recover_locations() == StoreStatus::Unavailable &&
            owner.search({}).status == StoreStatus::Unavailable &&
            owner.append(input(old)).durability == Durability::None &&
            owner.append(input(fresh)).durability == Durability::None, "UX19 detached historical media refusal");
        require(!owner.assess_retention_age(0, 200, {1, 1}).value, "UX20-A detached native assessment refusal");
        require(owner.set_generation_holds(0, 1, false, false) == StoreStatus::Unavailable, "detached native hold release refusal");
        std::cout << "UX19 native " << filesystem << " detached historical media refusal: PASS\n";
        return;
    }
    const bool reopen = mode == "--ux19-native-reopen";
    const auto candidate = inspect_storage_location(raw.front());
    const auto control = inspect_storage_location(raw.back());
    require(candidate.filesystem_type == static_cast<std::uint64_t>(expected) &&
        control.filesystem_type == static_cast<std::uint64_t>(EXT4_SUPER_MAGIC) &&
        candidate.device != control.device && candidate.mount_id != control.mount_id &&
        inspect_storage_location(indexed.front()).mount_id == candidate.mount_id &&
        inspect_storage_location(indexed.back()).mount_id == control.mount_id, "UX19 real distinct fixture mount identity");
    VolumeEventStore owner(state, raw, indexed, !reopen);
    const auto commit = [&](std::string_view cursor, EventId id) {
        const auto row = wire(cursor);
        const auto result = owner.append(input(row));
        require(result.id == id && result.durability == Durability::Durable, "UX19 durable raw commit");
        require(owner.index(id).durability == Durability::Durable, "UX19 durable indexed image");
        const auto retry = owner.append(input(row));
        require(retry.status == StoreStatus::ExactRetry && retry.id == id && retry.durability == Durability::Durable,
            "UX19 exact receipt identity");
    };
    const auto stride = static_cast<EventId>(StoragePolicy::record_ceiling);
    if (!reopen) {
        commit("ux19-first", 1);
        require(owner.rotate_slots(1, 0) == StoreStatus::Ok && owner.active().raw_slot == 1 &&
            owner.active().index_slot == 0, "UX19 independent raw handoff");
        commit("ux19-second", stride + 1);
        require(owner.rotate_slots(1, 1) == StoreStatus::Ok && owner.active().raw_slot == 1 &&
            owner.active().index_slot == 1, "UX19 independent index handoff");
        commit("ux19-third", 2 * stride + 1);
    } else {
        require(owner.recover_locations() == StoreStatus::Ok && owner.active().raw_slot == 1 &&
            owner.active().index_slot == 1, "UX19 verified reopen after unmount/remount");
        const auto page = owner.search({});
        require(page.status == StoreStatus::Ok && page.events.size() == 3 && page.events[0].id == 1 &&
            page.events[1].id == stride + 1 && page.events[2].id == 2 * stride + 1, "UX19 historical reconciliation");
        const auto row = wire("ux19-first");
        const auto retry = owner.append(input(row));
        require(retry.status == StoreStatus::ExactRetry && retry.id == 1 && retry.durability == Durability::Durable,
            "UX19 historical receipt after remount");
        require(owner.rotate_slots(0, 0) == StoreStatus::Ok, "UX19 return to original volume");
        commit("ux19-fourth", 3 * stride + 1);
        const auto all = owner.search({});
        require(all.status == StoreStatus::Ok && all.events.size() == 4 && all.events.back().id == 3 * stride + 1 &&
            owner.raw(1).value.has_value(), "UX19 retained evidence and new admission");
    }
    const auto assessment = owner.assess_retention_age(0, 200, {100, 101});
    require(assessment.status == StoreStatus::Ok && assessment.value && assessment.value->records == 1 &&
        assessment.value->raw_age_elapsed && !assessment.value->index_age_elapsed,
        "UX20-A actual native sealed generation assessment");
    const auto receipt_row = wire("ux19-first");
    const auto proof = owner.inspect_sealed_receipt(input(receipt_row));
    require(proof.value && proof.value->id == 1 && proof.value->matches, "actual native sealed receipt proof");
    require(owner.backfill_sealed_receipts(0) == StoreStatus::Ok, "actual native verified backfill");
    if (!reopen) {
        require(owner.set_generation_holds(0, 0, true, false) == StoreStatus::Ok, "actual native raw hold");
        require(owner.set_protected_reference(0, 0, std::string(64, 'a'), 1) == StoreStatus::Ok, "actual native reference");
        require(owner.set_expiration_authority(0, 0, 1, 1, 2, 200, {100, 100, 1}) == StoreStatus::Ok, "actual native expiry authority");
    }
    else {
        const auto authority = owner.assess_retention_age(0, 200, {100, 100, 1});
        require(assessment.value->holds == GenerationHoldState{1, true, false} && authority.value &&
            authority.value->current_expiration_roles == 2, "actual native durable hold and decision after remount");
        require(owner.set_generation_holds(0, 1, false, true) == StoreStatus::Ok, "actual native role hold change");
        const auto protected_roles = owner.assess_retention_age(0, 200, {1, 1});
        require(protected_roles.value && protected_roles.value->raw_protected && protected_roles.value->index_protected &&
            protected_roles.value->protection.revision == 1, "actual native reference survives remount");
    }
    require(owner.prepare_sealed_index(0) == StoreStatus::Ok, "actual native index migration or verified no-op");
    const auto independent = owner.search_sealed_index(0, {});
    require(independent.value && independent.value->page.events.size() == 1 && independent.value->page.events.front().id == 1,
        "actual native independent index query");
    if (reopen) {
        require(owner.set_protected_reference(0, 1, std::string(64, 'a'), 0) == StoreStatus::Ok &&
            owner.set_generation_holds(0, 2, false, false) == StoreStatus::Ok &&
            owner.set_expiration_authority(0, 1, 3, 2, 3, 200, {100, 100, 1}) == StoreStatus::Ok, "actual native reclamation authority");
        require(owner.reclaim_generation(0, 2, 1, 200, {100, 100, 1}) == StoreStatus::Ok &&
            owner.search({}).events.size() == 4 && !owner.raw(1).value &&
            append(owner, receipt_row).durability == Durability::Durable, "actual native raw reclamation");
        require(owner.reclaim_generation(0, 2, 2, 200, {100, 100, 1}) == StoreStatus::Ok &&
            owner.search({}).events.size() == 3, "actual native index reclamation");
        std::cout << "UX20-D actual native " << filesystem << " reclamation: PASS\n";
        std::size_t retention_cursor = 1;
        const auto scheduled = owner.maintain_retention(retention_cursor, retention_day_ms + 100, {2, 1, 2, 0, 0, 0}, [] { return true; });
        require(scheduled.status == StoreStatus::Ok && scheduled.reclaimed == 1 && owner.search({}).events.size() == 3, "actual native scheduled retention");
        std::cout << "UX20-E actual native scheduled retention: PASS\n";
        sustained_retention_cycles(owner, raw, indexed);
    }
    std::cout << "UX20-C actual native " << filesystem << " independent index: PASS\n";
    std::cout << "UX20-B.3.1 actual native " << filesystem << " role holds: PASS\n";
    std::cout << "UX20-A actual native " << filesystem << " age assessment: PASS\n";
    std::cout << "UX19 native " << filesystem << (reopen ? " remount, historical retry and return handoff" :
        " durable raw/index publication and independent cross-filesystem handoffs") << ": PASS\n";
}
void durable_handoff_contract() {
    Fixture first, second;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "handoff state");
    const std::vector<std::string> raw{first.raw(), second.raw()}, index{first.index(), second.index()};
    const auto row1 = wire("handoff-1"), row2 = wire("handoff-2");
    const auto input = [](std::string_view row) {
        return RawInput{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
    };
    {
        VolumeEventStore owner(state, raw, index, true, {}, 1024 * 1024, true);
        require(owner.append(input(row1)).durability == Durability::Durable, "handoff seed");
        require(owner.set_handoff(VolumeHandoff{1, std::nullopt}) == StoreStatus::Ok, "durable intent");
        require(owner.append(input(row2)).durability == Durability::None && owner.append(input(row1)).status == StoreStatus::ExactRetry,
            "new admission paused but exact retry permitted");
        require(owner.rotate_slots(1, 0) == StoreStatus::IndexPending, "queued rotation");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 1024 * 1024, true);
        require(owner.handoff() == VolumeHandoff{1, std::nullopt} && owner.index(1).durability == Durability::Durable,
            "intent restored across restart");
        require(owner.rotate_slots(1, 0) == StoreStatus::Ok && owner.transition_count() == 1 &&
            owner.transitions(0, 1) == std::vector<VolumeTransition>{{1, 0}}, "committed transition journal");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 1024 * 1024, true);
        require(owner.handoff() == VolumeHandoff{1, std::nullopt} && owner.rotate_slots(1, 0) == StoreStatus::ExactRetry &&
            owner.transition_count() == 1, "restart after commit before clearing intent is idempotent");
        require(owner.set_handoff(std::nullopt) == StoreStatus::Ok && owner.append(input(row2)).durability == Durability::Durable,
            "admission resumes after handoff");
        require(owner.index(StoragePolicy::record_ceiling + 1).durability == Durability::Durable && owner.rotate_slots(0, 1) == StoreStatus::Ok,
            "second transition");
        require(owner.transitions(0, 32) == std::vector<VolumeTransition>{{1, 0}, {0, 1}}, "intermediate transitions retained");
    }
    std::cout << "UX18-E durable handoff, admission barrier and transition journal: PASS\n";
}
void direct_layout_handoff_contract() {
    Fixture first, second;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "legacy state");
    auto config = first.config(); config.policy = {};
    const auto row = wire("direct-adoption");
    { SplitEventStore old(config, SplitOpenMode::CreateNew);
      require(append(old, row).durability == Durability::Durable && old.index(1).durability == Durability::Durable, "direct legacy seed"); }
    const std::vector<std::string> raw{first.raw(), second.raw(), first.root + "/missing"}, index{first.index(), second.index()};
    {
        VolumeEventStore owner(state, raw, index, true, {}, 1024 * 1024, true);
        require(owner.rotate_slots(1, 0) == StoreStatus::Ok && owner.rotate_slots(1, 1) == StoreStatus::Ok &&
            owner.rotate_slots(0, 0) == StoreStatus::Ok, "direct layout rotation both roles");
        require(owner.search({}).events.size() == 1 && owner.raw(1).value.has_value(), "direct evidence preserved");
        const auto next = wire("direct-after");
        const auto receipt = owner.append({"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ssh.service", next, knetsentry::agent::JournalMode::Authentication, 100});
        require(receipt.durability == Durability::Durable && fs::exists(owner.active().raw_path + "/.knetsentry-head-reserve"), "physical head reserve established");
        require(owner.index(receipt.id).durability == Durability::Durable, "direct subsequent indexing");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 1024 * 1024, true);
        require(owner.search({}).events.size() == 2 && owner.active().raw_slot == 0 && owner.active().index_slot == 0, "direct reopen with missing spare");
    }
    std::cout << "UX18-E direct layout rotation and reserved head extent: PASS\n";
}
void initial_establishment_contract() {
    for (unsigned boundary = 1; boundary <= 5; ++boundary) {
        Fixture fixture;
        const auto state = fixture.root + "/manifest";
        require(mkdir(state.c_str(), 0700) == 0, "initial state");
        { std::ofstream marker(state + "/bootstrap"); marker << "KSB1\n"; }
        require(chmod((state + "/bootstrap").c_str(), 0600) == 0, "initial bootstrap permissions");
        bool interrupted = false;
        writes_until_enospc = boundary;
        try { VolumeEventStore owner(state, {fixture.raw()}, {fixture.index()}, true, {}, 0, true); }
        catch (const std::runtime_error&) { interrupted = true; }
        require(interrupted && writes_until_enospc == 0 && fs::exists(state + "/bootstrap"), "initial publication interrupted");
        {
            VolumeEventStore owner(state, {fixture.raw()}, {fixture.index()}, true, {}, 0, true);
            require(!fs::exists(state + "/bootstrap") && !fs::exists(state + "/initial.v1") && owner.search({}).events.empty(),
                "initial publication recovered before admission");
            const auto row = wire("initial-recovered");
            const auto receipt = owner.append({std::string(96, 'a'), "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100});
            require(receipt.id == 1 && receipt.durability == Durability::Durable && owner.index(1).durability == Durability::Durable, "initial recovered admission");
        }
        VolumeEventStore owner(state, {fixture.raw()}, {fixture.index()}, false, {}, 0, true);
        require(owner.search({}).events.size() == 1, "initial recovery historical reopen");
    }
    std::cout << "UX18-E interrupted initial establishment and verified reopen: PASS\n";
}
void directory_enumeration_failure_contract() {
    Fixture first;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "directory enumeration state");
    VolumeEventStore owner(state, {first.raw()}, {first.index()}, true, {}, 0, true);
    const std::string binding(96, 'a');
    const auto row = wire("directory-enumeration-original");
    const RawInput input{binding, "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
    const auto original = owner.append(input);
    require(original.durability == Durability::Durable && owner.index(original.id).durability == Durability::Durable,
        "directory enumeration baseline evidence");
    const auto before = directory_stream_calls;
    fail_directory_open = true;
    const auto unavailable = owner.search({});
    require(!fail_directory_open && directory_stream_calls == before && unavailable.status == StoreStatus::Unavailable &&
        unavailable.events.empty(), "failed openat must not reach fdopendir or return successful history");
    fail_directory_open = true;
    const auto refused = owner.append(input);
    require(!fail_directory_open && refused.durability == Durability::None, "failed directory open cannot acknowledge receipt");
    fail_directory_stream = true;
    const auto io_error = owner.search({});
    require(!fail_directory_stream && failed_stream_fd >= 0 && io_error.status == StoreStatus::IoError &&
        io_error.events.empty(), "failed fdopendir must refuse history");
    errno = 0;
    require(fcntl(failed_stream_fd, F_GETFD) == -1 && errno == EBADF, "failed fdopendir descriptor must be closed");
    require(owner.recover_locations() == StoreStatus::Ok, "directory enumeration recovery");
    const auto retry = owner.append(input);
    const auto history = owner.search({});
    require(retry.status == StoreStatus::ExactRetry && retry.id == original.id && retry.durability == Durability::Durable &&
        history.status == StoreStatus::Ok && history.events.size() == 1 && history.events.front().id == original.id,
        "verified retry and original history after enumeration recovery");
    std::cout << "UX18-F.1 directory enumeration failure, descriptor cleanup and exact retry: PASS\n";
}
void unavailable_volume_contract() {
    Fixture first; Fixture spare;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "availability state directory");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
    const auto row = wire("unavailable-original"), later = wire("unavailable-later");
    const auto input = [](std::string_view value) { return RawInput{std::string_view("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        "ssh.service", value, knetsentry::agent::JournalMode::Authentication, 100}; };
    std::string identity;
    {
        VolumeEventStore owner(state, raw, index, true, {}, 0, true);
        identity = owner.manifest_id();
        const auto receipt = owner.append(input(row));
        require(receipt.id == 1 && receipt.durability == Durability::Durable, "pending original receipt");
        fs::rename(first.raw(), first.raw() + "-saved");
        // A byte-for-byte copy on the same filesystem is still a different
        // directory identity. It must not be rebound or modified.
        fs::copy(first.raw() + "-saved", first.raw(), fs::copy_options::recursive);
        require(owner.recover_locations() == StoreStatus::Unavailable && owner.active().raw_slot == 0,
            "replacement raw not selected");
        require(owner.search({}).status == StoreStatus::Unavailable && owner.search({}).events.empty() &&
            owner.pending(0, {}, 1).status == StoreStatus::Unavailable, "unavailable history not empty success");
        require(owner.append(input(row)).durability == Durability::None && owner.append(input(later)).durability == Durability::None,
            "missing raw blocks old and new ACKs");
        require(owner.set_handoff(VolumeHandoff{1, {}}) == StoreStatus::Ok &&
            owner.rotate_slots(1, 0) == StoreStatus::Unavailable, "degraded durable queued handoff");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.manifest_id() == identity && owner.handoff() == VolumeHandoff{1, {}} &&
            owner.recover_locations() == StoreStatus::Unavailable, "degraded restart preserves control state");
        require(owner.append(input(row)).durability == Durability::None && owner.raw(1).status == StoreStatus::Unavailable,
            "replacement after restart refused");
        fs::remove_all(first.raw());
        fs::rename(first.raw() + "-saved", first.raw());
        require(owner.recover_locations() == StoreStatus::Ok && owner.index(1).durability == Durability::Durable,
            "original raw returns; pending original indexed");
        const auto retry = owner.append(input(row));
        require(retry.status == StoreStatus::ExactRetry && retry.id == 1 && retry.durability == Durability::Durable,
            "stable retry after original returns");
        require(owner.rotate_slots(1, 0) == StoreStatus::Ok && owner.set_handoff(std::nullopt) == StoreStatus::Ok,
            "original durable handoff completes after return");
        const auto next = owner.append(input(later));
        require(next.id == StoragePolicy::record_ceiling + 1 && next.durability == Durability::Durable,
            "new receipt has next generation identity");
        require(owner.index(next.id).durability == Durability::Durable && owner.search({}).events.size() == 2,
            "recovered historical continuity");
        // A historical outage blocks every receipt until uniqueness can be proven.
        fs::rename(first.raw(), first.raw() + "-saved");
        require(owner.recover_locations() == StoreStatus::Unavailable && owner.append(input(later)).durability == Durability::None &&
            owner.search({}).status == StoreStatus::Unavailable, "historical raw outage cannot yield complete history or ACK");
        fs::rename(first.raw() + "-saved", first.raw());
        require(owner.recover_locations() == StoreStatus::Ok && owner.search({}).events.size() == 2,
            "historical original returns during same process");
    }
    std::cout << "UX18-F missing and substituted raw, durable degraded restart and original receipt recovery: PASS\n";
}
void unavailable_index_contract() {
    for (const bool restart : {false, true}) {
        Fixture first; Fixture spare;
        const auto state = first.root + "/manifest";
        require(mkdir(state.c_str(), 0700) == 0, "missing index state directory");
        const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
        const auto row = wire("missing-index-original");
        const auto next_row = wire("missing-index-next");
        const std::string binding(96, 'a');
        const RawInput input{binding, "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
        auto owner = std::make_unique<VolumeEventStore>(state, raw, index, true, StoragePolicy{}, 0, true);
        const auto original = owner->active();
        require(owner->append(input).durability == Durability::Durable, "raw ACK before index outage");
        fs::rename(first.index(), first.index() + "-saved");
        require(mkdir(first.index().c_str(), 0700) == 0, "exposed index mountpoint fixture");
        fs::rename(spare.index(), spare.index() + "-saved");
        require(owner->recover_locations() == StoreStatus::Unavailable && owner->search({}).status == StoreStatus::Unavailable &&
            owner->append(input).durability == Durability::None && owner->active() == original,
            "entire index pool unavailable; no false ACK or switch");
        if (restart) {
            owner.reset();
            owner = std::make_unique<VolumeEventStore>(state, raw, index, false, StoragePolicy{}, 0, true);
            require(owner->recover_locations() == StoreStatus::Unavailable && owner->active() == original,
                "index pool unavailable across restart");
        }
        fs::rename(spare.index() + "-saved", spare.index());
        require(owner->recover_locations() == StoreStatus::Ok, "alternate bound index recovered automatically");
        const auto replacement = owner->active();
        require(replacement.pair == original.pair && replacement.raw_path == original.raw_path &&
            replacement.raw_binding == original.raw_binding && replacement.raw_slot == 0 && replacement.index_slot == 1 &&
            owner->transition_count() == 1 && owner->pending(0, {}, 1).ids.empty(), "reconstruct all original raw without renumbering");
        require(owner->search({}).events.size() == 1 && owner->append(input).id == 1 && fs::is_empty(first.index()),
            "historical query and receipt preserved, exposed parent untouched");
        require(owner->rotate_slots(0, 0) != StoreStatus::Ok && fs::is_empty(first.index()), "retired index parent pin retained");
        owner.reset();
        owner = std::make_unique<VolumeEventStore>(state, raw, index, false, StoragePolicy{}, 0, true);
        require(owner->active() == replacement && owner->rotate_slots(0, 0) != StoreStatus::Ok &&
            fs::is_empty(first.index()), "retired parent pin survives restart");
        const auto next = owner->append({binding, "ssh.service", next_row, knetsentry::agent::JournalMode::Authentication, 101});
        require(next.id == 2 && next.durability == Durability::Durable && owner->index(next.id).durability == Durability::Durable,
            "new receipt after projection reconstruction");
    }
    std::cout << "UX18-F unavailable active index, exhausted pool, raw-derived reconstruction and retained parent pins: PASS\n";
}
void unavailable_pending_manifest_contract() {
    Fixture first; Fixture spare;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "pending unavailable manifest directory");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
    const std::string binding(96, 'a');
    const auto row = wire("pending-unavailable-original");
    const RawInput input{binding, "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
    {
        VolumeEventStore owner(state, raw, index, true, {}, 0, true);
        require(owner.append(input).durability == Durability::Durable && owner.index(1).durability == Durability::Durable,
            "pending manifest historical seed");
        fail_next_rename = true;
        require(owner.rotate_slots(1, 0) == StoreStatus::IoError && !fail_next_rename &&
            fs::exists(state + "/volumes.v1.pending"), "linked manifest extension interrupted");
    }
    fs::rename(first.raw(), first.raw() + "-saved");
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.active().raw_slot == 0 && owner.recover_locations() == StoreStatus::Unavailable &&
            owner.append(input).durability == Durability::None && owner.search({}).status == StoreStatus::Unavailable &&
            fs::exists(state + "/volumes.v1.pending"), "verified linked manifest deferred while raw absent");
        fs::rename(first.raw() + "-saved", first.raw());
        require(owner.recover_locations() == StoreStatus::Ok && owner.active().raw_slot == 1 &&
            owner.transition_count() == 1 && !fs::exists(state + "/volumes.v1.pending") &&
            owner.append(input).id == 1 && owner.search({}).events.size() == 1,
            "linked original manifest recovers after media return");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        const auto second = wire("pending-index-unavailable");
        require(owner.append({binding, "ssh.service", second, knetsentry::agent::JournalMode::Authentication, 101}).durability == Durability::Durable,
            "pending raw before missing-index publication");
        // index0 contains both original and active history. Remove only the
        // active projection directory so the historical pair remains valid.
        const auto original = owner.active();
        fs::rename(original.index_path, original.index_path + "-saved");
        fail_next_rename = true;
        require(owner.recover_locations() == StoreStatus::IoError && !fail_next_rename &&
            fs::exists(state + "/volumes.v1.pending"), "linked missing-index replacement interrupted");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.active().raw_slot == 1 && owner.active().index_slot == 1 && owner.transition_count() == 2 &&
            owner.search({}).events.size() == 2 && !fs::exists(state + "/volumes.v1.pending"),
            "linked replacement recovered without missing original index");
    }
    std::cout << "UX18-F linked manifest recovery across unavailable media and interrupted index reconstruction: PASS\n";
}
void volume_v2_migration_contract() {
    Fixture first; Fixture spare;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "legacy migration state directory");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
    const std::string binding(96, 'a'); const auto row = wire("migration-v2");
    const RawInput input{binding, "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
    std::string identity;
    {
        VolumeEventStore owner(state, raw, index, true, {}, 0, true);
        identity = owner.manifest_id();
        require(owner.append(input).durability == Durability::Durable && owner.index(1).durability == Durability::Durable,
            "legacy migration seed");
    }
    // Construct the exact accepted V2 encoding from the verified V3 seed.
    const auto manifest = state + "/volumes.v1";
    std::vector<std::string> lines;
    { std::ifstream stream(manifest); for (std::string line; std::getline(stream, line);) lines.push_back(line); }
    require(lines.size() >= 16 && lines[1] == "KNETSENTRY-VOLUMES-V3" && lines[4] == "1", "V3 migration fixture shape");
    std::string body = "KNETSENTRY-VOLUMES-V2\n";
    for (std::size_t n = 2; n <= 9; ++n) body += lines[n] + '\n';
    for (std::size_t n = 12; n <= 14; ++n) body += lines[n] + '\n';
    std::array<unsigned char, 32> sha{}; std::size_t count{};
    require(EVP_Q_digest(nullptr, "SHA256", nullptr, body.data(), body.size(), sha.data(), &count) == 1 && count == sha.size(),
        "legacy manifest checksum");
    std::string hex;
    constexpr std::string_view digits = "0123456789abcdef";
    for (const auto byte : sha) { hex += digits[byte >> 4U]; hex += digits[byte & 15U]; }
    { std::ofstream stream(manifest, std::ios::trunc); stream << hex << '\n' << body; }
    {
        fail_next_rename = true;
        bool interrupted = false;
        try { VolumeEventStore owner(state, raw, index, false, {}, 0, true); }
        catch (const std::runtime_error&) { interrupted = true; }
        require(interrupted && !fail_next_rename && fs::exists(state + "/volumes.v1.pending"), "legacy migration publication interrupted");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.manifest_id() == identity && owner.append(input).id == 1 && owner.search({}).events.size() == 1 &&
            !owner.active().raw_binding.empty() && !fs::exists(state + "/volumes.v1.pending"), "legacy V2 migration verified without ID change");
    }
    std::cout << "UX18-F verified V2 migration and interrupted binding publication: PASS\n";
}
// Exercise the real legacy format at its historical journal ceiling. The
// synthetic prefix is a metadata migration fixture, not 4096 physical rotations.
void paged_transition_contract() {
    Fixture first, second;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "paged journal state");
    const std::vector<std::string> raw{first.raw(), second.raw()}, index{first.index(), second.index()};
    const auto row = wire("ux18g-original-receipt");
    const RawInput input{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
    std::string identity;
    {
        VolumeEventStore owner(state, raw, index, true, {}, 0, true);
        identity = owner.manifest_id();
        require(owner.append(input).id == 1 && owner.index(1).durability == Durability::Durable, "paged history seed");
    }
    const auto manifest = state + "/volumes.v1";
    const auto read = [](const auto& path) { std::ifstream file(path, std::ios::binary); require(file.good(), "journal fixture read"); std::ostringstream contents; contents << file.rdbuf(); return contents.str(); };
    const auto write = [](const auto& path, const std::string& bytes) { std::ofstream file(path, std::ios::binary | std::ios::trunc); file << bytes; require(file.good(), "journal fixture write"); file.close(); require(chmod(fs::path(path).c_str(), 0600) == 0, "journal fixture mode"); };
    std::vector<std::string> lines;
    { std::ifstream file(manifest); for (std::string line; std::getline(file, line);) lines.push_back(line); }
    require(lines.size() >= 16 && lines[1] == "KNETSENTRY-VOLUMES-V3" && lines[4] == "1" && lines[14] == "0", "legacy transition shape");
    lines[14] = "4096";
    std::string body;
    std::vector<VolumeTransition> expected;
    for (std::size_t n = 1; n < lines.size(); ++n) {
        body += lines[n] + '\n';
        if (n == 14) for (std::size_t k = 0; k < 4096; ++k) {
            const auto slot = (k + 1) % 2;
            expected.push_back({slot, 0}); body += std::to_string(slot) + "\n0\n";
        }
    }
    std::array<unsigned char, 32> sha{}; std::size_t length{};
    require(EVP_Q_digest(nullptr, "SHA256", nullptr, body.data(), body.size(), sha.data(), &length) == 1 && length == sha.size(), "legacy transition checksum");
    std::string hex;
    constexpr std::string_view digits = "0123456789abcdef";
    for (const auto byte : sha) { hex += digits[byte >> 4U]; hex += digits[byte & 15U]; }
    write(manifest, hex + '\n' + body);
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.transition_count() == 4096 && owner.transitions(4095, 1) == std::vector<VolumeTransition>{{0, 0}}, "legacy ceiling readable");
        fail_next_rename = true;
        require(owner.rotate_slots(1, 0) == StoreStatus::IoError && !fail_next_rename && fs::exists(manifest + ".pending"), "paged transition interrupted commit");
    }
    expected.push_back({1, 0});
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.transition_count() == 4097 && owner.manifest_id() == identity && owner.active().raw_slot == 1 &&
            !fs::exists(manifest + ".pending"), "paged legacy prefix plus new transition recovered");
        require(owner.append(input).id == 1 && owner.search({}).events.size() == 1, "paged migration preserves receipt and global identity");
        require(owner.rotate_slots(0, 1) == StoreStatus::Ok && owner.transition_count() == 4098, "append above legacy transition ceiling");
        expected.push_back({0, 1});
        for (std::size_t after = 0; after < expected.size();) {
            const auto page = owner.transitions(after, 32);
            require(!page.empty() && page.size() <= 32 && std::equal(page.begin(), page.end(), expected.begin() + static_cast<std::ptrdiff_t>(after)), "exact paged history");
            after += page.size();
        }
        require(owner.transitions(expected.size(), 32).empty() && read(manifest).size() < body.size(), "bounded transition head and terminal cursor");
        // A historical page is authenticated against its parent path; its
        // corruption must not be interpreted as an empty successful page.
        fs::path leaf;
        for (const auto& file : fs::directory_iterator(state + "/transition-history")) {
            if (read(file.path()).starts_with("KNETSENTRY-TRANSITIONS-1\n0\n0\n")) { leaf = file.path(); break; }
        }
        require(!leaf.empty(), "old history leaf");
        const auto original = read(leaf);
        write(leaf, original + "x");
        bool refused = false;
        try { static_cast<void>(owner.transitions(0, 1)); } catch (...) { refused = true; }
        require(refused, "corrupt history page refused");
        write(leaf, original);
        require(owner.transitions(0, 1) == std::vector<VolumeTransition>{{1, 0}}, "restored history page");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.transition_count() == expected.size() && owner.transitions(4096, 32) == std::vector<VolumeTransition>{{1, 0}, {0, 1}} &&
            owner.append(input).id == 1, "paged journal restart and exact retry");
    }
    fs::path leaf;
    for (const auto& file : fs::directory_iterator(state + "/transition-history")) {
        if (read(file.path()).starts_with("KNETSENTRY-TRANSITIONS-1\n0\n0\n")) { leaf = file.path(); break; }
    }
    require(!leaf.empty(), "restart historical leaf");
    const auto original = read(leaf);
    fs::remove(leaf);
    bool refused = false;
    try { VolumeEventStore owner(state, raw, index, false, {}, 0, true); } catch (const std::runtime_error&) { refused = true; }
    require(refused, "missing referenced history page refuses restart");
    write(leaf, original);
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.transition_count() == expected.size(), "original journal restoration");
    }
    std::cout << "UX18-G paged transition migration, ceiling crossing, interruption and corruption refusal: PASS\n";
}
void generation_catalog_contract() {
    Fixture first, second;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "generation catalog state");
    const std::vector<std::string> raw{first.raw(), second.raw()}, index{first.index(), second.index()};
    const auto manifest = state + "/volumes.v1";
    const auto objects = state + "/transition-history";
    const auto read = [](const auto& path) { std::ifstream file(path, std::ios::binary); require(file.good(), "catalog read"); std::ostringstream contents; contents << file.rdbuf(); return contents.str(); };
    const auto write = [](const auto& path, const std::string& bytes) { std::ofstream file(path, std::ios::binary | std::ios::trunc); file << bytes; require(file.good(), "catalog write"); file.close(); require(chmod(fs::path(path).c_str(), 0600) == 0, "catalog file mode"); };
    const auto checked = [](const std::string& body) {
        std::array<unsigned char, 32> sha{}; std::size_t length{};
        require(EVP_Q_digest(nullptr, "SHA256", nullptr, body.data(), body.size(), sha.data(), &length) == 1 && length == sha.size(), "catalog manifest checksum");
        std::string hex;
        constexpr std::string_view digits = "0123456789abcdef";
        for (const auto byte : sha) { hex += digits[byte >> 4U]; hex += digits[byte & 15U]; }
        return hex + '\n' + body;
    };
    // Follow the committed catalog root, not an arbitrary obsolete object
    // left behind by a prior version of the record.
    const auto first_record = [&] {
        std::istringstream manifest_stream(read(manifest));
        std::string hash;
        for (unsigned n = 0; n < 7; ++n) require(static_cast<bool>(std::getline(manifest_stream, hash)), "catalog manifest root");
        for (;;) {
            std::istringstream page(read(objects + '/' + hash));
            std::string domain, level, offset;
            require(static_cast<bool>(std::getline(page, domain)) && domain == "KNETSENTRY-GENERATION-CATALOG-1" &&
                static_cast<bool>(std::getline(page, level)) && static_cast<bool>(std::getline(page, offset)) && offset == "0" &&
                static_cast<bool>(std::getline(page, hash)), "catalog first record path");
            if (level == "0") return fs::path(objects + '/' + hash);
        }
    };
    const auto row = wire("ux18g1-catalog-receipt");
    const RawInput input{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
    std::vector<VolumeGeneration> generations;
    std::string identity;
    {
        VolumeEventStore owner(state, raw, index, true, {}, 0, true);
        identity = owner.manifest_id(); generations.push_back(owner.active());
        require(owner.append(input).id == 1 && owner.index(1).durability == Durability::Durable, "catalog original seed");
        require(owner.rotate_slots(1, 1) == StoreStatus::Ok, "first catalog rotation");
        generations.push_back(owner.active());
    }
    std::vector<std::string> lines;
    { std::ifstream f(manifest); for (std::string line; std::getline(f, line);) lines.push_back(line); }
    require(lines.size() > 12 && lines[1] == "KNETSENTRY-VOLUMES-V5" && lines[4] == "B" && lines[5] == "2", "V5 compact shape");
    // A checksummed catalog can still be semantically invalid. Recompute all
    // digests after introducing duplicate pair/path identities and require
    // the configured startup uniqueness pass to reject before opening pairs.
    const auto saved_manifest = read(manifest);
    const auto split_lines = [](const std::string& value) {
        std::vector<std::string> out; std::istringstream stream(value);
        for (std::string line; std::getline(stream, line);) out.push_back(line);
        return out;
    };
    const auto join_lines = [](const std::vector<std::string>& value, std::size_t start = 0) {
        std::string out;
        for (std::size_t n = start; n < value.size(); ++n) out += value[n] + '\n';
        return out;
    };
    const auto write_object = [&](const std::vector<std::string>& value) {
        const auto bytes = join_lines(value);
        const auto hash = checked(bytes).substr(0, 64);
        write(objects + '/' + hash, bytes);
        return hash;
    };
    const auto base_page = split_lines(read(objects + '/' + lines.at(6)));
    const auto first_entry = split_lines(read(objects + '/' + base_page.at(3)));
    const auto second_entry = split_lines(read(objects + '/' + base_page.at(4)));
    for (const bool duplicate_pair : {true, false}) {
        auto page = base_page;
        if (duplicate_pair) {
            auto altered = second_entry; altered.at(6) = first_entry.at(6);
            page.at(4) = write_object(altered);
        } else {
            // Alter the first record, preserving the active role in the journal.
            auto altered = first_entry;
            altered.at(2) = second_entry.at(2); altered.at(4) = second_entry.at(4);
            altered.at(7) = second_entry.at(7);
            page.at(3) = write_object(altered);
        }
        auto control = lines; control.at(6) = write_object(page);
        write(manifest, checked(join_lines(control, 1)));
        bool rejected = false;
        try { VolumeEventStore owner(state, raw, index, false, {}, 0, true); }
        catch (const std::runtime_error&) { rejected = true; }
        require(rejected, duplicate_pair ? "checksummed duplicate pair refuses startup" : "checksummed duplicate raw path refuses startup");
        write(manifest, saved_manifest);
    }
    const auto compact_size = read(manifest).size();
    std::string body = "KNETSENTRY-VOLUMES-V4\n" + lines[2] + '\n' + lines[3] + "\nB\n2\n";
    for (const auto& e : generations) body += std::to_string(e.raw_slot) + '\n' + std::to_string(e.index_slot) + '\n' +
        e.raw_path + '\n' + e.index_path + '\n' + e.pair + '\n' + e.raw_binding + '\n' + e.index_binding + '\n';
    for (std::size_t n = 7; n < lines.size(); ++n) body += lines[n] + '\n';
    write(manifest, checked(body));
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.active() == generations.back() && owner.append(input).id == 1, "legacy V4 generation read");
        fail_next_rename = true;
        require(owner.rotate_slots(0, 0) == StoreStatus::IoError && !fail_next_rename && fs::exists(manifest + ".pending"), "V4 catalog migration interrupted");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.transition_count() == 2 && owner.active().raw_slot == 0 && !fs::exists(manifest + ".pending"), "V5 linked catalog migration recovered");
        for (std::size_t n = 3; n < 34; ++n)
            require(owner.rotate_slots(n % 2, n % 2) == StoreStatus::Ok, "catalog radix boundary actual rotation");
        require(owner.transition_count() == 33 && owner.manifest_id() == identity && owner.append(input).id == 1 &&
            owner.search({}).events.size() == 1 && read(manifest).size() <= compact_size + 8, "compact manifest at 34 real generations");
        const auto record = first_record();
        const auto original = read(record);
        write(record, original + "x");
        require(owner.search({}).status != StoreStatus::Ok && owner.append(input).durability == Durability::None, "catalog corruption refuses query and receipt");
        write(record, original);
        require(owner.search({}).events.size() == 1, "catalog restoration");
    }
    const auto record = first_record();
    const auto original = read(record);
    fs::remove(record);
    bool refused = false;
    try { VolumeEventStore owner(state, raw, index, false, {}, 0, true); } catch (const std::runtime_error&) { refused = true; }
    require(refused, "missing referenced catalog record refuses restart");
    write(record, original);
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.transition_count() == 33 && owner.append(input).id == 1 && owner.search({}).events.size() == 1, "catalog restart and exact retry");
    }
    std::cout << "UX18-G.1 persistent generation catalog, V4 migration, radix boundary and corruption refusal: PASS\n";
    std::cout << "UX18-G.4 streamed startup duplicate pair and path refusal: PASS\n";
}
void legacy_seal_migration_contract() {
    Fixture first, spare;
    const auto state = first.root + "/manifest", manifest = state + "/volumes.v1";
    require(mkdir(state.c_str(), 0700) == 0, "legacy seal state");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
    const std::string binding(96, 'a'); const auto row = wire("legacy-seal-receipt");
    const RawInput input{binding, "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100};
    VolumeGeneration old, current;
    {
        VolumeEventStore owner(state, raw, index, true, {}, 0, true);
        old = owner.active();
        require(owner.append(input).id == 1 && owner.index(1).durability == Durability::Durable, "legacy seal seed");
        require(owner.rotate_slots(1, 1) == StoreStatus::Ok, "legacy seal handoff");
        current = owner.active();
    }
    // Build a real V4 predecessor with the same two evidence directories and
    // transition root. V4 has no representation for a committed seal.
    std::vector<std::string> lines;
    { std::ifstream file(manifest); for (std::string line; std::getline(file, line);) lines.push_back(line); }
    require(lines.size() > 12 && lines[1] == "KNETSENTRY-VOLUMES-V5" && lines[4] == "B" && lines[5] == "2", "legacy seal manifest shape");
    std::string body = "KNETSENTRY-VOLUMES-V4\n" + lines[2] + '\n' + lines[3] + "\nB\n2\n";
    for (const auto& e : {old, current}) body += std::to_string(e.raw_slot) + '\n' + std::to_string(e.index_slot) + '\n' +
        e.raw_path + '\n' + e.index_path + '\n' + e.pair + '\n' + e.raw_binding + '\n' + e.index_binding + '\n';
    for (std::size_t n = 7; n < lines.size(); ++n) body += lines[n] + '\n';
    std::array<unsigned char, 32> sha{}; std::size_t length{};
    require(EVP_Q_digest(nullptr, "SHA256", nullptr, body.data(), body.size(), sha.data(), &length) == 1 && length == sha.size(), "legacy seal checksum");
    std::string hex; constexpr std::string_view digits = "0123456789abcdef";
    for (const auto byte : sha) { hex += digits[byte >> 4U]; hex += digits[byte & 15U]; }
    { std::ofstream file(manifest, std::ios::trunc); file << hex << '\n' << body; require(file.good(), "legacy seal manifest"); }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        fail_next_rename = true;
        require(owner.recover_locations() == StoreStatus::IoError && !fail_next_rename && fs::exists(manifest + ".pending") &&
            owner.append(input).durability == Durability::None, "legacy seal-only publication interrupted without ACK");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(!fs::exists(manifest + ".pending") && owner.transition_count() == 1 && owner.active() == current &&
            owner.append(input).id == 1 && owner.search({}).events.size() == 1, "seal-only linked recovery preserves history without rotation");
        // A separate pair lease proves that the old store was released by the
        // recovery publication; while that lease exists history must fail closed.
        SplitStorageConfig historical{inspect_storage_location(old.raw_path, true), inspect_storage_location(old.index_path, true), {}, 0, old.pair};
        historical.head_reserve = true;
        { SplitEventStore competing(historical, SplitOpenMode::Existing);
          require(owner.search({}).status != StoreStatus::Ok, "sealed legacy pair released and reacquisition required"); }
        require(owner.search({}).events.size() == 1, "legacy seal lease recovery");
    }
    std::cout << "UX18-G.2 legacy seal-only publication, interrupted recovery and lease release: PASS\n";
}
void bounded_generation_ownership_contract() {
    Fixture first, spare;
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "bounded generation state");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
    const std::string binding(96, 'a');
    const auto row = wire("ux18g2-first-receipt"), late = wire("ux18g2-late-receipt");
    const auto input = [&](std::string_view bytes) { return RawInput{binding, "ssh.service", bytes,
        knetsentry::agent::JournalMode::Authentication, 100}; };
    const auto count_fds = [] {
        std::size_t count{};
        for (const auto& entry : fs::directory_iterator("/proc/self/fd")) { static_cast<void>(entry); ++count; }
        return count;
    };
    struct LimitGuard {
        struct rlimit original{};
        LimitGuard() {
            require(getrlimit(RLIMIT_NOFILE, &original) == 0 && original.rlim_cur >= 32, "read ordinary descriptor limit");
            auto limit = original; limit.rlim_cur = 32;
            require(setrlimit(RLIMIT_NOFILE, &limit) == 0, "bounded descriptor fixture");
        }
        ~LimitGuard() { static_cast<void>(setrlimit(RLIMIT_NOFILE, &original)); }
    } limit;
    const auto before = count_fds();
    std::size_t peak = before;
    VolumeGeneration old, distant;
    EventId last{};
    std::string identity;
    {
        VolumeEventStore owner(state, raw, index, true, {}, 0, true);
        old = owner.active(); identity = owner.manifest_id();
        fs::copy_file(old.raw_path + "/head", first.root + "/empty-head");
        fs::copy_file(old.index_path + "/projection.sqlite3", first.root + "/empty-index");
        require(owner.append(input(row)).id == 1 && owner.index(1).durability == Durability::Durable, "sealed original seed");
        // Actual durable handoffs, not synthetic catalog entries. The descriptor
        // budget is far smaller than two FDs per retained generation.
        for (std::size_t n = 1; n <= 130; ++n) {
            require(owner.rotate_slots(n % 2, n % 2) == StoreStatus::Ok, "real rollover beyond former generation ceiling");
            peak = std::max(peak, count_fds());
            if (n == 100) distant = owner.active();
            if (n == 128) {
                const auto committed = owner.append(input(late)); last = committed.id;
                require(last == 128 * StoragePolicy::record_ceiling + 1 && committed.durability == Durability::Durable &&
                    owner.index(last).durability == Durability::Durable, "wide global evidence ID");
            }
        }
        require(owner.transition_count() == 130 && owner.search({}).events.size() == 2 &&
            owner.append(input(row)).id == 1 && owner.append(input(late)).id == last, "sealed history exact receipt replay");
        require(peak <= before + 6, "resident descriptors independent of generation count");
        StoreStatus recovery{};
        const auto cycle = owner.recover_capacity(recovery);
        require(recovery == StoreStatus::Ok && cycle.status == StoreStatus::Ok && cycle.value &&
            cycle.value->usage.pending == 0, "catalog-backed manager recovery capacity");
        // Routine maintenance must not attempt every historical owner in one
        // tick. The distant pair is outside the first 16-record slice.
        EventId next_pending{};
        SplitStorageConfig far_pair{inspect_storage_location(distant.raw_path, true), inspect_storage_location(distant.index_path, true), {}, 0, distant.pair};
        far_pair.head_reserve = true;
        {
            SplitEventStore competing(far_pair, SplitOpenMode::Existing);
            auto maintenance = owner.maintain_capacity(recovery, next_pending);
            require(recovery == StoreStatus::Ok && maintenance.status == StoreStatus::Ok && next_pending == 0,
                "bounded scrub does not open a distant pair in its first tick");
            require(owner.search({}).status != StoreStatus::Ok, "explicit complete history still verifies distant pair");
            bool detected = false;
            for (unsigned step = 0; step < 9; ++step) {
                maintenance = owner.maintain_capacity(recovery, next_pending);
                if (recovery != StoreStatus::Ok) { detected = true; break; }
            }
            require(detected && owner.append(input(row)).durability == Durability::None,
                "bounded scrub detects distant lock and blocks ACK after known fault");
        }
        // Recovery requires an entire clean sweep, not merely passing a
        // different slice after the failed one.
        require(owner.maintain_capacity(recovery, next_pending).status != StoreStatus::Ok,
            "known scrub fault remains sticky after original lock release");
        bool restored = false;
        for (unsigned step = 0; step < 20; ++step) {
            const auto maintenance = owner.maintain_capacity(recovery, next_pending);
            if (recovery == StoreStatus::Ok && maintenance.status == StoreStatus::Ok) { restored = true; break; }
        }
        require(restored && owner.append(input(row)).id == 1, "complete clean scrub restores durable retry");
        // A conflicting independent pair owner must not be read through without a lock.
        SplitStorageConfig historical{inspect_storage_location(old.raw_path, true), inspect_storage_location(old.index_path, true), {}, 0, old.pair};
        historical.head_reserve = true;
        {
            SplitEventStore competing(historical, SplitOpenMode::Existing);
            require(owner.append(input(row)).durability == Durability::None && owner.search({}).status != StoreStatus::Ok,
                "busy historical pair refuses receipt and complete history");
        }
        require(owner.append(input(row)).id == 1, "lease reacquired after contention");
        // Roll back both authoritative files to a previously consistent empty
        // pair while keeping directory inodes and store.id unchanged.
        fs::rename(old.raw_path + "/event-1.raw", first.root + "/retained-event");
        fs::rename(old.raw_path + "/head", first.root + "/retained-head");
        fs::rename(old.index_path + "/projection.sqlite3", first.root + "/retained-index");
        fs::copy_file(first.root + "/empty-head", old.raw_path + "/head");
        fs::copy_file(first.root + "/empty-index", old.index_path + "/projection.sqlite3");
        require(owner.append(input(row)).durability == Durability::None && owner.search({}).status != StoreStatus::Ok &&
            owner.raw(1).status != StoreStatus::Ok && owner.recover_locations() != StoreStatus::Ok, "coherent historical rollback refused after eviction");
        const auto refused = owner.recover_capacity(recovery);
        require(recovery != StoreStatus::Ok && refused.status != StoreStatus::Ok && !refused.value,
            "combined cycle refuses corrupt historical evidence");
    }
    require(count_fds() == before, "all volume descriptors closed");
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.manifest_id() == identity && owner.transition_count() == 130 &&
            owner.append(input(row)).durability == Durability::None && owner.search({}).status != StoreStatus::Ok,
            "coherent historical rollback refused after restart");
        fs::remove(old.raw_path + "/head"); fs::remove(old.index_path + "/projection.sqlite3");
        fs::rename(first.root + "/retained-event", old.raw_path + "/event-1.raw");
        fs::rename(first.root + "/retained-head", old.raw_path + "/head");
        fs::rename(first.root + "/retained-index", old.index_path + "/projection.sqlite3");
        require(owner.recover_locations() == StoreStatus::Ok && owner.append(input(row)).id == 1 &&
            owner.append(input(late)).id == last && owner.index(last).status == StoreStatus::ExactRetry &&
            owner.search({}).events.size() == 2 && owner.pending(0, {}, 1).ids.empty(), "restored sealed history and stable IDs");
        StoreStatus recovery{};
        const auto cycle = owner.recover_capacity(recovery);
        require(recovery == StoreStatus::Ok && cycle.status == StoreStatus::Ok && cycle.value &&
            cycle.value->usage.pending == 0, "combined cycle recovers original history");
        const auto pending_input = wire("ux18g4-active-pending");
        const auto active_receipt = owner.append(input(pending_input));
        EventId next_pending{};
        const auto maintenance = owner.maintain_capacity(recovery, next_pending);
        require(active_receipt.durability == Durability::Durable && recovery == StoreStatus::Ok &&
            maintenance.status == StoreStatus::Ok && maintenance.value && maintenance.value->usage.pending == 1 &&
            next_pending == active_receipt.id && owner.index(next_pending).durability == Durability::Durable,
            "maintenance resolves only the verified active pending row");
        require(count_fds() <= before + 6, "bounded descriptors after restart");
    }
    require(count_fds() == before, "descriptor cleanup after restart");
    std::cout << "UX18-G.2 131 real generations, sealed rollback refusal and bounded descriptors: PASS (idle baseline "
        << before << ", peak after handoff " << peak << ", RLIMIT_NOFILE 32)\n";
    std::cout << "UX18-G.4 catalog-backed ownership and combined recovery capacity: PASS\n";
    std::cout << "UX18-G.4 bounded routine scrub, sticky fault and active pending resolution: PASS\n";
}
void persistent_receipt_index_contract() {
    Fixture first, spare;
    const auto state = first.root + "/manifest", manifest = state + "/volumes.v1", objects = state + "/transition-history/";
    require(mkdir(state.c_str(), 0700) == 0, "receipt index state");
    const std::vector<std::string> raw{first.raw(), spare.raw()}, index{first.index(), spare.index()};
    const std::string binding(96, 'a'), other_binding = std::string(32, 'b') + std::string(64, 'a');
    const auto a = wire("receipt-tree-a"), b = wire("receipt-tree-b"), c = wire("receipt-tree-c"), d = wire("receipt-tree-d");
    const auto input = [&](std::string_view row) { return RawInput{binding, "ssh.service", row, knetsentry::agent::JournalMode::Authentication, 100}; };
    const auto lines = [](const std::string& bytes) {
        std::vector<std::string> out; std::istringstream f(bytes);
        for (std::string line; std::getline(f, line);) out.push_back(line);
        return out;
    };
    const auto read = [](const std::string& path) { std::ifstream f(path, std::ios::binary); require(f.good(), "receipt object read"); std::ostringstream out; out << f.rdbuf(); return out.str(); };
    const auto write = [](const std::string& path, const std::string& bytes) { std::ofstream f(path, std::ios::binary | std::ios::trunc); f << bytes; require(f.good(), "receipt object write"); f.close(); require(chmod(path.c_str(), 0600) == 0, "receipt object mode"); };
    const auto checksum = [](const std::string& body) {
        std::array<unsigned char, 32> sha{}; std::size_t length{};
        require(EVP_Q_digest(nullptr, "SHA256", nullptr, body.data(), body.size(), sha.data(), &length) == 1 && length == sha.size(), "receipt checksum");
        std::string hex; constexpr std::string_view digits = "0123456789abcdef";
        for (const auto byte : sha) { hex += digits[byte >> 4U]; hex += digits[byte & 15U]; }
        return hex;
    };
    const auto join = [](const std::vector<std::string>& rows) { std::string out; for (const auto& row : rows) out += row + '\n'; return out; };
    const auto root_record = [&] {
        const auto m = lines(read(manifest));
        const auto page = lines(read(objects + m.at(6)));
        require(page.at(0) == "KNETSENTRY-GENERATION-CATALOG-1" && page.at(1) == "0" && page.size() == 6, "three-generation receipt catalog");
        return lines(read(objects + page.at(4)));
    };
    VolumeGeneration old;
    EventId bid{}, cid{};
    std::uint64_t revision{};
    {
        VolumeEventStore owner(state, raw, index, true, {}, 0, true);
        old = owner.active();
        require(owner.append(input(a)).id == 1 && owner.index(1).durability == Durability::Durable, "first receipt tree seed");
        require(owner.rotate_slots(1, 1) == StoreStatus::Ok, "first receipt tree publication");
        bid = owner.append(input(b)).id;
        require(bid == StoragePolicy::record_ceiling + 1 && owner.index(bid).durability == Durability::Durable, "second receipt tree seed");
        require(owner.rotate_slots(0, 0) == StoreStatus::Ok, "branch receipt tree publication");
        cid = owner.append(input(c)).id;
        require(cid == 2 * StoragePolicy::record_ceiling + 1 && owner.index(cid).durability == Durability::Durable, "active receipt tree seed");
        const auto record = root_record();
        require(record.size() == 12 && record.at(0) == "KNETSENTRY-GENERATION-3" && record.at(11) == "2", "committed cumulative root/count");
        const auto root = objects + record.at(10), original = read(root);
        require(lines(original).at(1) == "B", "two keys create radix branch");
        require(original.find("receipt-tree-a") == original.npos && original.find(binding) == original.npos, "receipt tree stores no plaintext source cursor/binding");
        SplitStorageConfig historical{inspect_storage_location(old.raw_path, true), inspect_storage_location(old.index_path, true), {}, 0, old.pair};
        historical.head_reserve = true;
        {
            SplitEventStore competing(historical, SplitOpenMode::Existing);
            require(owner.append(input(b)).id == bid && owner.append(input(a)).durability == Durability::None && owner.search({}).status != StoreStatus::Ok,
                "targeted receipt lookup does not open unrelated locked pair");
        }
        require(owner.append(input(a)).id == 1 && owner.append(input(b)).id == bid, "both historical receipts routed");
        auto conflict = input(a); const auto changed = std::string(32, 'a') + std::string(64, 'b'); conflict.binding = changed;
        require(owner.append(conflict).status == StoreStatus::Conflict, "same endpoint/cursor changed binding conflicts");
        write(root, original + "x");
        require(owner.append(input(a)).durability == Durability::None && owner.append(input(d)).durability == Durability::None, "corrupt receipt root never permits false absence");
        write(root, original);
        require(owner.recover_locations() == StoreStatus::Ok, "verified receipt root recovery");
        // Remove the leaf on the exact requested path; retain the valid root.
        const auto branch = lines(original);
        const auto key = checksum("KNETSENTRY-RECEIPT-KEY-1\n" + binding.substr(0, 32) + "\nreceipt-tree-a");
        constexpr std::string_view digits = "0123456789abcdef";
        const auto child = branch.at(3 + digits.find(key.at(branch.at(2).size())));
        require(child != "-", "receipt leaf path");
        const auto leaf_path = objects + child, leaf = read(leaf_path);
        fs::remove(leaf_path);
        require(!owner.inspect_sealed_receipt(input(a)).value, "missing commitment refuses comparison");
        require(owner.append(input(a)).durability == Durability::None, "missing referenced receipt leaf refuses retry");
        require(owner.append(input(d)).durability == Durability::None, "known receipt fault blocks unrelated admission");
        write(leaf_path, leaf);
        require(owner.recover_locations() == StoreStatus::Ok && owner.append(input(a)).id == 1, "receipt tree restoration");
        const auto distinct = owner.append({other_binding, "ssh.service", a, knetsentry::agent::JournalMode::Authentication, 100});
        require(distinct.id == cid + 1 && distinct.durability == Durability::Durable, "different endpoint may reuse native cursor");
        const auto pending = owner.pending(0, {}, 1);
        require(pending.status == StoreStatus::Ok && pending.ids == std::vector<EventId>{distinct.id} && !pending.more, "pending cursor with sealed history");
        require(owner.index(distinct.id).durability == Durability::Durable && owner.pending(0, pending.revision, 1).status == StoreStatus::Stale, "pending revision invalidates on index");
        SearchQuery q; q.limit = 1;
        auto page = owner.search(q); revision = page.revision;
        for (const auto expected : {EventId{1}, bid, cid, distinct.id}) {
            require(page.status == StoreStatus::Ok && page.events.size() == 1 && page.events.front().id == expected && page.more == (expected != distinct.id), "ascending cross-generation cursor");
            q.after = expected; q.revision = page.revision; page = owner.search(q);
        }
        q.after = 0; q.descending = true;
        page = owner.search(q);
        for (const auto expected : {distinct.id, cid, bid, EventId{1}}) {
            require(page.status == StoreStatus::Ok && page.events.size() == 1 && page.events.front().id == expected && page.more == (expected != 1), "descending cross-generation cursor");
            q.after = expected; q.revision = page.revision; page = owner.search(q);
        }
    }
    // Downgrade only the synthetic test metadata to the exact G.2 record shape.
    // Reopen must migrate from verified raw evidence, not trust orphan trie pages.
    auto m = lines(read(manifest)); auto page = lines(read(objects + m.at(6)));
    for (std::size_t n = 3; n < 5; ++n) {
        auto record = lines(read(objects + page.at(n)));
        require(record.at(0) == "KNETSENTRY-GENERATION-3", "migration predecessor record");
        record[0] = "KNETSENTRY-GENERATION-2"; record.resize(10);
        const auto body = join(record); page[n] = checksum(body); write(objects + page[n], body);
    }
    const auto page_body = join(page); m[6] = checksum(page_body); write(objects + m[6], page_body);
    m.erase(m.begin()); const auto manifest_body = join(m); write(manifest, checksum(manifest_body) + '\n' + manifest_body);
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(owner.append(input(a)).id == 1, "legacy sealed receipt fallback");
        fail_next_rename = true;
        require(owner.recover_locations() == StoreStatus::IoError && !fail_next_rename && fs::exists(manifest + ".pending") &&
            owner.append(input(d)).durability == Durability::None, "interrupted receipt-only migration blocks ACK");
    }
    {
        VolumeEventStore owner(state, raw, index, false, {}, 0, true);
        require(!fs::exists(manifest + ".pending") && owner.transition_count() == 2 && root_record().at(0) == "KNETSENTRY-GENERATION-3" &&
            owner.append(input(a)).id == 1 && owner.append(input(b)).id == bid && owner.search({}).revision == revision,
            "receipt-only linked migration preserves revision, history and IDs");
    }
    // Reconstruct the exact V1 encoding of a single-leaf pending publication.
    {
        Fixture legacy, next;
        const auto dir = legacy.root + "/legacy-receipts", mf = dir + "/volumes.v1", hist = dir + "/transition-history/";
        require(mkdir(dir.c_str(), 0700) == 0, "legacy proof state");
        const std::vector<std::string> rp{legacy.raw(), next.raw()}, ip{legacy.index(), next.index()};
        {
            VolumeEventStore owner(dir, rp, ip, true, {}, 0, true);
            require(owner.append(input(a)).id == 1 && owner.index(1).durability == Durability::Durable, "legacy receipt seed");
            fail_manifest_rename = true;
            require(owner.rotate_slots(1, 1) == StoreStatus::IoError && !fail_manifest_rename, "legacy pending publication fixture");
        }
        auto pending = lines(read(mf + ".pending"));
        auto cat = lines(read(hist + pending.at(6)));
        auto gen = lines(read(hist + cat.at(3)));
        auto leaf = lines(read(hist + gen.at(10)));
        require(leaf.at(0) == "KNETSENTRY-RECEIPT-NODE-2" && leaf.size() == 5, "V2 leaf shape");
        leaf[0] = "KNETSENTRY-RECEIPT-NODE-1"; leaf.resize(4);
        const auto legacy_leaf = join(leaf); gen[10] = checksum(legacy_leaf); write(hist + gen[10], legacy_leaf);
        const auto legacy_gen = join(gen); cat[3] = checksum(legacy_gen); write(hist + cat[3], legacy_gen);
        const auto legacy_cat = join(cat); pending[6] = checksum(legacy_cat); write(hist + pending[6], legacy_cat);
        pending.erase(pending.begin()); const auto body = join(pending); write(mf + ".pending", checksum(body) + '\n' + body);
        {
            VolumeEventStore owner(dir, rp, ip, false, {}, 0, true);
            require(!fs::exists(mf + ".pending") && owner.append(input(a)).id == 1 &&
                owner.inspect_sealed_receipt(input(a)).status == StoreStatus::Unavailable, "V1 pending recovery, no unsupported proof");
            const auto id = owner.append(input(b)).id;
            require(id == StoragePolicy::record_ceiling + 1 && owner.index(id).durability == Durability::Durable &&
                owner.rotate_slots(0, 0) == StoreStatus::Ok, "mixed legacy and new trie");
            const auto proof = owner.inspect_sealed_receipt(input(b));
            require(proof.value && proof.value->id == id && proof.value->matches && owner.append(input(a)).id == 1,
                "mixed leaf compatibility");
        }
        {
            VolumeEventStore owner(dir, rp, ip, false, {}, 0, true);
            const auto proof = owner.inspect_sealed_receipt(input(b));
            require(proof.value && proof.value->matches && owner.inspect_sealed_receipt(input(a)).status == StoreStatus::Unavailable,
                "mixed trie restart");
            require(owner.backfill_sealed_receipts(2) == StoreStatus::Invalid, "active backfill refused");
            require(owner.set_handoff(VolumeHandoff{1, 1}) == StoreStatus::Ok &&
                owner.backfill_sealed_receipts(0) == StoreStatus::Unavailable &&
                owner.set_handoff(std::nullopt) == StoreStatus::Ok, "queued handoff backfill refusal");
            fail_manifest_rename = true;
            require(owner.backfill_sealed_receipts(0) == StoreStatus::IoError && !fail_manifest_rename &&
                fs::exists(mf + ".pending") && !owner.inspect_sealed_receipt(input(a)).value &&
                owner.append(input(d)).durability == Durability::None, "interrupted backfill blocks proof and ACK");
        }
        // A self-consistent but incorrect candidate commitment must not recover.
        const auto good_pending = read(mf + ".pending");
        auto bad = lines(good_pending);
        auto bad_cat = lines(read(hist + bad.at(6)));
        auto bad_gen = lines(read(hist + bad_cat.at(3)));
        require(bad_gen.at(0) == "KNETSENTRY-GENERATION-4" && bad_gen.size() == 13, "backfill record shape");
        auto bad_leaf = lines(read(hist + bad_gen.at(12)));
        bad_leaf.at(4) = std::string(64, 'f');
        const auto bad_leaf_body = join(bad_leaf); bad_gen[12] = checksum(bad_leaf_body); write(hist + bad_gen[12], bad_leaf_body);
        const auto bad_gen_body = join(bad_gen); bad_cat[3] = checksum(bad_gen_body); write(hist + bad_cat[3], bad_gen_body);
        const auto bad_cat_body = join(bad_cat); bad[6] = checksum(bad_cat_body); write(hist + bad[6], bad_cat_body);
        bad.erase(bad.begin()); const auto bad_body = join(bad); write(mf + ".pending", checksum(bad_body) + '\n' + bad_body);
        const auto old_manifest = read(mf);
        bool rejected = false;
        try { VolumeEventStore owner(dir, rp, ip, false, {}, 0, true); }
        catch (const std::runtime_error&) { rejected = true; }
        require(rejected && read(mf) == old_manifest && fs::exists(mf + ".pending"), "forged backfill pending refusal");
        write(mf + ".pending", good_pending);
        {
            VolumeEventStore owner(dir, rp, ip, false, {}, 0, true);
            const auto proof = owner.inspect_sealed_receipt(input(a));
            require(!fs::exists(mf + ".pending") && proof.value && proof.value->matches && proof.value->id == 1 &&
                owner.transition_count() == 2 && owner.append(input(a)).id == 1, "verified legacy backfill recovery");
            const auto committed = read(mf);
            require(owner.backfill_sealed_receipts(0) == StoreStatus::Ok && read(mf) == committed,
                "idempotent backfill");
            const auto changed = owner.inspect_sealed_receipt({binding,
                "ssh.service", a, knetsentry::agent::JournalMode::Authentication, 500});
            require(changed.value && changed.value->matches, "backfilled receiver-time equivalence");
            auto conflict_binding = binding; conflict_binding.back() = 'b';
            const auto conflict = owner.inspect_sealed_receipt({conflict_binding, "ssh.service", a,
                knetsentry::agent::JournalMode::Authentication, 100});
            require(conflict.value && !conflict.value->matches, "backfilled content conflict");
            require(owner.backfill_sealed_receipts(1) == StoreStatus::Ok && owner.rotate_slots(1, 1) == StoreStatus::Ok &&
                owner.backfill_sealed_receipts(2) == StoreStatus::Ok, "V2 and empty generation backfill");
        }
        {
            VolumeEventStore owner(dir, rp, ip, false, {}, 0, true);
            const auto proof = owner.inspect_sealed_receipt(input(a));
            require(proof.value && proof.value->matches && owner.search({}).events.size() == 2,
                "backfilled proof survives later rollover and restart");
            const auto catalog = lines(read(hist + lines(read(mf)).at(6)));
            const auto record = lines(read(hist + catalog.at(3)));
            const auto path = hist + record.at(12), bytes = read(path);
            require(fs::remove(path), "remove backfill leaf");
            require(!owner.inspect_sealed_receipt(input(a)).value && owner.append(input(d)).durability == Durability::None,
                "backfill fault blocks proof and admission");
            write(path, bytes);
            require(owner.recover_locations() == StoreStatus::Ok && owner.inspect_sealed_receipt(input(a)).value,
                "verified recovery clears backfill fault");
        }
        {
            VolumeEventStore owner(dir, rp, ip, false, {}, 0, true);
            fail_manifest_rename = true;
            require(owner.set_generation_holds(0, 0, true, false) == StoreStatus::IoError && !fail_manifest_rename,
                "interrupted hold candidate");
        }
        const auto hold_pending = read(mf + ".pending"), hold_prior = read(mf);
        const auto forge_hold = [&](std::size_t field, const std::string& replacement) {
            auto proposal = lines(hold_pending);
            auto hold_page = lines(read(hist + proposal.at(6)));
            auto record = lines(read(hist + hold_page.at(3)));
            require(record.at(0) == "KNETSENTRY-GENERATION-5" && record.size() == 15, "hold candidate shape");
            record.at(field) = replacement;
            const auto hold_body = join(record); hold_page[3] = checksum(hold_body); write(hist + hold_page[3], hold_body);
            const auto hold_page_body = join(hold_page); proposal[6] = checksum(hold_page_body); write(hist + proposal[6], hold_page_body);
            proposal.erase(proposal.begin()); const auto proposed_body = join(proposal);
            write(mf + ".pending", checksum(proposed_body) + '\n' + proposed_body);
            bool refused = false;
            try { VolumeEventStore owner(dir, rp, ip, false, {}, 0, true); }
            catch (const std::runtime_error&) { refused = true; }
            require(refused && read(mf) == hold_prior && fs::exists(mf + ".pending"), "forged hold candidate refused");
        };
        forge_hold(13, "2"); // A revision jump is not a valid transition.
        forge_hold(14, "4"); // Unknown role bits.
        forge_hold(9, std::string(64, 'e')); // Unrelated immutable seal change.
        write(mf + ".pending", hold_pending);
        {
            VolumeEventStore owner(dir, rp, ip, false, {}, 0, true);
            const auto held = owner.assess_retention_age(0, 200, {1, 1});
            require(held.value && held.value->holds == GenerationHoldState{1, true, false} &&
                owner.search({}).events.size() == 2 && !fs::exists(mf + ".pending"), "valid hold candidate recovers");
            const auto held_manifest = read(mf);
            require(owner.set_generation_holds(0, 1, true, false) == StoreStatus::Ok && read(mf) == held_manifest,
                "idempotent hold does not republish");
            fail_manifest_rename = true;
            require(owner.set_generation_holds(0, 1, false, false) == StoreStatus::IoError && !fail_manifest_rename,
                "interrupted explicit hold release");
        }
        {
            VolumeEventStore owner(dir, rp, ip, false, {}, 0, true);
            const auto released = owner.assess_retention_age(0, 200, {1, 1});
            require(released.value && released.value->holds == GenerationHoldState{2, false, false} &&
                owner.search({}).events.size() == 2 && owner.append(input(a)).id == 1, "interrupted release recovers without expiry");
            fail_manifest_rename = true;
            require(owner.set_protected_reference(0, 0, std::string(64, 'a'), 1) == StoreStatus::IoError && !fail_manifest_rename,
                "interrupted protected reference placement");
        }
        const auto reference_pending = read(mf + ".pending"), reference_prior = read(mf);
        const auto forge_reference = [&](bool two_keys) {
            auto proposal = lines(reference_pending);
            auto ref_page = lines(read(hist + proposal.at(6)));
            auto record = lines(read(hist + ref_page.at(3)));
            require(record.at(0) == "KNETSENTRY-GENERATION-6" && record.size() == 19, "reference candidate shape");
            if (two_keys) { record[16] = "2"; record.push_back(std::string(64, 'b')); record.push_back("2"); }
            else record[15] = "2";
            const auto ref_body = join(record); ref_page[3] = checksum(ref_body); write(hist + ref_page[3], ref_body);
            const auto ref_page_body = join(ref_page); proposal[6] = checksum(ref_page_body); write(hist + proposal[6], ref_page_body);
            proposal.erase(proposal.begin()); const auto proposed_body = join(proposal);
            write(mf + ".pending", checksum(proposed_body) + '\n' + proposed_body);
            bool refused = false;
            try { VolumeEventStore owner(dir, rp, ip, false, {}, 0, true); }
            catch (const std::runtime_error&) { refused = true; }
            require(refused && read(mf) == reference_prior && fs::exists(mf + ".pending"), "forged reference candidate refused");
        };
        forge_reference(true); forge_reference(false);
        write(mf + ".pending", reference_pending);
        {
            VolumeEventStore owner(dir, rp, ip, false, {}, 0, true);
            const auto protection = owner.assess_retention_age(0, 200, {1, 1});
            require(protection.value && protection.value->raw_protected && !protection.value->index_protected &&
                protection.value->protection.revision == 1 && !fs::exists(mf + ".pending"), "valid reference placement recovered");
            fail_manifest_rename = true;
            require(owner.set_expiration_authority(0, 0, 2, 1, 2, 200, {100, 100, 1}) == StoreStatus::IoError && !fail_manifest_rename,
                "interrupted index-only expiration candidate");
        }
        const auto expiry_pending = read(mf + ".pending"), expiry_prior = read(mf);
        const auto forge_expiry = [&](std::size_t field, const std::string& replacement) {
            auto proposal = lines(expiry_pending);
            auto expiry_page = lines(read(hist + proposal.at(6)));
            auto record = lines(read(hist + expiry_page.at(3)));
            require(record.at(0) == "KNETSENTRY-GENERATION-7" && record.size() == 27, "expiry candidate shape");
            record.at(field) = replacement;
            const auto expiry_body = join(record); expiry_page[3] = checksum(expiry_body); write(hist + expiry_page[3], expiry_body);
            const auto expiry_page_body = join(expiry_page); proposal[6] = checksum(expiry_page_body); write(hist + proposal[6], expiry_page_body);
            proposal.erase(proposal.begin()); const auto proposed_body = join(proposal);
            write(mf + ".pending", checksum(proposed_body) + '\n' + proposed_body);
            bool refused = false;
            try { VolumeEventStore owner(dir, rp, ip, false, {}, 0, true); }
            catch (const std::runtime_error&) { refused = true; }
            require(refused && read(mf) == expiry_prior && fs::exists(mf + ".pending"), "forged expiry candidate refused");
        };
        forge_expiry(19, "2"); // Decision revision jump.
        forge_expiry(20, "3"); // Raw evidence is still protected.
        forge_expiry(21, "199"); // Evidence is not old enough at the supplied clock.
        forge_expiry(25, "0"); // Stale protection snapshot.
        forge_expiry(26, "0"); // Missing policy revision.
        forge_expiry(9, std::string(64, 'e')); // Unrelated immutable seal change.
        write(mf + ".pending", expiry_pending);
        {
            VolumeEventStore owner(dir, rp, ip, false, {}, 0, true);
            const auto decision = owner.assess_retention_age(0, 200, {100, 100, 1});
            require(decision.value && decision.value->current_expiration_roles == 2 &&
                owner.raw(1).value && owner.append(input(a)).id == 1 && !fs::exists(mf + ".pending"), "valid expiry candidate recovered");
        }
    }
    std::cout << "UX20-B.3 forged expiration transition refusal: PASS\n";
    std::cout << "UX20-B.3.2 forged reference transition refusal: PASS\n";
    std::cout << "UX20-B.2 verified legacy receipt backfill and interrupted recovery: PASS\n";
    std::cout << "UX20-B.3.1 forged hold transition refusal: PASS\n";
    std::cout << "UX20-B.1 legacy pending and mixed receipt formats: PASS\n";
    std::cout << "UX18-G.3 persistent receipt trie, targeted retry, migration and cursor revision: PASS\n";
}
void generation_child_stream_contract() {
    Fixture first;
    auto c = first.config();
    const auto state = first.root + "/manifest";
    require(mkdir(state.c_str(), 0700) == 0, "child stream state");
    const auto row = wire("ux18g2-direct-child-receipt");
    { SplitEventStore seed(c, SplitOpenMode::CreateNew); require(append(seed, row).id == 1 && seed.index(1).durability == Durability::Durable, "direct-layout seed"); }
    VolumeEventStore owner(state, {first.raw()}, {first.index()}, true, c.policy, c.reserve_bytes, true);
    for (std::size_t n = 0; n <= 4096; ++n) {
        const auto value = std::to_string(n);
        const auto child = first.raw() + "/.knetsentry-generation-" + std::string(32 - value.size(), '0') + value;
        require(mkdir(child.c_str(), 0700) == 0, "generation-shaped child fixture");
    }
    require(owner.search({}).events.size() == 1, "more than 4096 generation-shaped children accepted without materializing names");
    const auto bad = first.raw() + "/.knetsentry-generation-" + std::string(32, 'f');
    require(symlink(first.index().c_str(), bad.c_str()) == 0, "invalid child fixture");
    require(owner.search({}).status != StoreStatus::Ok, "streamed child validation still refuses symlinks");
    std::cout << "UX18-G.2 streamed generation-child validation beyond 4096: PASS\n";
}
void seed_pending_volume(const std::string& raw, const std::string& index) {
    auto config = personal_storage_locations(raw, index);
    SplitEventStore store(config, SplitOpenMode::OpenOrCreate);
    for (unsigned n = 0; n < 6; ++n) {
        const auto receipt = append(store, wire("ux18d-pending-" + std::to_string(n)));
        require(receipt.id == n + 1 && receipt.durability == Durability::Durable, "pending handoff seed");
    }
}
// UX20-F: test-only aged receiver timestamps, with exact canonical inputs
// matching the real two-peer sender. The manager's production clock is unchanged.
void retention_ingress_fixture(const std::string& base, const std::vector<std::string>& raw,
    const std::vector<std::string>& indexed, bool seed) {
    require(geteuid() != 0, "retention ingress ordinary caller");
    const auto path = base + "/agent/manager.pin";
    std::ifstream pin_file(path, std::ios::binary);
    std::array<unsigned char, 32> pin{};
    pin_file.read(reinterpret_cast<char*>(pin.data()), static_cast<std::streamsize>(pin.size()));
    require(pin_file.gcount() == static_cast<std::streamsize>(pin.size()) && pin_file.peek() == std::char_traits<char>::eof(),
        "retention fixture pin size");
    std::string suffix;
    constexpr std::string_view hex = "0123456789abcdef";
    for (const auto byte : pin) { suffix += hex[byte >> 4U]; suffix += hex[byte & 15U]; }
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    require(now > static_cast<std::int64_t>(4 * retention_day_ms), "retention fixture clock");
    VolumeEventStore owner(base + "/manifest", raw, indexed, seed, StoragePolicy{}, 1024 * 1024, false, {}, true);
    const auto receipt = [&](unsigned peer, unsigned n, std::uint64_t age, bool conflict = false) {
        const auto binding = std::string(peer == 0 ? "11" : "12") + std::string(30, '0') + suffix;
        const auto row = knetsentry::test_fixture::retention_row(n, conflict);
        return owner.append({binding, "ssh.service", row, knetsentry::agent::JournalMode::Authentication,
            static_cast<std::uint64_t>(now) - age});
    };
    constexpr auto stride = static_cast<EventId>(StoragePolicy::record_ceiling);
    if (seed) {
        for (unsigned n = 1; n <= 3; ++n) {
            for (unsigned peer = 0; peer < 2; ++peer) {
                const auto result = receipt(peer, n, n == 2 ? 3 * retention_day_ms / 2 : 3 * retention_day_ms);
                require(result.id == (n - 1) * stride + peer + 1 && result.durability == Durability::Durable &&
                    owner.index(result.id).durability == Durability::Durable, "retention aged seed");
            }
            const auto slot = n == 3 ? 1U : 0U;
            require(owner.rotate({slot, slot, raw.at(slot), indexed.at(slot)}) == StoreStatus::Ok, "retention seed seal");
        }
        require(owner.set_generation_holds(2, 0, true, true) == StoreStatus::Ok, "retention fixture protected cohort");
        std::cout << "UX20-F aged authenticated-content fixture prepared: PASS\n";
        return;
    }
    require(owner.recover_locations() == StoreStatus::Ok, "retention final reopen");
    for (unsigned n = 1; n <= 3; ++n) {
        const auto state = owner.assess_retention_age(n - 1, static_cast<std::uint64_t>(now), {});
        require(state.value && state.value->reclamation.pending == 0 && state.value->reclamation.expired == (n == 2 ? 1U : 3U),
            "retention final role availability");
        for (unsigned peer = 0; peer < 2; ++peer) {
            const auto result = receipt(peer, n, 0);
            require(result.id == (n - 1) * stride + peer + 1 && result.status == StoreStatus::ExactRetry &&
                result.durability == Durability::Durable && !owner.raw(result.id).value &&
                receipt(peer, n, 0, true).durability == Durability::None, "retention expired retry and conflict");
        }
    }
    const auto page = owner.search({});
    require(page.status == StoreStatus::Ok && page.events.size() == 12 && page.events[0].id == stride + 1 &&
        page.events[1].id == stride + 2, "retention historical index identity");
    for (std::size_t n = 0; n < 10; ++n) {
        const auto id = 3 * stride + n + 1;
        require(page.events[n + 2].id == id && owner.raw(id).value.has_value(), "retention new evidence continuity");
    }
    std::cout << "UX20-F final expired receipt, conflict and indexed reconciliation: PASS\n";
}
void seed_manager_volume(const std::string& raw, const std::string& index) {
    auto config = personal_storage_locations(raw, index);
    SplitEventStore store(config, SplitOpenMode::OpenOrCreate);
    const auto first = append(store, wire("ux18a-manager-seed"));
    require(first.durability == Durability::Durable && store.index(first.id).durability == Durability::Durable, "manager seed");
}
} // namespace
int main(int argc, char** argv) {
    // Retain completed assertions in CTest logs even if the process times out.
    std::cout << std::unitbuf;
    try {
        if (argc == 4 && std::string_view(argv[1]) == "--ux19-legacy-readonly") {
            require(geteuid() != 0, "UX19.1 ordinary caller required");
            struct statvfs space{};
            require(statvfs(argv[2], &space) == 0 && (space.f_flag & ST_RDONLY) != 0,
                "UX19.1 actual read-only mount required");
            bool refused = false;
            try { static_cast<void>(personal_storage_locations(argv[2], argv[3])); }
            catch (const std::runtime_error&) { refused = true; }
            require(refused, "UX19.1 legacy read-only storage must refuse activation");
            std::cout << "UX19.1 actual legacy read-only activation refusal: PASS\n";
            return 0;
        }
        if (argc == 4 && std::string_view(argv[1]) == "--ux19-fat-direct-refusal") {
            require(geteuid() != 0, "UX19.2 ordinary caller required");
            const std::string_view name(argv[3]);
            struct statfs filesystem{};
            require(statfs(argv[2], &filesystem) == 0 &&
                ((name == "vfat" && filesystem.f_type == MSDOS_SUPER_MAGIC) ||
                 (name == "exfat" && filesystem.f_type == EXFAT_SUPER_MAGIC)),
                "UX19.2 actual FAT32/exFAT filesystem required");
            struct stat st{};
            require(stat(argv[2], &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
                (st.st_mode & 07777) == 0700 && access(argv[2], R_OK | W_OK | X_OK) == 0,
                "UX19.2 accessible private FAT control required");
            bool refused = false;
            try { static_cast<void>(inspect_storage_location(argv[2])); }
            catch (const std::runtime_error&) { refused = true; }
            require(refused, "UX19.2 direct FAT evidence writer must refuse");
            std::cout << "UX19.2 actual " << name << " direct writer refusal: PASS\n";
            return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--ux19-ntfs3g-direct-refusal") {
            require(geteuid() != 0, "UX19.1 ordinary caller required");
            struct statfs filesystem{};
            require(statfs(argv[2], &filesystem) == 0 && filesystem.f_type == FUSE_SUPER_MAGIC,
                "UX19.1 actual FUSE filesystem required");
            struct stat st{};
            require(stat(argv[2], &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
                (st.st_mode & 07777) == 0700 && access(argv[2], R_OK | W_OK | X_OK) == 0,
                "UX19.1 accessible private FUSE control required");
            bool refused = false;
            try { static_cast<void>(inspect_storage_location(argv[2])); }
            catch (const std::runtime_error&) { refused = true; }
            require(refused, "UX19.1 direct FUSE evidence writer must refuse");
            std::cout << "UX19.1 actual NTFS-3G direct writer refusal: PASS\n";
            return 0;
        }
        if (argc == 4 && (std::string_view(argv[1]) == "--ux19-native-seed" ||
            std::string_view(argv[1]) == "--ux19-native-detached" || std::string_view(argv[1]) == "--ux19-native-reopen")) {
            native_filesystem_matrix(argv[2], argv[3], argv[1]); return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--ux18d-distinct") { distinct_rollover(argv[2]); return 0; }
        if (argc == 4 && std::string_view(argv[1]) == "--ux18d-seed-pending") { seed_pending_volume(argv[2], argv[3]); return 0; }
        if (argc == 7 && (std::string_view(argv[1]) == "--ux20f-ingress-seed" ||
            std::string_view(argv[1]) == "--ux20f-ingress-final")) {
            retention_ingress_fixture(argv[2], {argv[3], argv[4]}, {argv[5], argv[6]},
                std::string_view(argv[1]) == "--ux20f-ingress-seed"); return 0;
        }
        if (argc == 4 && std::string_view(argv[1]) == "--ux18a-seed") { seed_manager_volume(argv[2], argv[3]); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--mount-fixture") { mount_fixture(); return 0; }
        if (argc == 4 && std::string_view(argv[1]) == "--two-volumes") { two_volumes(argv[2], argv[3]); return 0; }
        if (argc == 3 && std::string_view(argv[1]) == "--ux19-direct-object") {
            direct_object_contract(argv[2], false); return 0;
        }
        if (argc == 4 && std::string_view(argv[1]) == "--ux19-direct-authority-seed") {
            direct_authority_seed(argv[2], argv[3], false); return 0;
        }
        if (argc == 4 && std::string_view(argv[1]) == "--ux19-direct-authority-reopen") {
            direct_authority_reopen(argv[2], argv[3], false); return 0;
        }
        if (argc == 5 && std::string_view(argv[1]) == "--ux19-direct-pair-seed") {
            direct_pair_seed(argv[2], argv[3], argv[4], false); return 0;
        }
        if (argc == 5 && std::string_view(argv[1]) == "--ux19-direct-pair-detached") {
            bool refused = false;
            try { SplitEventStore owner(direct_pair_config(argv[2], argv[3], argv[4], false), SplitOpenMode::Existing); }
            catch (const std::runtime_error&) { refused = true; }
            require(refused, "direct pair absent media reopened");
            std::cout << "UX19 direct split pair detached reopen refused: PASS\n"; return 0;
        }
        if (argc == 5 && std::string_view(argv[1]) == "--ux19-direct-pair-reopen") {
            direct_pair_reopen(argv[2], argv[3], argv[4], false); return 0;
        }
        if (argc == 5 && std::string_view(argv[1]) == "--ux19-direct-pair-final") {
            direct_pair_final(argv[2], argv[3], argv[4], false); return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--ux19-direct-volume-selftest") { configured_direct_volume_selftest(); return 0; }
        if (argc == 7 && std::string_view(argv[1]) == "--ux19-direct-volume") { configured_direct_volume_contract(argv[2], {argv[3], argv[4]}, {argv[5], argv[6]}, false); return 0; }
        if (argc == 7 && (std::string_view(argv[1]) == "--ux19-direct-volume-detached" || std::string_view(argv[1]) == "--ux19-direct-volume-reopen")) {
            configured_direct_volume_remount(argv[2], {argv[3], argv[4]}, {argv[5], argv[6]}, std::string_view(argv[1]) == "--ux19-direct-volume-detached"); return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--ux19-direct-pair-selftest") { direct_pair_contract(); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--ux19-direct-object-selftest") {
            Fixture fixture; direct_object_contract(fixture.raw(), true); direct_authority_contract(); return 0;
        }
        if (argc == 2 && std::string_view(argv[1]) == "--ux20-receipt-proof") { persistent_receipt_index_contract(); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--ux20-index") { independent_index_contract(); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--live8-selftest") { live8_network_contract(); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--ux20-reclaim") { reclamation_contract(false); reclamation_contract(true); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--ux20-operational-retention") { operational_retention_contract(false); operational_retention_contract(true); operational_pressure_contract(); live8_network_contract(); return 0; }
        if (argc == 2 && std::string_view(argv[1]) == "--ux20-retention-age") { retention_age_contract(); return 0; }
        require(argc == 1, "unknown test mode");
        require(inode_capacity_possible(BTRFS_SUPER_MAGIC, 0, 0, 0) &&
            !inode_capacity_possible(BTRFS_SUPER_MAGIC, 100, 0, 0) &&
            !inode_capacity_possible(BTRFS_SUPER_MAGIC, 0, 1, 0) &&
            !inode_capacity_possible(EXT4_SUPER_MAGIC, 0, 0, 0) &&
            !inode_capacity_possible(XFS_SUPER_MAGIC, 100, 0, 0) &&
            !inode_capacity_possible(F2FS_SUPER_MAGIC, 100, 0, 0) &&
            inode_capacity_possible(EXT4_SUPER_MAGIC, 100, 1, 1) &&
            inode_capacity_possible(ntfs3_magic, 0, 0, 0) &&
            !inode_capacity_possible(ntfs3_magic, 100, 0, 0) &&
            !inode_capacity_possible(ntfs3_magic, 0, 1, 0) &&
            !inode_capacity_possible(FUSE_SUPER_MAGIC, 0, 0, 0) &&
            !inode_capacity_possible(MSDOS_SUPER_MAGIC, 0, 0, 0) &&
            !inode_capacity_possible(EXFAT_SUPER_MAGIC, 0, 0, 0) &&
            inode_capacity_possible(ntfs3_magic, 100, 1, 1), "UX19 inode accounting");
        std::cout << "UX19 dynamic Btrfs inode accounting and fixed inventory refusal: PASS\n";
        { Fixture fixture; direct_object_contract(fixture.raw(), true); }
        direct_authority_contract();
        direct_pair_contract();
        configured_direct_volume_selftest();
        named_publication_contract(); approval_contract(); persistent_approval_contract(); personal_storage_contract(); operational_receipt_contract(); exercise(); head_recovery(); index_integrity(); write_failure(); audit_projection(); volume_generations(); configured_volume_contract(); pending_relocation_contract(); linked_publication_recovery(); durable_handoff_contract(); direct_layout_handoff_contract(); initial_establishment_contract(); directory_enumeration_failure_contract(); unavailable_volume_contract(); unavailable_index_contract(); unavailable_pending_manifest_contract(); volume_v2_migration_contract();
        std::cout << "M6.10 phase: paged transition and generation catalog\n";
        paged_transition_contract(); generation_catalog_contract(); legacy_seal_migration_contract();
        std::cout << "M6.10 phase: bounded generation ownership\n";
        bounded_generation_ownership_contract();
        std::cout << "M6.10 phase: generation child stream and receipt index\n";
        generation_child_stream_contract(); persistent_receipt_index_contract(); retention_age_contract(); independent_index_contract(); reclamation_contract(false); reclamation_contract(true); operational_retention_contract(false); operational_retention_contract(true); operational_pressure_contract(); live8_network_contract(); return 0;
    }
    catch (const std::exception& e) { std::cerr << "M6.10: " << e.what() << '\n'; return 1; }
}
