// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/service/manager_device.hpp>
#include <knetsentry/service/audit.hpp>
#include <knetsentry/agent/device_ingress.hpp>
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <fcntl.h>
#include <linux/magic.h>
#include <net/if.h>
#include <openssl/evp.h>
#include <sstream>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

namespace knetsentry::service {
namespace {
using namespace agent::syslog;
struct Fd final {
    int value{-1};
    ~Fd() { if (value >= 0) ::close(value); }
    Fd() = default;
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};
bool private_directory(int fd, struct stat& st) noexcept {
    struct statfs fs{};
    if (fd < 0 || ::fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() ||
        (st.st_mode & 07777U) != 0700U || ::fstatfs(fd, &fs) != 0) return false;
    switch (fs.f_type) {
    case EXT4_SUPER_MAGIC: case XFS_SUPER_MAGIC: case BTRFS_SUPER_MAGIC:
    case TMPFS_MAGIC: case OVERLAYFS_SUPER_MAGIC: return true;
    default: return false;
    }
}
bool open_directory(Fd& fd, std::string_view path) {
    if (path.size() < 2 || path.size() > 1024 || path.front() != '/' || path.back() == '/' ||
        path.find("//") != path.npos || path.find("/../") != path.npos || path.ends_with("/..") ||
        path.find("/./") != path.npos || path.ends_with("/.")) return false;
    fd.value = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd.value < 0) return false;
    path.remove_prefix(1);
    while (!path.empty()) {
        const auto slash = path.find('/');
        const std::string part(path.substr(0, slash));
        const int next = ::openat(fd.value, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) return false;
        ::close(fd.value);
        fd.value = next;
        if (slash == path.npos) break;
        path.remove_prefix(slash + 1);
    }
    struct stat st{};
    return private_directory(fd.value, st);
}
bool current_directory(int fd, const std::string& path) {
    Fd current;
    struct stat held{}, named{};
    return private_directory(fd, held) && open_directory(current, path) && private_directory(current.value, named) &&
        held.st_dev == named.st_dev && held.st_ino == named.st_ino;
}
std::vector<unsigned char> read_file(int dir, const char* name, std::size_t limit) {
    Fd fd;
    fd.value = ::openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat st{};
    if (fd.value < 0 || ::fstat(fd.value, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != ::geteuid() || (st.st_mode & 07777U) != 0600U || st.st_nlink != 1 ||
        st.st_size <= 0 || static_cast<std::uint64_t>(st.st_size) > limit) return {};
    std::vector<unsigned char> data(static_cast<std::size_t>(st.st_size));
    std::size_t used{};
    while (used < data.size()) {
        const auto n = ::read(fd.value, data.data() + used, data.size() - used);
        if (n <= 0) return {};
        used += static_cast<std::size_t>(n);
    }
    unsigned char extra{};
    struct stat named{};
    if (::read(fd.value, &extra, 1) != 0 || ::fstatat(dir, name, &named, AT_SYMLINK_NOFOLLOW) != 0 ||
        named.st_dev != st.st_dev || named.st_ino != st.st_ino || named.st_size != st.st_size ||
        named.st_mode != st.st_mode || named.st_uid != st.st_uid || named.st_nlink != 1 ||
        named.st_ctim.tv_sec != st.st_ctim.tv_sec || named.st_ctim.tv_nsec != st.st_ctim.tv_nsec) return {};
    return data;
}
std::uint32_t numeric(const std::string& value) noexcept {
    in_addr address{};
    return ::inet_pton(AF_INET, value.c_str(), &address) == 1 ? ntohl(address.s_addr) : 0U;
}
constexpr char ledger_name[] = "device-observations-v1.bin";
constexpr std::size_t capacity = 8192;
constexpr std::uint64_t domain = 0x4b53445544503101ULL; // KSDUDP1, unauthenticated UDP only
using Digest = std::array<unsigned char, 32>;
using Record = std::array<unsigned char, 128>;
void put(Record& record, std::size_t field, std::uint64_t value) noexcept {
    for (std::size_t i = 0; i < 8; ++i) record[field * 8 + i] = static_cast<unsigned char>(value >> ((7 - i) * 8));
}
std::uint64_t get(const Record& record, std::size_t field) noexcept {
    std::uint64_t value{};
    for (std::size_t i = 0; i < 8; ++i) value = (value << 8U) | record[field * 8 + i];
    return value;
}
bool seal(Record& record, const Digest& previous) noexcept {
    std::array<unsigned char, 128> input{};
    std::ranges::copy(previous, input.begin());
    std::copy_n(record.begin(), 96, input.begin() + 32);
    std::size_t length{};
    return EVP_Q_digest(nullptr, "SHA256", nullptr, input.data(), input.size(), record.data() + 96, &length) == 1 && length == 32;
}
bool private_ip(std::uint64_t ip) noexcept {
    return ip <= 0xffffffffULL && ((ip >> 24U) == 10U || (ip >> 20U) == 0xac1U || (ip >> 16U) == 0xc0a8U);
}
bool valid_record(const Record& record, std::size_t seq) noexcept {
    return get(record, 0) == domain && get(record, 1) == seq && get(record, 2) > 0 && get(record, 3) > 0 &&
        get(record, 4) > 0 && get(record, 4) <= 0xffffffffULL && private_ip(get(record, 5)) &&
        private_ip(get(record, 6)) && get(record, 5) != get(record, 6) &&
        get(record, 7) <= 65535U && get(record, 8) >= 1024U && get(record, 8) <= 65535U &&
        get(record, 9) <= 23U && get(record, 10) <= 7U && get(record, 11) >= 3U && get(record, 11) <= max_datagram;
}
std::uint32_t numeric(const Address& address) noexcept {
    std::uint32_t value{};
    for (const auto byte : address) value = (value << 8U) | byte;
    return value;
}
bool private_file(const struct stat& st) noexcept {
    return S_ISREG(st.st_mode) && st.st_uid == ::geteuid() && (st.st_mode & 07777U) == 0600U && st.st_nlink == 1;
}
struct Ledger final {
    Fd directory, file;
    std::string path;
    Digest previous{};
    std::size_t count{};
    struct stat saved{};
    bool current() const {
        struct stat held{}, named{};
        return current_directory(directory.value, path) && file.value >= 0 && ::fstat(file.value, &held) == 0 &&
            ::fstatat(directory.value, ledger_name, &named, AT_SYMLINK_NOFOLLOW) == 0 && private_file(held) && private_file(named) &&
            held.st_dev == named.st_dev && held.st_ino == named.st_ino && held.st_dev == saved.st_dev && held.st_ino == saved.st_ino &&
            held.st_size == named.st_size && held.st_size == static_cast<off_t>(count * Record{}.size()) &&
            held.st_ctim.tv_sec == saved.st_ctim.tv_sec && held.st_ctim.tv_nsec == saved.st_ctim.tv_nsec;
    }
    bool open(std::string_view target, const struct stat* expected_directory = nullptr) {
        path = target;
        struct stat directory_info{};
        if (!open_directory(directory, path) || ::fstat(directory.value, &directory_info) != 0 ||
            (expected_directory && (directory_info.st_dev != expected_directory->st_dev || directory_info.st_ino != expected_directory->st_ino)) ||
            ::flock(directory.value, LOCK_EX | LOCK_NB) != 0) return false;
        file.value = ::openat(directory.value, ledger_name, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (file.value < 0 && errno == ENOENT) {
            file.value = ::openat(directory.value, ledger_name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (file.value < 0 || ::fsync(file.value) != 0 || ::fsync(directory.value) != 0) return false;
        }
        struct stat dir{};
        if (file.value < 0 || ::fstat(file.value, &saved) != 0 || !private_file(saved) ||
            ::fstat(directory.value, &dir) != 0 || saved.st_dev != dir.st_dev || saved.st_size < 0 ||
            static_cast<std::uint64_t>(saved.st_size) > capacity * Record{}.size() ||
            saved.st_size % static_cast<off_t>(Record{}.size()) != 0) return false;
        count = static_cast<std::size_t>(saved.st_size) / Record{}.size();
        if (!current()) return false;
        for (std::size_t i = 0; i < count; ++i) {
            Record record{};
            if (::pread(file.value, record.data(), record.size(), static_cast<off_t>(i * record.size())) != static_cast<ssize_t>(record.size()) ||
                !valid_record(record, i + 1)) return false;
            auto expected = record;
            if (!seal(expected, previous) || expected != record) return false;
            std::copy_n(record.begin() + 96, previous.size(), previous.begin());
        }
        return ::fdatasync(file.value) == 0 && ::fsync(directory.value) == 0 && current();
    }
    std::optional<std::array<std::uint64_t, 12>> observation(std::uint64_t seq) const {
        if (!current() || seq == 0 || seq > count) return std::nullopt;
        Record record{};
        const auto offset = static_cast<off_t>((seq - 1) * record.size());
        Digest prior{};
        if (seq > 1 && ::pread(file.value, prior.data(), prior.size(), offset - 32) != static_cast<ssize_t>(prior.size())) return std::nullopt;
        if (::pread(file.value, record.data(), record.size(), offset) != static_cast<ssize_t>(record.size()) ||
            !valid_record(record, static_cast<std::size_t>(seq))) return std::nullopt;
        auto expected = record;
        if (!seal(expected, prior) || expected != record || !current()) return std::nullopt;
        std::array<std::uint64_t, 12> result{};
        for (std::size_t i = 0; i < result.size(); ++i) result[i] = get(record, i);
        return result;
    }
    bool append(const Event& event) {
        if (count >= capacity || !current() || event.trust != Trust::UnauthenticatedUdp || event.text_size != 0U ||
            std::ranges::any_of(event.text, [](char c) { return c != '\0'; })) return false;
        Record record{};
        const std::array<std::uint64_t, 12> fields{domain, count + 1U, event.observed_unix_ms, event.policy_generation,
            event.interface_index, numeric(event.sender), numeric(event.destination), event.sender_port, event.destination_port,
            event.facility, event.severity, event.datagram_size};
        for (std::size_t i = 0; i < fields.size(); ++i) put(record, i, fields[i]);
        if (!valid_record(record, count + 1U) || !seal(record, previous)) return false;
        const auto offset = static_cast<off_t>(count * record.size());
        if (::pwrite(file.value, record.data(), record.size(), offset) != static_cast<ssize_t>(record.size()) ||
            ::fdatasync(file.value) != 0) return false;
        ++count;
        if (::fstat(file.value, &saved) != 0 || !current()) return false;
        Record actual{};
        if (::pread(file.value, actual.data(), actual.size(), offset) != static_cast<ssize_t>(actual.size()) || actual != record || !current()) return false;
        std::copy_n(record.begin() + 96, previous.size(), previous.begin());
        return true;
    }
};
} // namespace
struct ManagerDevice::Impl final {
    Fd profile;
    std::string path;
    std::vector<unsigned char> policy;
    DeviceIngress ingress;
    Ledger ledger;
    AuditLog& audit;
    std::optional<std::chrono::steady_clock::time_point> last;
    std::uint64_t generation{};
    core::live_lan::Binding binding;
    std::uint16_t port{};
    std::vector<std::uint32_t> senders;
    explicit Impl(AuditLog& log) : audit(log) {}
    bool current() const {
        return audit.persistent() && current_directory(profile.value, path) &&
            read_file(profile.value, "device.conf", 2048) == policy && ledger.current();
    }
    bool topology() const {
        const auto bindings = core::live_lan::candidates();
        return std::ranges::count(bindings, binding) == 1 &&
            std::ranges::count_if(bindings, [this](const auto& b) { return b.address == binding.address; }) == 1;
    }
    bool start(std::string_view profile_path, std::string_view evidence) {
        path = profile_path;
        if (!audit.persistent() || !open_directory(profile, path)) return false;
        Fd evidence_dir;
        struct stat a{}, b{};
        if (!open_directory(evidence_dir, evidence) || ::fstat(profile.value, &a) != 0 || ::fstat(evidence_dir.value, &b) != 0 ||
            (a.st_dev == b.st_dev && a.st_ino == b.st_ino)) return false;
        policy = read_file(profile.value, "device.conf", 2048);
        if (policy.empty() || !std::ranges::all_of(policy, [](unsigned char c) { return c == '\n' || (c >= 32U && c <= 126U); })) return false;
        std::istringstream input(std::string(policy.begin(), policy.end()));
        std::string version, consent, local, mask, port_text, generation_text, sender;
        if (!(input >> version >> consent >> generation_text >> binding.interface >> local >> mask >> port_text) ||
            version != "KSD1" || consent != "allow-unauthenticated-udp") return false;
        const auto g = std::from_chars(generation_text.data(), generation_text.data() + generation_text.size(), generation);
        unsigned int parsed_port{};
        const auto p = std::from_chars(port_text.data(), port_text.data() + port_text.size(), parsed_port);
        if (g.ec != std::errc{} || g.ptr != generation_text.data() + generation_text.size() || generation == 0 ||
            p.ec != std::errc{} || p.ptr != port_text.data() + port_text.size() || parsed_port < 1024U || parsed_port > 65535U) return false;
        port = static_cast<std::uint16_t>(parsed_port);
        binding.index = ::if_nametoindex(binding.interface.c_str());
        binding.address = numeric(local); binding.mask = numeric(mask);
        while (input >> sender) {
            if (senders.size() == max_senders) return false;
            senders.push_back(numeric(sender));
        }
        if (!core::live_lan::valid(binding) || senders.empty()) return false;
        const auto network = binding.address & binding.mask;
        for (std::size_t i = 0; i < senders.size(); ++i) {
            const auto value = senders[i];
            const auto earlier = std::span(senders).first(i);
            if ((value & binding.mask) != network || value == network || value == (network | ~binding.mask) ||
                value == binding.address || std::ranges::find(earlier, value) != earlier.end()) return false;
        }
        if (!current_directory(profile.value, path) || read_file(profile.value, "device.conf", 2048) != policy ||
            !topology() || !audit.record(AuditEvent::DeviceIngressAuthorized) ||
            !ingress.start(binding, port, senders, generation, true, true) ||
            !current_directory(profile.value, path) || read_file(profile.value, "device.conf", 2048) != policy ||
            !topology() || !ledger.open(evidence, &b)) return false;
        struct stat actual{};
        return ::fstat(ledger.directory.value, &actual) == 0 && actual.st_dev == b.st_dev && actual.st_ino == b.st_ino && current();
    }
    bool step() {
        if (!current()) return false;
        const auto result = ingress.step(generation, true, true);
        if (!ingress.active()) return false;
        if (result.status != Status::Accepted) return !result.event;
        if (!result.event) return false;
        const auto& event = *result.event;
        const bool committed = event.policy_generation == generation && event.interface_index == binding.index &&
            numeric(event.destination) == binding.address && event.destination_port == port &&
            std::ranges::find(senders, numeric(event.sender)) != senders.end() &&
            current() && topology() && audit.record(AuditEvent::DeviceReceiptAuthorized) &&
            current() && topology() && ledger.append(event) &&
            audit.record(AuditEvent::DeviceReceiptCommitted) && current() && topology();
        if (committed) last = std::chrono::steady_clock::now();
        return committed;
    }
};
ManagerDevice::ManagerDevice() = default;
ManagerDevice::~ManagerDevice() = default;
bool ManagerDevice::start(std::string_view profile, std::string_view evidence, AuditLog& audit) noexcept {
    if (attempted_) return false;
    attempted_ = true;
    if (::geteuid() == 0) return false;
    try {
        impl_ = std::make_unique<Impl>(audit);
        if (impl_->start(profile, evidence)) return true;
    } catch (...) {}
    stop(); return false;
}
bool ManagerDevice::step() noexcept {
    try { if (impl_ && impl_->step()) return true; } catch (...) {}
    stop(); return false;
}
std::optional<std::array<std::uint64_t, 12>> ManagerDevice::observation(std::uint64_t sequence) const noexcept {
    try { if (impl_ && impl_->current() && impl_->topology()) return impl_->ledger.observation(sequence); }
    catch (...) {}
    return std::nullopt;
}
std::optional<std::uint64_t> ManagerDevice::receipt_age_ms() const noexcept {
    if (!impl_ || !impl_->last) return std::nullopt;
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - *impl_->last).count());
}
std::size_t ManagerDevice::record_count() const noexcept { return impl_ ? impl_->ledger.count : 0; }
void ManagerDevice::stop() noexcept { attempted_ = true; impl_.reset(); }
} // namespace knetsentry::service
