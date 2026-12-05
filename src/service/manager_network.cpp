// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/service/manager_network.hpp>
#include <knetsentry/core/linux_topology.hpp>
#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <limits>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace knetsentry::service {
namespace {
using Clock = std::chrono::steady_clock;
using namespace storage;
namespace packet = agent::live_packet;
struct Fd {
    int fd{-1};
    ~Fd() { if (fd >= 0) static_cast<void>(::close(fd)); }
    Fd() = default;
    explicit Fd(int value) : fd(value) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    int release() noexcept { return std::exchange(fd, -1); }
};
template<class T> bool numeric(std::string_view text, T& out) noexcept {
    if (text.empty() || (text.size() > 1 && text.front() == '0')) return false;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), out);
    return result.ec == std::errc{} && result.ptr == text.data() + text.size();
}
bool current(const core::live_lan::Binding& scope) {
    return std::ranges::count(core::live_lan::candidates(), scope) == 1;
}
// Never execute a checkout, user-owned path, symlink or group/world-writable
// ancestor. Pin the reviewed installed inode and execute that descriptor.
int trusted_helper(std::string_view path) {
    if (!agent::valid_journal_directory(path) || path.size() > 1024) return -1;
    Fd directory(::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (directory.fd < 0) return -1;
    path.remove_prefix(1);
    while (!path.empty()) {
        const auto slash = path.find('/');
        const bool last = slash == path.npos;
        const std::string component(path.substr(0, slash));
        Fd next(::openat(directory.fd, component.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC |
            (last ? 0 : O_DIRECTORY)));
        struct stat info{};
        if (next.fd < 0 || ::fstat(next.fd, &info) != 0 || info.st_uid != 0 ||
            (info.st_mode & 0022U) != 0 || (last ? (!S_ISREG(info.st_mode) || info.st_nlink != 1 ||
                (info.st_mode & 07007U) != 0 || (info.st_mode & 0010U) == 0) : !S_ISDIR(info.st_mode))) return -1;
        if (last) return next.release();
        static_cast<void>(::close(directory.release()));
        directory.fd = next.release();
        path.remove_prefix(slash + 1);
    }
    return -1;
}
std::string epoch() {
    std::array<unsigned char, 48> random{};
    if (::getrandom(random.data(), random.size(), 0) != static_cast<ssize_t>(random.size())) return {};
    constexpr std::string_view digits = "0123456789abcdef";
    std::string binding;
    for (const auto byte : random) {
        binding += digits.at(byte >> 4U); binding += digits.at(byte & 15U);
    }
    return agent::valid_delivery_binding(binding) ? binding : std::string{};
}
std::uint64_t received_ms() noexcept {
    const auto value = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return value > 0 ? static_cast<std::uint64_t>(value) : 0;
}
} // namespace
std::optional<core::live_lan::Binding> parse_network_scope(std::string_view scope) {
    if (scope.size() > 64) return std::nullopt;
    std::array<std::string_view, 4> fields{};
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto split = scope.find(':');
        if ((i + 1 == fields.size()) != (split == scope.npos)) return std::nullopt;
        fields.at(i) = scope.substr(0, split);
        if (split != scope.npos) scope.remove_prefix(split + 1);
    }
    core::live_lan::Binding binding{std::string(fields.at(0)), 0, 0, 0};
    if (!numeric(fields.at(1), binding.index) || !numeric(fields.at(2), binding.address) ||
        !numeric(fields.at(3), binding.mask) || !core::live_lan::valid(binding) ||
        binding.index > static_cast<unsigned>(std::numeric_limits<int>::max())) return std::nullopt;
    return binding;
}
struct ManagerNetwork::Impl {
    Impl(core::live_lan::Binding selected, storage::SplitStoreOwner& owner, AuditLog& log)
        : scope(std::move(selected)), store(owner), audit(log) {}
    core::live_lan::Binding scope;
    SplitStoreOwner& store;
    AuditLog& audit;
    Fd input;
    pid_t child{-1};
    std::string binding, pending;
    std::vector<std::string> turn;
    std::size_t next{};
    bool complete{}, active{};
    std::uint64_t sequence{1};
    Clock::time_point heartbeat{Clock::now()};
    std::unique_ptr<core::LinuxTopology> topology;
    ~Impl() { withdraw(); }
    void withdraw() noexcept {
        if (input.fd >= 0) static_cast<void>(::close(input.release()));
        if (child > 0) {
            static_cast<void>(::kill(child, SIGKILL));
            int status{};
            while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
            child = -1;
        }
        active = false;
        pending.clear(); turn.clear(); topology.reset();
    }
    bool fail() noexcept {
        withdraw();
        return audit.record(AuditEvent::NetworkObservationWithdrawn);
    }
    bool step() {
        if (!active) return true;
        if (!audit.persistent() || !current(scope) || Clock::now() - heartbeat > std::chrono::seconds(6) ||
            (topology && topology->check_changes() != core::TopologyState::Current)) return fail();
        int status{};
        const auto result = ::waitpid(child, &status, WNOHANG);
        if (result == child) { child = -1; return fail(); }
        if (result < 0) { if (errno == EINTR) return true; child = -1; return fail(); }
        // Commit one observation per serialized turn through the real owner.
        // Uncommitted observations are not acknowledged or replayed after stop.
        if (complete && next < turn.size()) {
            const auto row = agent::encode_network_evidence(sequence, scope, turn.at(next));
            if (row.empty()) return fail();
            const RawInput input_row{binding, agent::network_source, row,
                agent::JournalMode::NetworkObservation, received_ms()};
            const auto raw = store.append(input_row);
            if (raw.status == StoreStatus::IndexPending || raw.status == StoreStatus::Unavailable ||
                raw.status == StoreStatus::Capacity) return fail();
            if ((raw.status != StoreStatus::Ok && raw.status != StoreStatus::ExactRetry) ||
                raw.durability != Durability::Durable || raw.id == 0) return fail();
            // Normal pending-index recovery still owns any committed row whose
            // projection cannot be completed before withdrawal or process loss.
            const auto indexed = store.index(raw.id);
            if ((indexed.status != StoreStatus::Ok && indexed.status != StoreStatus::ExactRetry) ||
                indexed.durability != Durability::Durable) return fail();
            ++sequence; ++next;
            return true;
        }
        if (complete) { turn.clear(); next = 0; complete = false; }
        // Bounded framing; a full turn is validated before the first append.
        // At most one completed turn is retained, no unbounded sensor queue.
        std::array<char, 4096> buffer{};
        const auto count = ::read(input.fd, buffer.data(), buffer.size());
        if (count == 0) return fail();
        if (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return fail();
        if (count > 0) pending.append(buffer.data(), static_cast<std::size_t>(count));
        if (pending.size() > 8192) return fail();
        for (;;) {
            const auto end = pending.find('\n');
            if (end == pending.npos) return pending.size() < packet::LanLine{}.size() ? true : fail();
            if (end >= packet::LanLine{}.size()) return fail();
            const auto line = pending.substr(0, end + 1);
            pending.erase(0, end + 1);
            if (packet::parse_lan_packet(line, scope)) {
                if (turn.size() == 256) return fail();
                turn.push_back(line);
                continue;
            }
            const auto counts = packet::parse_lan_turn(line);
            if (!counts || counts->accepted != turn.size()) return fail();
            if (!topology) {
                // The helper's initial socket-local promiscuous membership can
                // itself notify a link change. Pin the epoch after its first turn.
                topology = std::make_unique<core::LinuxTopology>();
                if (!current(scope) || topology->check_changes() != core::TopologyState::Current) return fail();
            }
            heartbeat = Clock::now();
            complete = true;
            return true;
        }
    }
};
ManagerNetwork::ManagerNetwork() = default;
ManagerNetwork::~ManagerNetwork() = default;
bool ManagerNetwork::start(std::string_view helper, const core::live_lan::Binding& scope,
    storage::SplitStoreOwner& store, AuditLog& audit) noexcept try {
    if (attempted_ || ::geteuid() == 0 || !audit.persistent() || !core::live_lan::valid(scope) || !current(scope)) return false;
    attempted_ = true;
    Fd executable(trusted_helper(helper));
    Fd null(::open("/dev/null", O_RDWR | O_CLOEXEC));
    if (executable.fd < 3 || null.fd < 3) return false;
    auto impl = std::make_unique<Impl>(scope, store, audit);
    impl->binding = epoch();
    if (impl->binding.empty()) return false;
    std::array<std::string, 7> args{std::string(helper), "--approved-lan-session", std::to_string(::getpid()),
        scope.interface, std::to_string(scope.index), std::to_string(scope.address), std::to_string(scope.mask)};
    std::array<char*, 8> argv{};
    for (std::size_t i = 0; i < args.size(); ++i) argv.at(i) = args.at(i).data();
    std::array<char, 9> locale{'L','C','_','A','L','L','=','C','\0'};
    std::array<char*, 2> environment{locale.data(), nullptr};
    int descriptors[2]{};
    if (::pipe2(descriptors, O_NONBLOCK | O_CLOEXEC) != 0) return false;
    Fd read(descriptors[0]), write(descriptors[1]);
    if (!audit.record(AuditEvent::NetworkObservationAuthorized)) return false;
    const auto pid = ::fork();
    if (pid < 0) return false;
    if (pid == 0) {
        if (::dup2(null.fd, STDIN_FILENO) < 0 || ::dup2(write.fd, STDOUT_FILENO) < 0 ||
            ::dup2(null.fd, STDERR_FILENO) < 0) ::_exit(125);
        sigset_t signals{};
        if (::sigemptyset(&signals) != 0 || ::sigprocmask(SIG_SETMASK, &signals, nullptr) != 0) ::_exit(125);
        static_cast<void>(::syscall(SYS_execveat, executable.fd, "", argv.data(), environment.data(), AT_EMPTY_PATH));
        ::_exit(125);
    }
    impl->input.fd = read.release(); impl->child = pid; impl->active = true;
    impl_ = std::move(impl);
    return true;
} catch (...) { return false; }
bool ManagerNetwork::step() noexcept try { return !impl_ || impl_->step(); }
catch (...) { return impl_ && impl_->fail(); }
bool ManagerNetwork::active() const noexcept { return impl_ && impl_->active; }
bool ManagerNetwork::stop() noexcept {
    if (!impl_ || !impl_->active) return true;
    impl_->withdraw();
    return impl_->audit.record(AuditEvent::NetworkObservationStopped);
}
} // namespace knetsentry::service
