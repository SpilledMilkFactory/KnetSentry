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
#include <poll.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <stdexcept>
#include <sys/socket.h>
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
bool current(const NetworkScope& scope) {
    return core::live_lan::ipv6_observation_current(scope.binding, scope.addressless, scope.ipv6_prefix);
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
std::optional<NetworkScope> parse_network_scope(std::string_view scope) {
    const bool addressless = scope.starts_with("mirror:");
    if (addressless) scope.remove_prefix(7);
    std::string ipv6_prefix;
    const auto plus = scope.find('+');
    if (plus != scope.npos) {
        ipv6_prefix = scope.substr(plus + 1);
        if (!core::live_lan::parse_ipv6_prefix(ipv6_prefix)) return std::nullopt;
        scope = scope.substr(0, plus);
    }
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
    return NetworkScope{std::move(binding), addressless, std::move(ipv6_prefix)};
}
std::optional<std::vector<NetworkScope>> parse_network_scopes(std::string_view text) {
    if (text.empty() || text.size() > 4U * 120U) return std::nullopt;
    std::vector<NetworkScope> result;
    for (;;) {
        const auto end = text.find(',');
        const auto scope = parse_network_scope(text.substr(0, end));
        if (!scope || result.size() == 4 || std::ranges::any_of(result, [&](const NetworkScope& old) {
            return old.binding.index == scope->binding.index || old.binding.interface == scope->binding.interface;
        })) return std::nullopt;
        result.push_back(*scope);
        if (end == text.npos) return result;
        text.remove_prefix(end + 1);
    }
}
std::optional<DiscoveryScope> parse_discovery_scope(std::string_view text) {
    if (text.empty() || text.size() > 384) return std::nullopt;
    const auto separator = text.find('@');
    if (separator == text.npos) return std::nullopt;
    const auto scope = parse_network_scope(text.substr(0, separator));
    if (!scope || scope->addressless || !scope->ipv6_prefix.empty()) return std::nullopt;
    DiscoveryScope plan{scope->binding, {}};
    text.remove_prefix(separator + 1);
    for (;;) {
        const auto end = text.find(',');
        const auto field = text.substr(0, end);
        const auto dash = field.find('-');
        std::uint16_t first{}, last{};
        if (!numeric(field.substr(0, dash), first) || first == 0) return std::nullopt;
        if (dash == field.npos) last = first;
        else if (!numeric(field.substr(dash + 1), last) || last <= first) return std::nullopt;
        if (plan.ports.size() >= 32 || (!plan.ports.empty() && first <= plan.ports.back().second)) return std::nullopt;
        plan.ports.emplace_back(first, last);
        if (end == text.npos) return plan;
        text.remove_prefix(end + 1);
    }
}
struct ManagerNetwork::Discovery {
    Discovery(DiscoveryScope selected, SplitStoreOwner& owner, AuditLog& log)
        : scope(std::move(selected)), store(owner), audit(log) {}
    DiscoveryScope scope;
    SplitStoreOwner& store;
    AuditLog& audit;
    core::LinuxTopology topology;
    Fd probe;
    std::string epoch_id;
    std::uint32_t target{};
    std::uint16_t port{};
    std::size_t range{};
    std::uint64_t sequence{1}, planned{}, attempted{}, open{}, refused{}, unknown{}, denied{}, confirmed{};
    Clock::time_point next{Clock::now()}, deadline{};
    enum class State { Active, Complete, Withdrawn, Stopped } state{State::Active};
    void close_probe() noexcept { if (probe.fd >= 0) static_cast<void>(::close(probe.release())); }
    bool stop(State reason, AuditEvent event) noexcept {
        close_probe(); state = reason; return audit.record(event);
    }
    bool valid_current() const noexcept {
        try { return audit.persistent() && core::live_lan::observation_current(scope.binding, false); }
        catch (...) { return false; }
    }
    bool advance() noexcept {
        const auto& selected = scope.ports.at(range);
        if (port < selected.second) ++port;
        else if (++range < scope.ports.size()) port = scope.ports.at(range).first;
        else {
            range = 0; port = scope.ports.front().first;
            ++target;
            if (target == scope.binding.address) ++target;
            if (target >= ((scope.binding.address & scope.binding.mask) | ~scope.binding.mask))
                return stop(State::Complete, AuditEvent::DiscoveryCompleted);
        }
        next = Clock::now() + std::chrono::milliseconds(100);
        return true;
    }
    bool outcome(int error) {
        close_probe();
        if (!valid_current() || topology.check_changes() != core::TopologyState::Current)
            return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
        if (error == 0 || error == ECONNREFUSED) {
            if (error == 0) ++open; else ++refused;
            packet::LanLine line{};
            const auto size = packet::format_discovery(line, {received_ms(), scope.binding.index, target, port, error == 0 ? 1U : 2U});
            const auto row = agent::encode_network_evidence(sequence, scope.binding, std::string_view(line.data(), size));
            if (row.empty()) return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
            const auto raw = store.append({epoch_id, agent::network_source, row, agent::JournalMode::NetworkObservation, received_ms()});
            if ((raw.status != StoreStatus::Ok && raw.status != StoreStatus::ExactRetry) || raw.durability != Durability::Durable || raw.id == 0)
                return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
            const auto indexed = store.index(raw.id);
            if ((indexed.status != StoreStatus::Ok && indexed.status != StoreStatus::ExactRetry) || indexed.durability != Durability::Durable)
                return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
            ++confirmed; ++sequence;
        } else ++unknown;
        return advance();
    }
    bool step() {
        if (state != State::Active) return true;
        if (!valid_current() || topology.check_changes() != core::TopologyState::Current)
            return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
        if (probe.fd >= 0) {
            pollfd ready{probe.fd, POLLOUT, 0};
            const int rc = ::poll(&ready, 1, 0);
            if (rc < 0 && errno != EINTR) return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
            if (rc > 0) {
                int error{}; socklen_t length = sizeof(error);
                if ((ready.revents & POLLNVAL) != 0 || ::getsockopt(probe.fd, SOL_SOCKET, SO_ERROR, &error, &length) != 0 ||
                    length != sizeof(error)) return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
                return outcome(error);
            }
            return Clock::now() < deadline || outcome(ETIMEDOUT);
        }
        if (Clock::now() < next) return true;
        if (!topology.discovery_on_link(scope.binding, target, port)) {
            if (topology.check_changes() != core::TopologyState::Current) return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
            ++denied; return advance();
        }
        probe.fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
        const int one = 1;
        if (probe.fd < 0 || ::setsockopt(probe.fd, SOL_SOCKET, SO_BINDTODEVICE, scope.binding.interface.c_str(),
                static_cast<socklen_t>(scope.binding.interface.size() + 1)) != 0 ||
            ::setsockopt(probe.fd, SOL_SOCKET, SO_DONTROUTE, &one, sizeof(one)) != 0 ||
            ::setsockopt(probe.fd, IPPROTO_IP, IP_TTL, &one, sizeof(one)) != 0)
            return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
        char bound[IFNAMSIZ]{};
        socklen_t length = sizeof(bound);
        sockaddr_in source{}, destination{};
        source.sin_family = AF_INET; source.sin_addr.s_addr = htonl(scope.binding.address);
        destination.sin_family = AF_INET; destination.sin_addr.s_addr = htonl(target); destination.sin_port = htons(port);
        if (::getsockopt(probe.fd, SOL_SOCKET, SO_BINDTODEVICE, bound, &length) != 0 ||
            length != scope.binding.interface.size() + 1 || bound[sizeof(bound) - 1] != '\0' || scope.binding.interface != bound ||
            ::bind(probe.fd, reinterpret_cast<const sockaddr*>(&source), sizeof(source)) != 0 ||
            topology.check_changes() != core::TopologyState::Current)
            return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
        ++attempted;
        const int rc = ::connect(probe.fd, reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
        if (rc == 0) return outcome(0);
        const int error = errno;
        if (error != EINPROGRESS) return outcome(error);
        deadline = Clock::now() + std::chrono::milliseconds(400);
        return true;
    }
};
struct ManagerNetwork::Impl {
    Impl(NetworkScope selected, storage::SplitStoreOwner& owner, AuditLog& log)
        : scope(std::move(selected)), store(owner), audit(log) {}
    NetworkScope scope;
    SplitStoreOwner& store;
    AuditLog& audit;
    Fd input, barrier;
    pid_t child{-1};
    std::string binding, pending;
    std::vector<std::string> turn;
    std::size_t next{};
    bool complete{}, active{};
    std::uint64_t sequence{1};
    // turns, examined, accepted, unsupported, rejected, socket packets,
    // socket drops, confirmed durable raw, confirmed durable indexed.
    std::array<std::uint64_t, 9> totals{};
    bool add_turn(const packet::LanAccounting& counts) noexcept {
        const std::array<unsigned, 7> values{1, counts.examined, counts.accepted, counts.unsupported,
            counts.rejected, counts.kernel_packets, counts.kernel_drops};
        for (std::size_t i = 0; i < values.size(); ++i)
            if (totals.at(i) > UINT64_MAX - values.at(i)) return false;
        for (std::size_t i = 0; i < values.size(); ++i) totals.at(i) += values.at(i);
        return true;
    }
    Clock::time_point heartbeat{Clock::now()};
    std::unique_ptr<core::LinuxTopology> topology;
    ~Impl() { withdraw(); }
    void withdraw() noexcept {
        if (barrier.fd >= 0) static_cast<void>(::close(barrier.release()));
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
            const auto row = agent::encode_network_evidence(sequence, scope.binding, turn.at(next), scope.addressless, scope.ipv6_prefix);
            if (row.empty()) return fail();
            const RawInput input_row{binding, agent::network_source, row,
                agent::JournalMode::NetworkObservation, received_ms()};
            const auto raw = store.append(input_row);
            if (raw.status == StoreStatus::IndexPending || raw.status == StoreStatus::Unavailable ||
                raw.status == StoreStatus::Capacity) return fail();
            if ((raw.status != StoreStatus::Ok && raw.status != StoreStatus::ExactRetry) ||
                raw.durability != Durability::Durable || raw.id == 0) return fail();
            ++totals.at(7);
            // Normal pending-index recovery still owns any committed row whose
            // projection cannot be completed before withdrawal or process loss.
            const auto indexed = store.index(raw.id);
            if ((indexed.status != StoreStatus::Ok && indexed.status != StoreStatus::ExactRetry) ||
                indexed.durability != Durability::Durable) return fail();
            ++totals.at(8);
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
            if (packet::parse_lan_observation(line, scope.binding, scope.ipv6_prefix)) {
                if (turn.size() == 256) return fail();
                turn.push_back(line);
                continue;
            }
            const auto counts = packet::parse_lan_accounting(line);
            if (!counts || counts->accepted != turn.size() || !add_turn(*counts)) return fail();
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
bool ManagerNetwork::start(std::string_view helper, const NetworkScope& scope,
    storage::SplitStoreOwner& store, AuditLog& audit) noexcept try {
    return start(helper, std::vector<NetworkScope>{scope}, store, audit);
} catch (...) { return false; }
bool ManagerNetwork::start(std::string_view helper, const std::vector<NetworkScope>& scopes,
    storage::SplitStoreOwner& store, AuditLog& audit) noexcept try {
    if (attempted_ || ::geteuid() == 0 || !audit.persistent() || scopes.empty() || scopes.size() > 4) return false;
    attempted_ = true;
    for (std::size_t i = 0; i < scopes.size(); ++i) {
        const auto& scope = scopes.at(i);
        if (!core::live_lan::valid(scope.binding) || !current(scope)) return false;
        for (std::size_t j = 0; j < i; ++j)
            if (scope.binding.index == scopes.at(j).binding.index ||
                scope.binding.interface == scopes.at(j).binding.interface) return false;
    }
    Fd executable(trusted_helper(helper));
    Fd null(::open("/dev/null", O_RDWR | O_CLOEXEC));
    if (executable.fd < 3 || null.fd < 3) return false;
    // Keep partial startup ownership local: all children are withdrawn on any
    // failure. No capture epochs are established until every helper is ready.
    std::vector<std::unique_ptr<Impl>> pending_sessions;
    pending_sessions.reserve(scopes.size());
    for (const auto& scope : scopes) {
        auto impl = std::make_unique<Impl>(scope, store, audit);
        impl->binding = epoch();
        if (impl->binding.empty() || std::ranges::any_of(pending_sessions, [&](const auto& other) {
            return other->binding == impl->binding;
        })) return false;
        std::array<std::string, 9> args{std::string(helper),
            scope.addressless ? "--approved-lan-mirror-session" : "--approved-lan-session", std::to_string(::getpid()),
            scope.binding.interface, std::to_string(scope.binding.index), std::to_string(scope.binding.address),
            std::to_string(scope.binding.mask), "--coordinated", scope.ipv6_prefix};
        std::array<char*, 10> argv{};
        for (std::size_t i = 0; i < args.size() - (scope.ipv6_prefix.empty() ? 1U : 0U); ++i) argv.at(i) = args.at(i).data();
        std::array<char, 9> locale{'L','C','_','A','L','L','=','C','\0'};
        std::array<char*, 2> environment{locale.data(), nullptr};
        int descriptors[2]{};
        if (::pipe2(descriptors, O_NONBLOCK | O_CLOEXEC) != 0) return false;
        Fd read(descriptors[0]), write(descriptors[1]);
        int sockets[2]{};
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sockets) != 0) return false;
        Fd parent(sockets[0]), child(sockets[1]);
        if (!audit.record(AuditEvent::NetworkObservationAuthorized)) return false;
        const auto pid = ::fork();
        if (pid < 0) return false;
        if (pid == 0) {
            if (::dup2(child.fd, STDIN_FILENO) < 0 || ::dup2(write.fd, STDOUT_FILENO) < 0 ||
                ::dup2(null.fd, STDERR_FILENO) < 0) ::_exit(125);
            sigset_t signals{};
            if (::sigemptyset(&signals) != 0 || ::sigprocmask(SIG_SETMASK, &signals, nullptr) != 0) ::_exit(125);
            static_cast<void>(::syscall(SYS_execveat, executable.fd, "", argv.data(), environment.data(), AT_EMPTY_PATH));
            ::_exit(125);
        }
        impl->input.fd = read.release(); impl->barrier.fd = parent.release(); impl->child = pid; impl->active = true;
        pending_sessions.push_back(std::move(impl));
    }
    const auto deadline = Clock::now() + std::chrono::seconds(5);
    for (const auto& session : pending_sessions) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (left <= 0) return false;
        pollfd ready{session->barrier.fd, POLLIN, 0};
        char value{};
        if (::poll(&ready, 1, static_cast<int>(left)) != 1 || ready.revents != POLLIN ||
            ::recv(session->barrier.fd, &value, 1, MSG_DONTWAIT) != 1 || value != 'R') return false;
    }
    for (const auto& session : pending_sessions) if (!current(session->scope)) return false;
    // All deliberate membership changes are now complete. Arm a manager
    // epoch before releasing any sensor, never discard subsequent events.
    for (const auto& session : pending_sessions) {
        session->topology = std::make_unique<core::LinuxTopology>();
        if (session->topology->check_changes() != core::TopologyState::Current) return false;
    }
    for (const auto& session : pending_sessions) {
        if (!current(session->scope) || session->topology->check_changes() != core::TopologyState::Current ||
            ::send(session->barrier.fd, "G", 1, MSG_NOSIGNAL) != 1) return false;
        static_cast<void>(::close(session->barrier.release()));
        session->heartbeat = Clock::now();
    }
    sessions_ = std::move(pending_sessions);
    return true;
} catch (...) { return false; }
bool ManagerNetwork::start_discovery(const DiscoveryScope& scope, SplitStoreOwner& store, AuditLog& audit) noexcept try {
    if (discovery_attempted_ || ::geteuid() == 0 || !audit.persistent()) return false;
    discovery_attempted_ = true;
    if (!core::live_lan::valid(scope.binding) || !core::live_lan::observation_current(scope.binding, false) ||
        scope.ports.empty() || scope.ports.size() > 32) return false;
    std::uint64_t ports{};
    std::uint16_t previous{};
    for (const auto& [first, last] : scope.ports) {
        if (first == 0 || last < first || first <= previous) return false;
        ports += static_cast<std::uint64_t>(last) - first + 1U; previous = last;
    }
    auto discovery = std::make_unique<Discovery>(scope, store, audit);
    discovery->epoch_id = epoch();
    if (discovery->epoch_id.empty() || discovery->topology.check_changes() != core::TopologyState::Current) return false;
    discovery->target = (scope.binding.address & scope.binding.mask) + 1U;
    if (discovery->target == scope.binding.address) ++discovery->target;
    discovery->port = scope.ports.front().first;
    discovery->planned = (static_cast<std::uint64_t>(~scope.binding.mask) - 2U) * ports;
    if (!audit.record(AuditEvent::DiscoveryAuthorized)) return false;
    discovery_ = std::move(discovery);
    return true;
} catch (...) { return false; }
bool ManagerNetwork::discovery_active() const noexcept { return discovery_ && discovery_->state == Discovery::State::Active; }
bool ManagerNetwork::discovery_withdrawn() const noexcept { return discovery_ && discovery_->state == Discovery::State::Withdrawn; }
std::string ManagerNetwork::discovery_accounting(std::string_view request_id) const {
    std::string result = "KSIPC/1 DISCOVERY " + std::string(request_id);
    if (!discovery_) return result + " INACTIVE 0 0 0 0 0 0 0\n";
    const auto& d = *discovery_;
    result += d.state == Discovery::State::Active ? " ACTIVE" : d.state == Discovery::State::Complete ? " COMPLETE" :
        d.state == Discovery::State::Stopped ? " STOPPED" : " WITHDRAWN";
    for (const auto n : {d.planned, d.attempted, d.open, d.refused, d.unknown, d.denied, d.confirmed}) result += " " + std::to_string(n);
    return result + "\n";
}
bool ManagerNetwork::step() noexcept {
    if (discovery_active()) {
        try { if (!discovery_->step()) return false; }
        catch (...) { if (!discovery_->stop(Discovery::State::Withdrawn, AuditEvent::DiscoveryWithdrawn)) return false; }
    }
    if (sessions_.empty() || !active()) return true;
    auto& session = sessions_.at(next_session_);
    next_session_ = (next_session_ + 1) % sessions_.size();
    bool ok{};
    try { ok = session->step(); } catch (...) { ok = session->fail(); }
    if (session->active && ok) return true;
    // Fail closed as a group rather than keep a partial coverage claim.
    for (const auto& other : sessions_) if (other->active) ok = other->fail() && ok;
    return ok;
}
bool ManagerNetwork::active() const noexcept {
    return std::ranges::any_of(sessions_, [](const auto& session) { return session->active; });
}
std::string ManagerNetwork::accounting(std::string_view request_id) const {
    std::string response = "KSIPC/1 NETWORK " + std::string(request_id);
    const auto state = sessions_.empty() ? "INACTIVE" : (!active() ? "WITHDRAWN" :
        (std::ranges::any_of(sessions_, [](const auto& session) { return session->totals.at(0) == 0; }) ? "STARTING" : "ACTIVE"));
    response += " "; response += state;
    std::array<std::uint64_t, 9> totals{};
    for (const auto& session : sessions_) for (std::size_t i = 0; i < totals.size(); ++i) {
        if (session->totals.at(i) > UINT64_MAX - totals.at(i)) throw std::overflow_error("network accounting overflow");
        totals.at(i) += session->totals.at(i);
    }
    for (const auto count : totals) response += " " + std::to_string(count);
    return response + "\n";
}
bool ManagerNetwork::stop() noexcept {
    bool ok = !discovery_active() || discovery_->stop(Discovery::State::Stopped, AuditEvent::DiscoveryStopped);
    for (const auto& session : sessions_) if (session->active) {
        session->withdraw();
        ok = session->audit.record(AuditEvent::NetworkObservationStopped) && ok;
    }
    return ok;
}
} // namespace knetsentry::service
