// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/service/manager_network.hpp>
#include <knetsentry/service/network_intelligence.hpp>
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
std::uint64_t steady_second() noexcept {
    const auto value = std::chrono::duration_cast<std::chrono::seconds>(Clock::now().time_since_epoch()).count();
    return value > 0 ? static_cast<std::uint64_t>(value) : 0;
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
namespace {
// Validate programmatic callers as well as the canonical CLI parser. The
// job's time limit is independent of the plan's target/attempt ceilings.
std::optional<std::uint64_t> discovery_plan_ports(const DiscoveryScope& plan) {
    if (!core::live_lan::valid(plan.binding) || plan.ports.empty() || plan.ports.size() > 32) return std::nullopt;
    std::uint64_t ports{};
    std::uint16_t previous{};
    for (const auto& [first, last] : plan.ports) {
        if (first == 0 || last < first || first <= previous) return std::nullopt;
        ports += static_cast<std::uint64_t>(last) - first + 1U; previous = last;
    }
    if (plan.ipv6_prefix.empty()) {
        const auto hosts = static_cast<std::uint64_t>(~plan.binding.mask) - 2U;
        if (hosts > DiscoveryScope::max_targets || hosts * ports > DiscoveryScope::max_attempts ||
            plan.source6 != core::live_lan::IPv6Address{} || !plan.candidates6.empty() || plan.historical_candidates) return std::nullopt;
    } else {
        const auto prefix = core::live_lan::parse_ipv6_prefix(plan.ipv6_prefix);
        if (!prefix || !core::live_lan::ipv6_unicast(plan.source6) || plan.source6 == prefix->network ||
            !core::live_lan::ipv6_contains(*prefix, plan.source6) || plan.candidates6.size() > DiscoveryScope::max_candidates ||
            (plan.candidates6.empty() && !plan.historical_candidates) || plan.candidates6.size() * ports > DiscoveryScope::max_attempts) return std::nullopt;
        for (std::size_t i = 0; i < plan.candidates6.size(); ++i) {
            const auto& address = plan.candidates6.at(i);
            if (!core::live_lan::ipv6_unicast(address) || !core::live_lan::ipv6_contains(*prefix, address) ||
                address == plan.source6 || address == prefix->network ||
                std::find(plan.candidates6.begin(), plan.candidates6.begin() + static_cast<std::ptrdiff_t>(i), address) !=
                    plan.candidates6.begin() + static_cast<std::ptrdiff_t>(i)) return std::nullopt;
        }
    }
    return ports;
}
}
std::optional<DiscoveryScope> parse_discovery_scope(std::string_view text) {
    if (text.empty() || text.size() > 8192) return std::nullopt;
    const auto separator = text.find('@');
    if (separator == text.npos) return std::nullopt;
    const auto scope = parse_network_scope(text.substr(0, separator));
    if (!scope || scope->addressless) return std::nullopt;
    DiscoveryScope plan{scope->binding, {}};
    plan.ipv6_prefix = scope->ipv6_prefix;
    text.remove_prefix(separator + 1);
    const auto candidate_separator = text.find('@');
    if (plan.ipv6_prefix.empty() != (candidate_separator == text.npos)) return std::nullopt;
    const auto candidates = candidate_separator == text.npos ? std::string_view{} : text.substr(candidate_separator + 1);
    text = text.substr(0, candidate_separator);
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
        if (end == text.npos) break;
        text.remove_prefix(end + 1);
    }
    if (!plan.ipv6_prefix.empty()) {
        const auto separator6 = candidates.find(';');
        if (separator6 == candidates.npos) return std::nullopt;
        const auto source = core::live_lan::parse_ipv6_address(candidates.substr(0, separator6));
        if (!source) return std::nullopt;
        plan.source6 = *source;
        auto remaining = candidates.substr(separator6 + 1);
        if (remaining == "auto") plan.historical_candidates = true;
        else for (;;) {
            const auto end = remaining.find(',');
            const auto address = core::live_lan::parse_ipv6_address(remaining.substr(0, end));
            if (!address || plan.candidates6.size() == DiscoveryScope::max_candidates) return std::nullopt;
            plan.candidates6.push_back(*address);
            if (end == remaining.npos) break;
            remaining.remove_prefix(end + 1);
        }
    }
    return discovery_plan_ports(plan) ? std::optional{std::move(plan)} : std::nullopt;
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
    std::size_t range{}, candidate{};
    std::uint64_t sequence{1}, planned{}, attempted{}, open{}, refused{}, unknown{}, denied{}, confirmed{};
    std::uint64_t targets{}, responsive{}, nonresponsive{}, unreachable{}, signatures{};
    bool target_responsive{}, target_unknown{}, target_attempted{}, greeting{};
    std::array<char, 256> greeting_bytes{};
    std::size_t greeting_size{};
    Clock::time_point next{Clock::now()}, deadline{}, job_deadline{Clock::now() + std::chrono::hours(1)};
    enum class State { Active, Complete, Withdrawn, Stopped } state{State::Active};
    bool ipv6() const noexcept { return !scope.ipv6_prefix.empty(); }
    void close_probe() noexcept {
        if (probe.fd >= 0) static_cast<void>(::close(probe.release()));
        greeting = false; greeting_size = 0; greeting_bytes.fill(0);
    }
    bool stop(State reason, AuditEvent event) noexcept {
        close_probe(); state = reason; return audit.record(event);
    }
    bool valid_current() const noexcept {
        try { return audit.persistent() && (ipv6() ? core::live_lan::ipv6_discovery_current(scope.binding, scope.ipv6_prefix, scope.source6) :
            core::live_lan::observation_current(scope.binding, false)); }
        catch (...) { return false; }
    }
    bool persist(std::string_view line) {
        const auto row = agent::encode_network_evidence(sequence, scope.binding, line, false, scope.ipv6_prefix);
        if (row.empty()) return false;
        const auto raw = store.append({epoch_id, agent::network_source, row, agent::JournalMode::NetworkObservation, received_ms()});
        if ((raw.status != StoreStatus::Ok && raw.status != StoreStatus::ExactRetry) || raw.durability != Durability::Durable || raw.id == 0) return false;
        const auto indexed = store.index(raw.id);
        if ((indexed.status != StoreStatus::Ok && indexed.status != StoreStatus::ExactRetry) || indexed.durability != Durability::Durable) return false;
        ++sequence; return true;
    }
    bool neighbor_observation(std::uint16_t checked_port) {
        if (target_responsive || !target_attempted) return true;
        const auto mac = ipv6() ? topology.reachable_neighbor(scope.binding, scope.ipv6_prefix, scope.source6,
            scope.candidates6.at(candidate), checked_port) : topology.reachable_neighbor(scope.binding, target, checked_port);
        if (topology.check_changes() != core::TopologyState::Current || !valid_current()) return false;
        if (!mac) return true;
        packet::LanLine line{};
        std::size_t size{};
        if (ipv6()) {
            const auto& source = scope.source6; const auto& destination = scope.candidates6.at(candidate);
            size = packet::format_discovery_neighbor6(line, {received_ms(), scope.binding.index,
                source[0], source[1], source[2], source[3], destination[0], destination[1], destination[2], destination[3], *mac});
        } else size = packet::format_discovery_neighbor(line, {received_ms(), scope.binding.index, target, *mac});
        if (!persist(std::string_view(line.data(), size))) return false;
        target_responsive = true; return true;
    }
    bool advance() {
        const auto& selected = scope.ports.at(range);
        if (port < selected.second) ++port;
        else if (++range < scope.ports.size()) port = scope.ports.at(range).first;
        else {
            if (!neighbor_observation(port)) return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
            range = 0; port = scope.ports.front().first;
            if (target_responsive) ++responsive;
            else if (target_unknown) ++nonresponsive;
            else ++unreachable;
            target_responsive = false; target_unknown = false; target_attempted = false;
            if (ipv6()) {
                if (++candidate == scope.candidates6.size()) return stop(State::Complete, AuditEvent::DiscoveryCompleted);
            } else {
                ++target;
                if (target == scope.binding.address) ++target;
                if (target >= ((scope.binding.address & scope.binding.mask) | ~scope.binding.mask))
                    return stop(State::Complete, AuditEvent::DiscoveryCompleted);
            }
        }
        next = Clock::now() + std::chrono::milliseconds(100);
        return true;
    }
    bool outcome(int error, packet::ServiceSignature signature = packet::ServiceSignature::Unknown) {
        close_probe();
        if (!valid_current() || topology.check_changes() != core::TopologyState::Current)
            return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
        if (error == 0 || error == ECONNREFUSED) {
            if (error == 0) ++open; else ++refused;
            target_responsive = true;
            packet::LanLine line{};
            std::size_t size{};
            const auto result = error == 0 ? 1U : 2U;
            if (ipv6()) {
                const auto& source = scope.source6; const auto& destination = scope.candidates6.at(candidate);
                size = packet::format_discovery_ipv6(line, {received_ms(), scope.binding.index,
                    source[0], source[1], source[2], source[3], destination[0], destination[1], destination[2], destination[3], port, result});
            } else size = packet::format_discovery(line, {received_ms(), scope.binding.index, target, port, result});
            if (signature != packet::ServiceSignature::Unknown) size = packet::append_service_signature(line, size, signature);
            if (!persist(std::string_view(line.data(), size))) return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
            ++confirmed;
            if (signature != packet::ServiceSignature::Unknown) ++signatures;
        } else {
            ++unknown;
            if (error != ENETUNREACH && error != EHOSTUNREACH && error != EADDRNOTAVAIL) target_unknown = true;
        }
        return advance();
    }
    bool connected(int error) {
        if (error != 0) return outcome(error);
        greeting = true;
        deadline = Clock::now() + std::chrono::milliseconds(250);
        return true;
    }
    bool read_greeting() {
        // Server-first signatures only. Never send application data, never
        // persist greeting bytes, never follow redirects or resolve names.
        if (Clock::now() >= deadline) return outcome(0);
        const auto count = ::recv(probe.fd, greeting_bytes.data() + greeting_size,
            greeting_bytes.size() - greeting_size, MSG_DONTWAIT);
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return true;
        if (count <= 0) return outcome(0);
        greeting_size += static_cast<std::size_t>(count);
        const std::string_view text(greeting_bytes.data(), greeting_size);
        if (text.find('\n') != text.npos || greeting_size == greeting_bytes.size()) return outcome(0, packet::classify_service_greeting(text));
        return true;
    }
    static sockaddr_in6 socket_address6(const core::live_lan::IPv6Address& words, unsigned index, std::uint16_t port) noexcept {
        sockaddr_in6 address{}; address.sin6_family = AF_INET6; address.sin6_port = htons(port);
        for (std::size_t i = 0; i < words.size(); ++i)
            for (std::size_t j = 0; j < 4; ++j) address.sin6_addr.s6_addr[i * 4 + j] = static_cast<unsigned char>(words[i] >> (24U - static_cast<unsigned>(j * 8U)));
        if (IN6_IS_ADDR_LINKLOCAL(&address.sin6_addr)) address.sin6_scope_id = index;
        return address;
    }
    bool step() {
        if (state != State::Active) return true;
        if (!valid_current() || topology.check_changes() != core::TopologyState::Current)
            return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
        if (Clock::now() >= job_deadline) return stop(State::Stopped, AuditEvent::DiscoveryStopped);
        if (probe.fd >= 0) {
            if (greeting) return read_greeting();
            pollfd ready{probe.fd, POLLOUT, 0};
            const int rc = ::poll(&ready, 1, 0);
            if (rc < 0 && errno != EINTR) return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
            if (rc > 0) {
                int error{}; socklen_t length = sizeof(error);
                if ((ready.revents & POLLNVAL) != 0 || ::getsockopt(probe.fd, SOL_SOCKET, SO_ERROR, &error, &length) != 0 ||
                    length != sizeof(error)) return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
                return connected(error);
            }
            return Clock::now() < deadline || outcome(ETIMEDOUT);
        }
        if (Clock::now() < next) return true;
        const bool on_link = ipv6() ? topology.discovery_on_link(scope.binding, scope.ipv6_prefix, scope.source6, scope.candidates6.at(candidate), port) :
            topology.discovery_on_link(scope.binding, target, port);
        if (!on_link) {
            if (topology.check_changes() != core::TopologyState::Current) return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
            ++denied; return advance();
        }
        probe.fd = ::socket(ipv6() ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
        const int one = 1;
        if (probe.fd < 0 || ::setsockopt(probe.fd, SOL_SOCKET, SO_BINDTODEVICE, scope.binding.interface.c_str(),
                static_cast<socklen_t>(scope.binding.interface.size() + 1)) != 0 ||
            ::setsockopt(probe.fd, SOL_SOCKET, SO_DONTROUTE, &one, sizeof(one)) != 0 ||
            ::setsockopt(probe.fd, ipv6() ? IPPROTO_IPV6 : IPPROTO_IP, ipv6() ? IPV6_UNICAST_HOPS : IP_TTL, &one, sizeof(one)) != 0 ||
            (ipv6() && ::setsockopt(probe.fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0))
            return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
        char bound[IFNAMSIZ]{};
        socklen_t length = sizeof(bound);
        if (::getsockopt(probe.fd, SOL_SOCKET, SO_BINDTODEVICE, bound, &length) != 0 ||
            length != scope.binding.interface.size() + 1 || bound[sizeof(bound) - 1] != '\0' || scope.binding.interface != bound)
            return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
        int rc{};
        if (ipv6()) {
            const auto source = socket_address6(scope.source6, scope.binding.index, 0);
            const auto destination = socket_address6(scope.candidates6.at(candidate), scope.binding.index, port);
            if (::bind(probe.fd, reinterpret_cast<const sockaddr*>(&source), sizeof(source)) != 0 ||
                topology.check_changes() != core::TopologyState::Current) return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
            ++attempted; target_attempted = true;
            rc = ::connect(probe.fd, reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
        } else {
            sockaddr_in source{}, destination{};
            source.sin_family = AF_INET; source.sin_addr.s_addr = htonl(scope.binding.address);
            destination.sin_family = AF_INET; destination.sin_addr.s_addr = htonl(target); destination.sin_port = htons(port);
            if (::bind(probe.fd, reinterpret_cast<const sockaddr*>(&source), sizeof(source)) != 0 ||
                topology.check_changes() != core::TopologyState::Current) return stop(State::Withdrawn, AuditEvent::DiscoveryWithdrawn);
            ++attempted; target_attempted = true;
            rc = ::connect(probe.fd, reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
        }
        if (rc == 0) return connected(0);
        const int error = errno;
        if (error != EINPROGRESS) return connected(error);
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
    network_intelligence::RollingTraffic live_rates;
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
            if (raw.status == StoreStatus::Ok) {
                const auto metadata = agent::parse_network_evidence(row);
                if (!metadata || !live_rates.note(metadata->packet, steady_second())) return fail();
            }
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
    const auto started = steady_second();
    for (const auto& session : pending_sessions) session->live_rates.start(started);
    sessions_ = std::move(pending_sessions);
    return true;
} catch (...) { return false; }
bool ManagerNetwork::start_discovery(const DiscoveryScope& scope, SplitStoreOwner& store, AuditLog& audit) noexcept try {
    if (discovery_attempted_ || ::geteuid() == 0 || !audit.persistent()) return false;
    discovery_attempted_ = true;
    const auto ports = discovery_plan_ports(scope);
    if (!ports || !core::live_lan::observation_current(scope.binding, false)) return false;
    auto discovery = std::make_unique<Discovery>(scope, store, audit);
    if (discovery->ipv6()) {
        if (!core::live_lan::ipv6_discovery_current(scope.binding, scope.ipv6_prefix, scope.source6)) return false;
        if (scope.historical_candidates) {
            // A bounded, recent historical snapshot, not an exhaustive IPv6
            // address-space search. Candidates are revalidated before probing.
            const auto prefix = core::live_lan::parse_ipv6_prefix(scope.ipv6_prefix);
            if (!prefix) return false;
            SearchQuery query; query.source_mode = agent::JournalMode::NetworkObservation; query.source_unit = agent::network_source;
            query.descending = true; query.limit = 32;
            const auto now = received_ms(); query.from_ms = now > 86400000U ? now - 86400000U : 0;
            const auto page = store.search(query);
            if (page.status != StoreStatus::Ok) return false;
            auto& candidates = discovery->scope.candidates6;
            for (const auto& row : page.events) {
                if (!row.network || row.network->approved != scope.binding || !row.network->packet.ipv6) continue;
                for (const auto& address : {row.network->packet.source6, row.network->packet.destination6, row.network->packet.ndp_target6}) {
                    if (address == scope.source6 || address == prefix->network || !core::live_lan::ipv6_unicast(address) ||
                        !core::live_lan::ipv6_contains(*prefix, address) || std::ranges::find(candidates, address) != candidates.end()) continue;
                    if (candidates.size() == DiscoveryScope::max_candidates) break;
                    candidates.push_back(address);
                }
            }
        }
        discovery->targets = discovery->scope.candidates6.size();
        if (!discovery->targets || discovery->targets * *ports > DiscoveryScope::max_attempts) return false;
    } else {
        discovery->target = (scope.binding.address & scope.binding.mask) + 1U;
        if (discovery->target == scope.binding.address) ++discovery->target;
        discovery->targets = static_cast<std::uint64_t>(~scope.binding.mask) - 2U;
    }
    discovery->epoch_id = epoch();
    if (discovery->epoch_id.empty() || discovery->topology.check_changes() != core::TopologyState::Current) return false;
    discovery->port = scope.ports.front().first;
    discovery->planned = discovery->targets * *ports;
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
std::string ManagerNetwork::discovery_hosts(std::string_view request_id) const {
    std::string result = "KSIPC/1 DISCOVERY_HOSTS " + std::string(request_id);
    if (!discovery_) return result + " INACTIVE 0 0 0 0 0 0 0\n";
    const auto& d = *discovery_;
    result += d.state == Discovery::State::Active ? " ACTIVE" : d.state == Discovery::State::Complete ? " COMPLETE" :
        d.state == Discovery::State::Stopped ? " STOPPED" : " WITHDRAWN";
    // Finalized host counts; an interrupted/current partial target remains
    // untested in this host-level coverage denominator.
    for (const auto n : {d.targets, d.responsive, d.nonresponsive, d.unreachable,
        d.targets - d.responsive - d.nonresponsive - d.unreachable, d.signatures, d.planned - d.attempted - d.denied}) result += " " + std::to_string(n);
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
std::string ManagerNetwork::rates(std::string_view request_id) const {
    auto response = "KSIPC/1 NETWORK_RATES " + std::string(request_id);
    if (sessions_.empty()) return response + " INACTIVE 0 0 0 0 0 0 0\n";
    if (!active()) return response + " WITHDRAWN 0 0 0 0 0 0 0\n";
    const auto second = steady_second();
    std::array<std::uint64_t, 6> totals{};
    std::uint64_t duration{};
    for (const auto& session : sessions_) {
        const auto view = session->live_rates.snapshot(second);
        if (!session->active || session->totals.at(0) == 0 || !view) return response + " STARTING 0 0 0 0 0 0 0\n";
        if (duration && duration != view->seconds) throw std::runtime_error("network rate window mismatch");
        duration = view->seconds;
        const auto& t = view->totals;
        const std::array values{t.inbound.packets, t.inbound.bytes, t.outbound.packets, t.outbound.bytes, t.east_west.packets, t.east_west.bytes};
        for (std::size_t i = 0; i < totals.size(); ++i) {
            if (values[i] > UINT64_MAX - totals[i]) throw std::overflow_error("network rate overflow");
            totals[i] += values[i];
        }
    }
    response += " ACTIVE " + std::to_string(duration);
    for (const auto value : totals) response += " " + std::to_string(value);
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
