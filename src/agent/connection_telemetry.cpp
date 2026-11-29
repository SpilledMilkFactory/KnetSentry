// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/agent/connection_telemetry.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <ifaddrs.h>
#include <limits>
#include <net/if.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

namespace knetsentry::agent::connections {
namespace {

bool link_local(const Endpoint& endpoint) noexcept {
    return endpoint.family == Family::IPv6 && endpoint.address[0] == 0xfeU &&
        (endpoint.address[1] & 0xc0U) == 0x80U;
}

bool valid_address(const Endpoint& endpoint) noexcept {
    if (endpoint.family == Family::IPv4) {
        return endpoint.address[0] != 0U && endpoint.address[0] < 224U;
    }
    const auto& bytes = endpoint.address;
    return bytes[0] != 0xffU &&
        std::any_of(bytes.begin(), bytes.end(), [](auto byte) { return byte != 0U; }) &&
        !(std::all_of(bytes.begin(), bytes.begin() + 10, [](auto byte) { return byte == 0U; }) &&
          bytes[10] == 0xffU && bytes[11] == 0xffU);
}

std::optional<Endpoint> parse_address(std::string_view address) noexcept {
    std::array<char, INET6_ADDRSTRLEN> text{};
    if (address.empty() || address.size() >= text.size() ||
        address.find('\0') != std::string_view::npos) return std::nullopt;
    std::copy(address.begin(), address.end(), text.begin());
    Endpoint result;
    if (inet_pton(AF_INET, text.data(), result.address.data()) != 1) {
        result.family = Family::IPv6;
        if (inet_pton(AF_INET6, text.data(), result.address.data()) != 1) return std::nullopt;
    }
    if (!valid_address(result)) return std::nullopt;
    return result;
}

std::optional<Endpoint> decode(const sockaddr* address, socklen_t size) noexcept {
    if (address == nullptr || size < sizeof(sa_family_t)) return std::nullopt;
    Endpoint result;
    if (address->sa_family == AF_INET && size == sizeof(sockaddr_in)) {
        sockaddr_in value{};
        std::memcpy(&value, address, sizeof(value));
        std::memcpy(result.address.data(), &value.sin_addr, sizeof(value.sin_addr));
        result.port = ntohs(value.sin_port);
    } else if (address->sa_family == AF_INET6 && size == sizeof(sockaddr_in6)) {
        sockaddr_in6 value{};
        std::memcpy(&value, address, sizeof(value));
        result.family = Family::IPv6;
        std::memcpy(result.address.data(), &value.sin6_addr, sizeof(value.sin6_addr));
        result.port = ntohs(value.sin6_port);
        result.zone = value.sin6_scope_id;
    } else {
        return std::nullopt;
    }
    if (!valid_address(result) || (link_local(result) != (result.zone != 0U))) return std::nullopt;
    return result;
}

bool same_address(const Endpoint& first, const Endpoint& second) noexcept {
    return first.family == second.family && first.address == second.address;
}

bool attached(const Endpoint& local, std::uint32_t index, std::string_view name) noexcept {
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) != 0) return false;
    bool found = false;
    bool valid = true;
    std::size_t count = 0;
    for (const auto* entry = list; entry != nullptr; entry = entry->ifa_next) {
        if (++count > 4096U) { valid = false; break; }
        if (entry->ifa_addr == nullptr) continue;
        const auto family = entry->ifa_addr->sa_family;
        const auto size = family == AF_INET ? sizeof(sockaddr_in) :
            family == AF_INET6 ? sizeof(sockaddr_in6) : 0U;
        if (size == 0U) continue;
        const auto candidate = decode(entry->ifa_addr, static_cast<socklen_t>(size));
        if (!candidate || !same_address(local, *candidate)) continue;
        if (found || entry->ifa_name == nullptr || if_nametoindex(entry->ifa_name) != index ||
            name != entry->ifa_name ||
            (entry->ifa_flags & IFF_UP) == 0U) { valid = false; break; }
        found = true;
    }
    freeifaddrs(list);
    return valid && found;
}

bool same_namespace(int fd) noexcept {
    std::uint64_t observed = 0;
    socklen_t size = sizeof(observed);
    if (getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &observed, &size) != 0 ||
        size != sizeof(observed) || observed == 0U) return false;
    const int reference = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (reference < 0) return false;
    std::uint64_t current = 0;
    size = sizeof(current);
    const int status = getsockopt(reference, SOL_SOCKET, SO_NETNS_COOKIE, &current, &size);
    close(reference);
    return status == 0 && size == sizeof(current) && observed == current;
}

bool valid_name(std::string_view name) noexcept {
    return !name.empty() && name.size() < IFNAMSIZ &&
        std::all_of(name.begin(), name.end(), [](char value) {
            return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
                (value >= '0' && value <= '9') || value == '_' || value == '-' || value == '.';
        });
}

bool established(int fd) noexcept {
    int protocol = 0;
    socklen_t size = sizeof(protocol);
    if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &size) != 0 ||
        size != sizeof(protocol) || protocol != IPPROTO_TCP) return false;
    int type = 0;
    size = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) != 0 ||
        size != sizeof(type) || type != SOCK_STREAM) return false;
    tcp_info info{};
    size = sizeof(info);
    return getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &size) == 0 &&
        size >= sizeof(info.tcpi_state) && info.tcpi_state == TCP_ESTABLISHED;
}

std::optional<Endpoint> socket_endpoint(int fd, bool peer) noexcept {
    sockaddr_storage address{};
    socklen_t size = sizeof(address);
    const int status = peer ? getpeername(fd, reinterpret_cast<sockaddr*>(&address), &size) :
        getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size);
    if (status != 0) return std::nullopt;
    auto result = decode(reinterpret_cast<const sockaddr*>(&address), size);
    if (!result || result->port == 0U) return std::nullopt;
    return result;
}

std::optional<std::uint64_t> now_ms() noexcept {
    timespec now{};
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 ||
        now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) return std::nullopt;
    const auto seconds = static_cast<std::uint64_t>(now.tv_sec);
    if (seconds > (std::numeric_limits<std::uint64_t>::max() - 999U) / 1000U) return std::nullopt;
    return seconds * 1000U + static_cast<std::uint64_t>(now.tv_nsec / 1000000L);
}

} // namespace

std::optional<Endpoint> Event::source() const noexcept {
    if (role == LocalRole::Initiator) return local;
    if (role == LocalRole::Acceptor) return peer;
    return std::nullopt;
}

std::optional<Endpoint> Event::destination() const noexcept {
    if (role == LocalRole::Initiator) return peer;
    if (role == LocalRole::Acceptor) return local;
    return std::nullopt;
}

Result collect(int socket_fd, const Policy& policy, std::uint64_t expected_generation,
    LocalRole role) noexcept {
    if (!policy.approved_host_integration || !policy.collection_enabled || !policy.peer_metadata_allowed ||
        expected_generation == 0U || policy.generation != expected_generation) return {Status::Denied, {}};
    const auto approved = parse_address(policy.local_address);
    if (!approved || policy.interface_index == 0U || !valid_name(policy.interface_name) ||
        (role != LocalRole::Unknown && role != LocalRole::Initiator && role != LocalRole::Acceptor)) {
        return {Status::InvalidPolicy, {}};
    }
    if (socket_fd < 0 || !established(socket_fd)) return {Status::InvalidSocket, {}};
    if (!same_namespace(socket_fd)) return {Status::ScopeMismatch, {}};
    const auto local = socket_endpoint(socket_fd, false);
    if (!local) return {Status::InvalidSocket, {}};
    if (!same_address(*local, *approved) || (local->zone != 0U && local->zone != policy.interface_index) ||
        !attached(*local, policy.interface_index, policy.interface_name)) return {Status::ScopeMismatch, {}};
    const auto peer = socket_endpoint(socket_fd, true);
    if (!peer || peer->family != local->family || (peer->zone != 0U && peer->zone != policy.interface_index)) {
        return {Status::InvalidSocket, {}};
    }
    if (!same_namespace(socket_fd) || !established(socket_fd) || socket_endpoint(socket_fd, false) != local ||
        socket_endpoint(socket_fd, true) != peer || !attached(*local, policy.interface_index, policy.interface_name)) {
        return {Status::Unavailable, {}};
    }
    const auto time = now_ms();
    if (!time) return {Status::Unavailable, {}};
    return {Status::Ok, Event{*time, policy.generation, policy.interface_index, *local, *peer, role}};
}

} // namespace knetsentry::agent::connections
