// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/agent/syslog_ingestion.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <ifaddrs.h>
#include <limits>
#include <net/if.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

namespace knetsentry::agent::syslog {
namespace {

bool unicast(const Address& address) noexcept {
    return address[0] != 0U && address[0] < 224U;
}

Address bytes(in_addr address) noexcept {
    Address result{};
    std::memcpy(result.data(), &address, result.size());
    return result;
}

std::optional<Address> parse(std::string_view literal) noexcept {
    std::array<char, INET_ADDRSTRLEN> buffer{};
    if (literal.empty() || literal.size() >= buffer.size() ||
        literal.find('\0') != std::string_view::npos) return {};
    std::copy(literal.begin(), literal.end(), buffer.begin());
    in_addr value{};
    if (inet_pton(AF_INET, buffer.data(), &value) != 1) return {};
    const auto result = bytes(value);
    if (!unicast(result)) return {};
    return result;
}

bool option_is(int fd, int level, int option, int expected) noexcept {
    int actual = 0;
    socklen_t size = sizeof(actual);
    return getsockopt(fd, level, option, &actual, &size) == 0 &&
        size == sizeof(actual) && actual == expected;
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

bool bound_socket(int fd, const Address& local, std::uint16_t port) noexcept {
    if (!option_is(fd, SOL_SOCKET, SO_DOMAIN, AF_INET) ||
        !option_is(fd, SOL_SOCKET, SO_TYPE, SOCK_DGRAM) ||
        !option_is(fd, SOL_SOCKET, SO_PROTOCOL, IPPROTO_UDP) ||
        !option_is(fd, IPPROTO_IP, IP_PKTINFO, 1) || !same_namespace(fd)) return false;
    sockaddr_in address{};
    socklen_t size = sizeof(address);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size) != 0 ||
        size != sizeof(address) || address.sin_family != AF_INET ||
        bytes(address.sin_addr) != local || ntohs(address.sin_port) != port) return false;
    size = sizeof(address);
    return getpeername(fd, reinterpret_cast<sockaddr*>(&address), &size) == -1 && errno == ENOTCONN;
}

std::uint32_t number(const Address& address) noexcept {
    std::uint32_t result = 0;
    for (const auto byte : address) result = (result << 8U) | byte;
    return result;
}

// Require one current up attachment, a contiguous nonzero mask, and on-link
// unicast approvals. Routed VLAN sources need a later explicit route contract.
bool attached(const Policy& policy, const Address& local,
    std::span<const Address> senders) noexcept {
    ifaddrs* list = nullptr;
    if (getifaddrs(&list) != 0) return false;
    bool found = false;
    bool valid = true;
    std::size_t count = 0;
    for (const auto* entry = list; entry != nullptr; entry = entry->ifa_next) {
        if (++count > 4096U) { valid = false; break; }
        if (entry->ifa_addr == nullptr || entry->ifa_addr->sa_family != AF_INET) continue;
        sockaddr_in address{};
        std::memcpy(&address, entry->ifa_addr, sizeof(address));
        if (bytes(address.sin_addr) != local) continue;
        if (found || entry->ifa_name == nullptr || policy.interface_name != entry->ifa_name ||
            if_nametoindex(entry->ifa_name) != policy.interface_index ||
            (entry->ifa_flags & IFF_UP) == 0U || entry->ifa_netmask == nullptr ||
            entry->ifa_netmask->sa_family != AF_INET) { valid = false; break; }
        sockaddr_in mask_address{};
        std::memcpy(&mask_address, entry->ifa_netmask, sizeof(mask_address));
        const auto mask = number(bytes(mask_address.sin_addr));
        const auto host = ~mask;
        const auto network = number(local) & mask;
        if (mask == 0U || (host & (host + 1U)) != 0U) { valid = false; break; }
        const auto usable = [mask, host, network](const Address& candidate) {
            const auto value = number(candidate);
            return (value & mask) == network &&
                (host <= 1U || (value != network && value != (network | host)));
        };
        if (!usable(local) || !std::all_of(senders.begin(), senders.end(), usable)) {
            valid = false;
            break;
        }
        found = true;
    }
    freeifaddrs(list);
    return valid && found;
}

std::optional<std::uint64_t> now_ms() noexcept {
    timespec now{};
    if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0 ||
        now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) return {};
    const auto seconds = static_cast<std::uint64_t>(now.tv_sec);
    if (seconds > (std::numeric_limits<std::uint64_t>::max() - 999U) / 1000U) return {};
    return seconds * 1000U + static_cast<std::uint64_t>(now.tv_nsec / 1000000L);
}

// Strict PRI envelope plus opaque printable ASCII body, not a full RFC parser.
std::optional<unsigned> priority(std::string_view message, std::size_t& start) noexcept {
    if (message.size() < 4U || message.front() != '<') return {};
    unsigned value = 0;
    std::size_t pos = 1;
    while (pos < message.size() && message[pos] >= '0' && message[pos] <= '9') {
        if (pos > 3U || (pos > 1U && message[1] == '0')) return {};
        value = value * 10U + static_cast<unsigned>(message[pos] - '0');
        ++pos;
    }
    if (pos == 1U || pos >= message.size() || message[pos] != '>' || value > 191U) return {};
    start = pos + 1U;
    const auto body = message.substr(start);
    if (body.empty() || !std::all_of(body.begin(), body.end(), [](char c) {
            return c >= ' ' && c <= '~';
        }) || std::all_of(body.begin(), body.end(), [](char c) { return c == ' '; })) return {};
    return value;
}

} // namespace

Result receive(int fd, const Policy& policy, std::uint64_t expected_generation) noexcept {
    if (!policy.collection_enabled || !policy.allow_unauthenticated_udp ||
        expected_generation == 0U || policy.generation != expected_generation) return {Status::Denied, {}};
    const auto local = parse(policy.local_address);
    if (!local || policy.local_port == 0U || policy.interface_index == 0U ||
        policy.interface_name.empty() || policy.interface_name.size() >= IFNAMSIZ ||
        policy.interface_name.find('\0') != std::string_view::npos ||
        policy.senders.empty() || policy.senders.size() > max_senders) return {Status::InvalidPolicy, {}};
    std::array<Address, max_senders> approved{};
    std::size_t count = 0;
    for (const auto literal : policy.senders) {
        const auto address = parse(literal);
        const auto previous = std::span(approved).first(count);
        if (!address || std::find(previous.begin(), previous.end(), *address) != previous.end())
            return {Status::InvalidPolicy, {}};
        approved[count++] = *address;
    }
    const auto senders = std::span(approved).first(count);
    if (!bound_socket(fd, *local, policy.local_port)) return {Status::InvalidSocket, {}};
    if (!attached(policy, *local, senders)) return {Status::ScopeMismatch, {}};

    std::array<char, max_datagram> buffer{};
    sockaddr_in peer{};
    iovec vector{buffer.data(), buffer.size()};
    alignas(cmsghdr) std::array<unsigned char, CMSG_SPACE(sizeof(in_pktinfo))> control{};
    msghdr message{};
    message.msg_name = &peer;
    message.msg_namelen = sizeof(peer);
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    message.msg_control = control.data();
    message.msg_controllen = control.size();
    const auto received = recvmsg(fd, &message, MSG_DONTWAIT | MSG_TRUNC);
    if (received < 0) return {errno == EAGAIN || errno == EWOULDBLOCK ? Status::NoData : Status::Unavailable, {}};
    if ((message.msg_flags & MSG_TRUNC) != 0 || received > static_cast<ssize_t>(buffer.size()))
        return {Status::Oversized, {}};
    if ((message.msg_flags & MSG_CTRUNC) != 0 || message.msg_namelen != sizeof(peer) ||
        peer.sin_family != AF_INET || peer.sin_port == 0U) return {Status::ScopeMismatch, {}};
    // Exactly one kernel-supplied IP_PKTINFO record. Unknown ancillary data fails closed.
    const auto* header = CMSG_FIRSTHDR(&message);
    if (header == nullptr || header->cmsg_level != IPPROTO_IP || header->cmsg_type != IP_PKTINFO ||
        header->cmsg_len != CMSG_LEN(sizeof(in_pktinfo)) ||
        message.msg_controllen != CMSG_SPACE(sizeof(in_pktinfo))) return {Status::ScopeMismatch, {}};
    in_pktinfo info{};
    std::memcpy(&info, CMSG_DATA(header), sizeof(info));
    if (info.ipi_ifindex <= 0 || static_cast<std::uint32_t>(info.ipi_ifindex) != policy.interface_index ||
        bytes(info.ipi_addr) != *local || bytes(info.ipi_spec_dst) != *local) return {Status::ScopeMismatch, {}};
    const auto sender = bytes(peer.sin_addr);
    if (std::find(senders.begin(), senders.end(), sender) == senders.end()) return {Status::SenderDenied, {}};
    const auto size = static_cast<std::size_t>(received);
    const std::string_view datagram(buffer.data(), size);
    std::size_t start = 0;
    const auto pri = priority(datagram, start);
    if (!pri) return {Status::Malformed, {}};
    if (!bound_socket(fd, *local, policy.local_port) || !attached(policy, *local, senders))
        return {Status::ScopeMismatch, {}};
    const auto time = now_ms();
    if (!time) return {Status::Unavailable, {}};
    Event event;
    event.observed_unix_ms = *time;
    event.policy_generation = policy.generation;
    event.interface_index = policy.interface_index;
    event.sender = sender;
    event.destination = *local;
    event.sender_port = ntohs(peer.sin_port);
    event.destination_port = policy.local_port;
    event.facility = static_cast<std::uint8_t>(*pri / 8U);
    event.severity = static_cast<std::uint8_t>(*pri % 8U);
    event.datagram_size = size;
    if (policy.retain_text) {
        const auto body = datagram.substr(start);
        event.text_size = body.size();
        std::copy(body.begin(), body.end(), event.text.begin());
    }
    return {Status::Accepted, event};
}

} // namespace knetsentry::agent::syslog
