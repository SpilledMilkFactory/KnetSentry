// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/agent/connection_telemetry.hpp>

#include <arpa/inet.h>
#include <bit>
#include <fcntl.h>
#include <iostream>
#include <net/if.h>
#include <sys/socket.h>
#include <type_traits>
#include <unistd.h>

using namespace knetsentry::agent::connections;
namespace {
struct Fd final {
    int value;
    explicit Fd(int descriptor) noexcept : value(descriptor) {}
    ~Fd() { if (value >= 0) close(value); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};
int failures = 0;
void check(bool condition, std::string_view label) {
    if (!condition) { std::cerr << "M9.3 failed: " << label << '\n'; ++failures; }
}
void rejected(const Result& result, Status status, std::string_view label) {
    check(result.status == status && !result.event, label);
}

template<class Address>
void exercise(Address address, int family, std::string_view literal, Family expected_family) {
    const Fd listener(socket(family, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP));
    const Fd client(socket(family, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP));
    if (listener.value < 0 || client.value < 0) { check(false, "fixture sockets"); return; }
    auto* endpoint = reinterpret_cast<sockaddr*>(&address);
    socklen_t size = sizeof(address);
    if (bind(listener.value, endpoint, size) != 0 || listen(listener.value, 1) != 0 ||
        getsockname(listener.value, endpoint, &size) != 0 ||
        connect(client.value, endpoint, size) != 0) { check(false, "loopback connection"); return; }
    const Fd server(accept4(listener.value, nullptr, nullptr, SOCK_CLOEXEC));
    if (server.value < 0) { check(false, "accept"); return; }
    const auto index = if_nametoindex("lo");
    if (index == 0U) { check(false, "loopback interface"); return; }
    const Policy policy{7, true, true, true, index, "lo", literal};
    const char payload = 'x';
    check(send(client.value, &payload, 1, MSG_NOSIGNAL) == 1, "synthetic payload sent");
    const auto outbound = collect(client.value, policy, 7, LocalRole::Initiator);
    const auto inbound = collect(server.value, policy, 7, LocalRole::Acceptor);
    const auto unknown = collect(client.value, policy, 7);
    check(outbound.status == Status::Ok && inbound.status == Status::Ok && unknown.status == Status::Ok &&
        outbound.event && inbound.event && unknown.event, "approved snapshots");
    if (outbound.event && inbound.event && unknown.event) {
        const auto& first = *outbound.event;
        const auto& second = *inbound.event;
        check(first.local == second.peer && first.peer == second.local, "real tuple reversed at peer");
        std::array<std::uint8_t, 16> expected_address{};
        check(inet_pton(family, literal.data(), expected_address.data()) == 1 &&
            first.local.address == expected_address && first.peer.address == expected_address,
            "exact numeric address bytes retained");
        const auto expected_port = [&] {
            if constexpr (std::is_same_v<Address, sockaddr_in>) return ntohs(address.sin_port);
            else return ntohs(address.sin6_port);
        }();
        check(first.peer.port == expected_port, "exact listener port retained");
        check(first.local.family == expected_family && first.peer.family == expected_family &&
            first.local.port != 0U && first.peer.port != 0U, "family and ports retained");
        check(first.source() == second.source() && first.destination() == second.destination() &&
            first.source() == first.local && first.destination() == first.peer, "caller-oriented tuple");
        check(!unknown.event->source() && !unknown.event->destination() &&
            unknown.event->local == first.local && unknown.event->peer == first.peer, "unknown direction retained");
        check(first.policy_generation == 7U && first.local_interface_index == index &&
            first.observed_unix_ms != 0U, "scope and time retained");
    }
    char received = '\0';
    check(recv(server.value, &received, 1, MSG_DONTWAIT) == 1 && received == payload, "payload not consumed");
    auto denied = policy;
    denied.collection_enabled = false;
    rejected(collect(client.value, denied, 7), Status::Denied, "collection disabled");
    denied = policy;
    denied.approved_host_integration = false;
    rejected(collect(client.value, denied, 7), Status::Denied, "host consent absent");
    denied = policy;
    denied.peer_metadata_allowed = false;
    rejected(collect(client.value, denied, 7), Status::Denied, "peer privacy denied");
    rejected(collect(client.value, policy, 8), Status::Denied, "stale generation");
    rejected(collect(client.value, policy, 0), Status::Denied, "zero generation");
    denied = policy;
    denied.local_address = family == AF_INET ? "127.0.0.2" : "::2";
    rejected(collect(client.value, denied, 7), Status::ScopeMismatch, "unapproved address");
    denied = policy;
    denied.interface_index = index + 1U;
    rejected(collect(client.value, denied, 7), Status::ScopeMismatch, "wrong interface");
    denied = policy;
    denied.interface_name = "wrong";
    rejected(collect(client.value, denied, 7), Status::ScopeMismatch, "wrong interface name");
    denied.interface_name = "lo";
    denied.interface_index = 0;
    rejected(collect(client.value, denied, 7), Status::InvalidPolicy, "missing interface");
    for (const auto invalid : {"", "localhost", "0.0.0.0", "::", "::ffff:127.0.0.1", "ff02::1", "224.0.0.1", "127.0.0.1/8"}) {
        denied = policy;
        denied.local_address = invalid;
        rejected(collect(client.value, denied, 7), Status::InvalidPolicy, "invalid address");
    }
    denied = policy;
    denied.local_address = std::string_view("127.0.0.1\0x", 11);
    rejected(collect(client.value, denied, 7), Status::InvalidPolicy, "embedded NUL");
    rejected(collect(client.value, policy, 7, std::bit_cast<LocalRole>(std::uint8_t{255})), Status::InvalidPolicy, "invalid role");
    rejected(collect(listener.value, policy, 7), Status::InvalidSocket, "listener rejected");
    rejected(collect(-1, policy, 7), Status::InvalidSocket, "invalid descriptor");
    const Fd udp(socket(family, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP));
    check(udp.value >= 0, "UDP fixture");
    rejected(collect(udp.value, policy, 7), Status::InvalidSocket, "UDP rejected");
    const Fd file(open("/dev/null", O_RDONLY | O_CLOEXEC));
    check(file.value >= 0, "regular descriptor fixture");
    rejected(collect(file.value, policy, 7), Status::InvalidSocket, "non-socket descriptor");
    const int closed = dup(client.value);
    if (closed < 0) { check(false, "duplicate fixture"); return; }
    check(close(closed) == 0, "closed fixture");
    rejected(collect(closed, policy, 7), Status::InvalidSocket, "closed descriptor rejected");
}
} // namespace

int main() {
    sockaddr_in ipv4{};
    ipv4.sin_family = AF_INET;
    ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    exercise(ipv4, AF_INET, "127.0.0.1", Family::IPv4);
    sockaddr_in6 ipv6{};
    ipv6.sin6_family = AF_INET6;
    ipv6.sin6_addr = in6addr_loopback;
    exercise(ipv6, AF_INET6, "::1", Family::IPv6);
    if (failures != 0) return 1;
    std::cout << "M9.3 real IPv4 and IPv6 TCP connection metadata and privacy: PASS\n"
              << "M9.3 denied scope, stale consent and invalid sockets: PASS\n";
    return 0;
}
