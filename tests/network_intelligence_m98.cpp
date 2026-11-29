// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/agent/connection_telemetry.hpp>
#include <knetsentry/agent/syslog_ingestion.hpp>
#include <knetsentry/core/asset_inventory.hpp>
#include <knetsentry/detection/network_activity.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <cstdlib>
#include <iostream>
#include <net/if.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {
namespace conn = knetsentry::agent::connections;
namespace logs = knetsentry::agent::syslog;
namespace assets = knetsentry::assets;
namespace sensor = knetsentry::agent::passive;
namespace rules = knetsentry::detection::network;

void require(bool ok, const char* message) {
    if (!ok) {
        std::cerr << "M9.8 failure: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

void unattributed(std::string_view address) {
    assets::Observation hint{};
    hint.address = address;
    const auto result = assets::correlate(hint);
    require(result.status == assets::Status::Ok && result.confidence == assets::Confidence::None &&
        !result.id && !result.inventory_available && result.hostname == assets::Agreement::NotCompared &&
        result.interface == assets::Agreement::NotCompared, "numeric observation promoted to identity");
}

struct Socket final {
    int fd;
    explicit Socket(int descriptor) : fd(descriptor) { require(fd >= 0, "fixture socket"); }
    ~Socket() { close(fd); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
};

sockaddr_in bind_local(const Socket& handle, const char* address) {
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    require(inet_pton(AF_INET, address, &endpoint.sin_addr) == 1 &&
        bind(handle.fd, reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == 0,
        "loopback bind");
    socklen_t length = sizeof(endpoint);
    require(getsockname(handle.fd, reinterpret_cast<sockaddr*>(&endpoint), &length) == 0 &&
        length == sizeof(endpoint) && endpoint.sin_port != 0, "loopback endpoint");
    return endpoint;
}

void transport_boundaries() {
    const Socket listener(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP));
    const Socket client(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP));
    const auto target = bind_local(listener, "127.0.0.1");
    const auto origin = bind_local(client, "127.0.0.2");
    require(listen(listener.fd, 1) == 0 &&
        connect(client.fd, reinterpret_cast<const sockaddr*>(&target), sizeof(target)) == 0,
        "loopback connect");
    const Socket server(accept4(listener.fd, nullptr, nullptr, SOCK_CLOEXEC));
    const auto index = if_nametoindex("lo");
    require(index != 0U, "loopback index");
    const conn::Policy tcp_policy{17, true, true, true, index, "lo", "127.0.0.1"};
    const auto incoming = conn::collect(server.fd, tcp_policy, 17, conn::LocalRole::Acceptor);
    const auto unknown = conn::collect(server.fd, tcp_policy, 17);
    require(incoming.status == conn::Status::Ok && incoming.event && unknown.status == conn::Status::Ok &&
        unknown.event, "valid TCP observations");
    if (!incoming.event || !unknown.event) { std::exit(EXIT_FAILURE); }
    const auto& connection = *incoming.event;
    require(connection.local.port == ntohs(target.sin_port) && connection.peer.port == ntohs(origin.sin_port) &&
        connection.local.address[3] == 1 && connection.peer.address[3] == 2 &&
        connection.source() == connection.peer && connection.destination() == connection.local &&
        unknown.event->local == connection.local && unknown.event->peer == connection.peer &&
        !unknown.event->source() && !unknown.event->destination(), "distinct addresses and orientation");
    const auto denied = conn::collect(server.fd, tcp_policy, 18);
    require(denied.status == conn::Status::Denied && !denied.event, "stale TCP authority");

    const Socket receiver(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP));
    const Socket sender(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP));
    const Socket outsider(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP));
    const int enabled = 1;
    require(setsockopt(receiver.fd, IPPROTO_IP, IP_PKTINFO, &enabled, sizeof(enabled)) == 0,
        "UDP destination metadata");
    const auto udp_target = bind_local(receiver, "127.0.0.1");
    const auto udp_origin = bind_local(sender, "127.0.0.2");
    const auto other = bind_local(outsider, "127.0.0.3");
    require(other.sin_addr.s_addr != udp_origin.sin_addr.s_addr, "distinct UDP sender");
    const std::array<std::string_view, 1> allowed{"127.0.0.2"};
    const logs::Policy policy{17, true, true, false, "127.0.0.1", ntohs(udp_target.sin_port), "lo", index, allowed};
    const auto transmit = [&](const Socket& source, std::string_view message) {
        require(sendto(source.fd, message.data(), message.size(), 0,
            reinterpret_cast<const sockaddr*>(&udp_target), sizeof(udp_target)) ==
            static_cast<ssize_t>(message.size()), "loopback datagram");
    };
    const auto reject = [&](logs::Status status) {
        const auto result = logs::receive(receiver.fd, policy, 17);
        require(result.status == status && !result.event, "UDP rejection with no event");
    };
    constexpr std::string_view claim = "<13>1 - shared-host app - - - synthetic";
    transmit(outsider, claim);
    reject(logs::Status::SenderDenied);
    transmit(sender, "<192>invalid-priority");
    reject(logs::Status::Malformed);
    transmit(sender, claim);
    const auto stale = logs::receive(receiver.fd, policy, 18);
    require(stale.status == logs::Status::Denied && !stale.event, "stale UDP authority");
    const auto valid = logs::receive(receiver.fd, policy, 17);
    require(valid.status == logs::Status::Accepted && valid.event, "valid UDP after rejection");
    if (!valid.event) { std::exit(EXIT_FAILURE); }
    const auto& event = *valid.event;
    require(event.sender == logs::Address{127, 0, 0, 2} && event.destination == logs::Address{127, 0, 0, 1} &&
        event.sender_port == ntohs(udp_origin.sin_port) && event.destination_port == ntohs(udp_target.sin_port) &&
        event.trust == logs::Trust::UnauthenticatedUdp && event.facility == 1 && event.severity == 5 &&
        event.text_size == 0 && std::ranges::all_of(event.text, [](char c) { return c == '\0'; }) &&
        std::equal(event.sender.begin(), event.sender.end(), connection.peer.address.begin()),
        "shared numeric address, distinct transport trust and omitted text");
    reject(logs::Status::NoData);
    unattributed("127.0.0.2");
    std::cout << "M9.8 distinct loopback TCP and UDP metadata, rejection recovery and no identity attribution: PASS\n";
}

class Source final : public sensor::Source {
public:
    sensor::Header header{};
    [[nodiscard]] sensor::Binding binding() const noexcept override { return header.binding; }
    [[nodiscard]] sensor::ReadStatus read(sensor::Header& output) noexcept override {
        output = header;
        return sensor::ReadStatus::Ready;
    }
};

void evidence_boundaries() {
    Source source;
    source.header.binding = {17, 23, 41, 3};
    source.header.observed_unix_ms = 500;
    source.header.ip_packet_size = 60;
    source.header.size = 24;
    source.header.bytes[0] = 0x45;
    source.header.bytes[3] = 60;
    source.header.bytes[9] = 6;
    source.header.bytes[20] = 0xc0;
    source.header.bytes[23] = 22;
    require(inet_pton(AF_INET, "192.0.2.10", source.header.bytes.data() + 12) == 1 &&
        inet_pton(AF_INET, "192.0.2.11", source.header.bytes.data() + 16) == 1, "synthetic header");
    rules::Policy policy{true, 9, {source.header.binding, true, true, false, "192.0.2.0/24"}, 22};
    const auto first = sensor::collect(source, policy.sensor, 17);
    require(first.status == sensor::Status::Accepted && first.event, "first passive observation");
    source.header.observed_unix_ms = 501;
    source.header.bytes[15] = 12;
    const auto second = sensor::collect(source, policy.sensor, 17);
    require(second.status == sensor::Status::Accepted && second.event, "changed passive address");
    if (!first.event || !second.event) { std::exit(EXIT_FAILURE); }
    require(first.event->source.address[3] == 10 && second.event->source.address[3] == 12 &&
        first.event->destination.address == second.event->destination.address, "exact address change");
    std::array rows{rules::Observation{71, *first.event}, rules::Observation{72, *second.event}};
    const auto report = rules::evaluate({true, 41, 5, rows}, policy);
    require(report.status == rules::Status::Evaluated && report.store_id == 41 && report.snapshot_revision == 5 &&
        report.policy_revision == 9 && report.observed == 2 && report.findings == std::vector<rules::Finding>{
        {rules::Pattern::WatchedLocalService, 1, {71}}, {rules::Pattern::WatchedLocalService, 1, {72}}},
        "exact independent evidence references");
    const auto other = rules::evaluate({true, 42, 6, rows}, policy);
    require(other.status == rules::Status::Evaluated && other.store_id == 42 && other.snapshot_revision == 6 &&
        other.findings == report.findings && other != report, "snapshot context must distinguish reused evidence IDs");
    unattributed("192.0.2.10");
    unattributed("192.0.2.12");
    const auto invalid_report = [&](rules::Status status, const rules::Report& result) {
        require(result.status == status && result.findings.empty() && result.observed == 0 &&
            result.store_id == 0 && result.snapshot_revision == 0 && result.policy_revision == 0,
            "rejection leaked partial evidence");
    };
    invalid_report(rules::Status::Unverified, rules::evaluate({false, 41, 5, rows}, policy));
    policy.enabled = false;
    invalid_report(rules::Status::Denied, rules::evaluate({true, 41, 5, rows}, policy));
    policy.enabled = true;
    rows[1].event.binding.generation = 16;
    invalid_report(rules::Status::Invalid, rules::evaluate({true, 41, 5, rows}, policy));
    rows[1].event = *second.event;
    rows[1].evidence_id = 71;
    invalid_report(rules::Status::Invalid, rules::evaluate({true, 41, 5, rows}, policy));
    std::cout << "M9.8 passive address changes, evidence namespace and fail-closed composition: PASS\n";
}
} // namespace

int main() {
    transport_boundaries();
    evidence_boundaries();
    return EXIT_SUCCESS;
}
