// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/detection/network_activity.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <cstdlib>
#include <iostream>

namespace {
namespace net = knetsentry::detection::network;
namespace sensor = knetsentry::agent::passive;
using net::Pattern;
constexpr sensor::Binding binding{7, 42, 81, 3};

void check(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "M9.7 failure: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

net::Policy policy() {
    return {true, 4, {binding, true, true, true, "192.0.2.0/24"}, 22, 8443, 445, 3, 4, 100};
}

net::Observation observation(std::uint64_t id, std::uint64_t time, const char* from,
    const char* to, sensor::Scope scope, std::uint16_t port = 443) {
    sensor::Event event;
    event.binding = binding;
    event.observed_unix_ms = time;
    event.ip_packet_size = 60;
    event.scope = scope;
    check(inet_pton(AF_INET, from, event.source.address.data()) == 1, "source fixture");
    check(inet_pton(AF_INET, to, event.destination.address.data()) == 1, "destination fixture");
    event.source.port = 49152;
    event.destination.port = port;
    return {id, event};
}

net::Report run(std::span<const net::Observation> observations, const net::Policy& config = policy()) {
    return net::evaluate({true, 19, 31, observations}, config);
}

bool has(const net::Report& report, Pattern pattern, const std::vector<std::uint64_t>& ids) {
    return std::ranges::any_of(report.findings, [&](const net::Finding& finding) {
        return finding.pattern == pattern && finding.version == 1 && finding.evidence_ids == ids;
    });
}

void refused(const net::Report& report, net::Status expected = net::Status::Invalid) {
    check(report.status == expected && report.findings.empty() && report.observed == 0 &&
        report.store_id == 0 && report.snapshot_revision == 0 && report.policy_revision == 0,
        "refusal publishes no partial result");
}

void rules() {
    using sensor::Scope;
    const std::array rows{
        observation(1, 100, "192.0.2.4", "192.0.2.7", Scope::BothLocal, 22),
        observation(2, 120, "192.0.2.4", "198.51.100.5", Scope::SourceLocal, 8443),
        observation(3, 130, "192.0.2.4", "198.51.100.5", Scope::SourceLocal, 445),
        observation(4, 140, "192.0.2.4", "192.0.2.8", Scope::BothLocal),
        observation(5, 200, "192.0.2.4", "192.0.2.9", Scope::BothLocal),
        observation(6, 201, "198.51.100.5", "192.0.2.4", Scope::DestinationLocal, 445)};
    const auto report = run(rows);
    check(report.status == net::Status::Evaluated && report.observed == rows.size() &&
        report.store_id == 19 && report.snapshot_revision == 31 && report.policy_revision == 4 &&
        report.binding == binding && report.findings.size() == 5, "exact report context and count");
    check(has(report, Pattern::WatchedLocalService, {1}) && has(report, Pattern::WatchedExternalService, {2}) &&
        has(report, Pattern::ProhibitedExternalService, {3}) && has(report, Pattern::PacketBurst, {1, 2, 3, 4}) &&
        has(report, Pattern::LocalPeerFanout, {1, 4, 5}), "all rules preserve exact evidence");
    check(report == run(rows), "deterministic replay");
    auto config = policy();
    config.watched_local_tcp_port = 0;
    config.watched_external_tcp_port = 0;
    config.prohibited_external_tcp_port = 0;
    config.distinct_local_peers = 0;
    config.packet_threshold = 0;
    check(run(rows, config).findings.empty(), "all rules opt in");
    const std::array benign{
        observation(1, 100, "192.0.2.4", "198.51.100.5", Scope::SourceLocal),
        observation(2, 101, "198.51.100.5", "192.0.2.4", Scope::DestinationLocal, 445),
        observation(3, 102, "192.0.2.4", "192.0.2.7", Scope::BothLocal),
        observation(4, 201, "192.0.2.4", "192.0.2.7", Scope::BothLocal),
        observation(5, 203, "192.0.2.4", "192.0.2.8", Scope::BothLocal),
        observation(6, 203, "192.0.2.5", "192.0.2.9", Scope::BothLocal)};
    check(run(benign).findings.empty(), "ordinary traffic, repeated peer, expired observation, separate source");
    auto udp = rows[0];
    udp.event.protocol = sensor::Protocol::Udp;
    check(run(std::span(&udp, 1)).findings.empty(), "UDP is not TCP rule evidence");
    std::cout << "M9.7 deterministic network rules and exact evidence: PASS\n";
}

void authorization() {
    const auto row = observation(1, 100, "192.0.2.4", "192.0.2.7", sensor::Scope::BothLocal, 22);
    const std::array rows{row, observation(2, 101, "192.0.2.4", "198.51.100.5", sensor::Scope::SourceLocal, 445)};
    refused(run(rows, {}), net::Status::Denied);
    refused(net::evaluate({false, 19, 31, rows}, policy()), net::Status::Unverified);
    refused(net::evaluate({true, 0, 31, rows}, policy()));
    refused(net::evaluate({true, 19, 0, rows}, policy()));
    auto config = policy();
    config.sensor.external_peer_metadata_allowed = false;
    refused(run(rows, config));
    config = policy();
    config.sensor.approved_segment = "192.0.2.1/24";
    refused(run({}, config));
    config = policy();
    config.sensor.collection_enabled = false;
    refused(run(rows, config));
    config = policy();
    config.distinct_local_peers = 17;
    refused(run(rows, config));
    config = policy();
    config.window_ms = 0;
    refused(run(rows, config));
    config = policy();
    config.watched_external_tcp_port = config.prohibited_external_tcp_port;
    refused(run(rows, config));
    auto invalid = rows;
    invalid[1].evidence_id = 1;
    refused(run(invalid));
    invalid = rows;
    invalid[1].event.observed_unix_ms = 99;
    refused(run(invalid));
    invalid = rows;
    ++invalid[1].event.binding.generation;
    refused(run(invalid));
    invalid = rows;
    invalid[1].event.scope = sensor::Scope::BothLocal;
    refused(run(invalid));
    invalid = rows;
    invalid[1].event.destination.address[15] = 1;
    refused(run(invalid));
    invalid = rows;
    invalid[1].event.destination.port.reset();
    refused(run(invalid));
    invalid = rows;
    invalid[1].event.ip_packet_size = 39;
    refused(run(invalid));
    check(run({}).status == net::Status::Evaluated, "verified empty snapshot is not refusal");
    std::cout << "M9.7 authorization, scope and malformed batch rejection: PASS\n";
}

class FixtureSource final : public sensor::Source {
public:
    sensor::Header header;
    [[nodiscard]] sensor::Binding binding() const noexcept override { return header.binding; }
    [[nodiscard]] sensor::ReadStatus read(sensor::Header& output) noexcept override {
        output = header;
        return sensor::ReadStatus::Ready;
    }
};

void adapter() {
    FixtureSource source;
    source.header.binding = binding;
    source.header.observed_unix_ms = 100;
    source.header.ip_packet_size = 60;
    source.header.size = 24;
    source.header.bytes[0] = 0x45;
    source.header.bytes[3] = 60;
    source.header.bytes[9] = 6;
    check(inet_pton(AF_INET, "192.0.2.4", source.header.bytes.data() + 12) == 1 &&
        inet_pton(AF_INET, "192.0.2.7", source.header.bytes.data() + 16) == 1, "adapter addresses");
    source.header.bytes[20] = 0xc0;
    source.header.bytes[23] = 22;
    const auto config = policy();
    const auto collected = sensor::collect(source, config.sensor, binding.generation);
    check(collected.status == sensor::Status::Accepted && collected.event.has_value(), "adapter accepted metadata");
    if (!collected.event) { std::exit(EXIT_FAILURE); }
    const net::Observation admitted{73, *collected.event};
    check(has(run(std::span(&admitted, 1), config), Pattern::WatchedLocalService, {73}), "adapter-to-detector evidence");
    std::cout << "M9.7 synthetic adapter to detector composition: PASS\n";
}

void bounds() {
    std::vector<net::Observation> rows;
    for (std::size_t index = 0; index < net::max_observations; ++index) {
        rows.push_back(observation(index + 1, 100, "192.0.2.4", "192.0.2.7", sensor::Scope::BothLocal));
    }
    auto config = policy();
    config.packet_threshold = net::max_observations;
    const auto report = run(rows, config);
    check(report.findings.size() == 1 && report.findings.front().pattern == Pattern::PacketBurst &&
        report.findings.front().evidence_ids.size() == net::max_observations &&
        report.findings.front().evidence_ids.front() == 1 && report.findings.front().evidence_ids.back() == 128,
        "maximum packet evidence and no repeated-peer fanout");
    rows.push_back(observation(129, 100, "192.0.2.4", "192.0.2.7", sensor::Scope::BothLocal));
    refused(run(rows, config));
    rows.resize(4);
    check(run(rows).findings.size() == 1, "equal timestamps accepted");
    rows.push_back(observation(5, 100, "192.0.2.4", "192.0.2.7", sensor::Scope::BothLocal));
    check(run(rows).findings.size() == 1, "one aggregate per source per snapshot");
    // IPv6 validation uses the same scope contract, including family-specific size.
    auto v6 = rows.front();
    v6.event.family = sensor::Family::IPv6;
    v6.event.source.address = {};
    v6.event.destination.address = {};
    check(inet_pton(AF_INET6, "fd12:3456::4", v6.event.source.address.data()) == 1 &&
        inet_pton(AF_INET6, "fd12:3456::7", v6.event.destination.address.data()) == 1, "IPv6 fixture");
    v6.event.destination.port = 22;
    config = policy();
    config.sensor.approved_segment = "fd12:3456::/64";
    check(has(run(std::span(&v6, 1), config), Pattern::WatchedLocalService, {1}), "IPv6 local rule");
    v6.event.ip_packet_size = 59;
    refused(run(std::span(&v6, 1), config));
    std::cout << "M9.7 bounded windows, capacity and IPv6: PASS\n";
}
} // namespace

int main() {
    rules();
    authorization();
    adapter();
    bounds();
}
