// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/detection/network_activity.hpp>

#include <algorithm>
#include <utility>

namespace knetsentry::detection::network {
namespace {
using agent::passive::Protocol;
using agent::passive::Scope;
using Address = std::array<std::uint8_t, 16>;

Report rejected(Status status) {
    Report report;
    report.status = status;
    return report;
}

bool valid_threshold(std::size_t value, std::size_t maximum) noexcept {
    return value == 0 || (value >= 2 && value <= maximum);
}

bool local_source(const agent::passive::Event& event) noexcept {
    return event.scope == Scope::BothLocal || event.scope == Scope::SourceLocal;
}

void emit(Report& report, Pattern pattern, std::vector<std::uint64_t> ids) {
    report.findings.push_back({pattern, 1, std::move(ids)});
}

bool matches_port(const agent::passive::Event& event, std::uint16_t port) noexcept {
    return port != 0 && event.protocol == Protocol::Tcp && event.destination.port == port;
}
} // namespace

Report evaluate(const Snapshot& snapshot, const Policy& policy) {
    if (!policy.enabled) { return rejected(Status::Denied); }
    if (!agent::passive::valid_policy(policy.sensor) || policy.revision == 0 ||
        !valid_threshold(policy.distinct_local_peers, 16) ||
        !valid_threshold(policy.packet_threshold, max_observations) ||
        policy.window_ms == 0 || policy.window_ms > max_window_ms ||
        (policy.watched_external_tcp_port != 0 &&
         policy.watched_external_tcp_port == policy.prohibited_external_tcp_port)) {
        return rejected(Status::Invalid);
    }
    if (!snapshot.authorized_verified) { return rejected(Status::Unverified); }
    if (snapshot.store_id == 0 || snapshot.revision == 0 ||
        snapshot.observations.size() > max_observations) { return rejected(Status::Invalid); }
    // Validate the entire batch before emitting any finding. IDs are in admission
    // order; decreasing observation timestamps invalidate the snapshot.
    std::uint64_t previous_id{}, previous_time{};
    for (const auto& observation : snapshot.observations) {
        if (observation.evidence_id <= previous_id || observation.event.observed_unix_ms < previous_time ||
            !agent::passive::valid_event(observation.event, policy.sensor)) { return rejected(Status::Invalid); }
        previous_id = observation.evidence_id;
        previous_time = observation.event.observed_unix_ms;
    }
    Report report;
    report.status = Status::Evaluated;
    report.store_id = snapshot.store_id;
    report.snapshot_revision = snapshot.revision;
    report.policy_revision = policy.revision;
    report.binding = policy.sensor.binding;
    report.observed = snapshot.observations.size();
    std::vector<Address> fanout_reported, burst_reported;
    for (std::size_t index = 0; index < snapshot.observations.size(); ++index) {
        const auto& current = snapshot.observations[index];
        const auto& event = current.event;
        if (!local_source(event)) { continue; }
        if (event.scope == Scope::BothLocal && matches_port(event, policy.watched_local_tcp_port)) {
            emit(report, Pattern::WatchedLocalService, {current.evidence_id});
        }
        if (event.scope == Scope::SourceLocal && matches_port(event, policy.watched_external_tcp_port)) {
            emit(report, Pattern::WatchedExternalService, {current.evidence_id});
        }
        if (event.scope == Scope::SourceLocal && matches_port(event, policy.prohibited_external_tcp_port)) {
            emit(report, Pattern::ProhibitedExternalService, {current.evidence_id});
        }
        const bool fanout = policy.distinct_local_peers != 0 && event.scope == Scope::BothLocal &&
            event.protocol == Protocol::Tcp && event.source.address != event.destination.address &&
            std::ranges::find(fanout_reported, event.source.address) == fanout_reported.end();
        const bool burst = policy.packet_threshold != 0 &&
            std::ranges::find(burst_reported, event.source.address) == burst_reported.end();
        if (!fanout && !burst) { continue; }
        std::vector<Address> peers;
        std::vector<std::uint64_t> peer_ids, packet_ids;
        // Scan newest to oldest, then reverse evidence to ascending order.
        for (std::size_t cursor = index + 1; cursor > 0; --cursor) {
            const auto& prior = snapshot.observations[cursor - 1];
            const auto& candidate = prior.event;
            if (event.observed_unix_ms - candidate.observed_unix_ms > policy.window_ms) { break; }
            if (!local_source(candidate) || candidate.source.address != event.source.address) { continue; }
            if (burst && packet_ids.size() < policy.packet_threshold) { packet_ids.push_back(prior.evidence_id); }
            if (fanout && peers.size() < policy.distinct_local_peers && candidate.scope == Scope::BothLocal &&
                candidate.protocol == Protocol::Tcp && candidate.destination.address != event.source.address &&
                std::ranges::find(peers, candidate.destination.address) == peers.end()) {
                peers.push_back(candidate.destination.address);
                peer_ids.push_back(prior.evidence_id);
            }
        }
        if (fanout && peers.size() == policy.distinct_local_peers) {
            std::ranges::reverse(peer_ids);
            emit(report, Pattern::LocalPeerFanout, std::move(peer_ids));
            fanout_reported.push_back(event.source.address);
        }
        if (burst && packet_ids.size() == policy.packet_threshold) {
            std::ranges::reverse(packet_ids);
            emit(report, Pattern::PacketBurst, std::move(packet_ids));
            burst_reported.push_back(event.source.address);
        }
    }
    return report;
}
} // namespace knetsentry::detection::network
