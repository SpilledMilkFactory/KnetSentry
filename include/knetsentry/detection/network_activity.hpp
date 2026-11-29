// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include <knetsentry/agent/passive_sensor.hpp>
#include <span>
#include <vector>

namespace knetsentry::detection::network {

// Detection consent is independent of collection consent. All rules opt in.
struct Policy final {
    bool enabled{};
    std::uint64_t revision{};
    agent::passive::Policy sensor;
    std::uint16_t watched_local_tcp_port{};
    std::uint16_t watched_external_tcp_port{};
    std::uint16_t prohibited_external_tcp_port{};
    std::size_t distinct_local_peers{}; // Zero disables; otherwise 2..16.
    std::size_t packet_threshold{}; // Zero disables; otherwise 2..128.
    std::uint64_t window_ms{60000};
};

// References belong to one caller-authorized, integrity-checked snapshot.
// No independent store or broker authentication is performed here.
struct Observation final {
    std::uint64_t evidence_id{};
    agent::passive::Event event;
};
struct Snapshot final {
    bool authorized_verified{};
    std::uint64_t store_id{};
    std::uint64_t revision{};
    std::span<const Observation> observations;
};

enum class Status { Denied, Invalid, Unverified, Evaluated };
enum class Pattern { WatchedLocalService, WatchedExternalService, ProhibitedExternalService,
    LocalPeerFanout, PacketBurst };
struct Finding final {
    Pattern pattern;
    std::uint32_t version{1};
    std::vector<std::uint64_t> evidence_ids; // Ascending; trigger is last.
    bool operator==(const Finding&) const = default;
};
struct Report final {
    Status status{Status::Denied};
    std::uint64_t store_id{}, snapshot_revision{}, policy_revision{};
    agent::passive::Binding binding;
    std::size_t observed{};
    std::vector<Finding> findings;
    bool operator==(const Report&) const = default;
};
inline constexpr std::size_t max_observations = 128;
inline constexpr std::uint64_t max_window_ms = 600000;

// Stateless, one sensor binding, one ordered snapshot, partial observation only.
// Invalid input produces no partial findings. Allocation failures propagate.
// No finding establishes an authenticated asset, completed connection or compromise.
[[nodiscard]] Report evaluate(const Snapshot& snapshot, const Policy& policy);

} // namespace knetsentry::detection::network
