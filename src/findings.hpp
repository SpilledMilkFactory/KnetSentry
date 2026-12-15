// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "traffic_core.hpp"
#include "rule_registry.hpp"
#include <atomic>
namespace ks {
enum class FindingKind { port_fanout, peer_fanout, legacy_port, external_smb, external_fanout, recurring_external, discovery_correlation,
    udp_port_fanout, udp_peer_fanout, udp_external_fanout, external_dns_ports, inbound_admin_port };
inline constexpr RuleId rule_id(FindingKind kind){
    constexpr std::array ids{RuleId::tcp_ports,RuleId::tcp_peers,RuleId::legacy,RuleId::smb,RuleId::tcp_outside,RuleId::recurring,RuleId::tcp_correlation,RuleId::udp_ports,RuleId::udp_peers,RuleId::udp_outside,RuleId::dns_ports,RuleId::admin};
    const auto i=static_cast<std::size_t>(kind);return i<ids.size()?ids[i]:RuleId::count;
}
struct Finding {
    FindingKind kind{};
    Address source{}, destination{}; // destination 0 for a multi-peer finding
    unsigned port{}, count{};  // distinct ports/peers or observed packets
    std::int64_t first_us{}, last_us{}, example_id{};
    std::int64_t related_example_id{}; // second constituent example for correlation only
    unsigned correlated_ports{}, correlated_peers{};
    unsigned vlan{};
    unsigned applied_threshold{}; // zero for legacy caller-created observations
};
struct FindingsReport {
    std::vector<Finding> findings;
    std::int64_t start_us{}, end_us{};
    std::size_t examined{}, scoped{}, total_findings{}, correlations{};
    bool row_limit{}, has_data{};
};
inline constexpr std::size_t findings_row_limit = 20000, findings_display_limit = 128;
// Read only one selected index, latest retained 15 capture-time minutes.
// Scope is a user-supplied interpretation, not recorded capture provenance.
std::optional<FindingsReport> analyze_findings(const std::string& db, const Scope& scope,
    std::int64_t cutoff_us, const std::atomic_bool& stop, std::string& error, const std::vector<Scope6>& scopes6 = {}, const std::vector<MonitorPrefix>& extra = {}, const RulePolicy& policy = {});
const char* finding_attack(FindingKind kind); // contextual candidate only; empty if unsupported
const char* finding_transport(FindingKind kind);
bool finding_multiple_outside(FindingKind kind);
const char* finding_count_unit(FindingKind kind);
const char* finding_title(FindingKind kind);
const char* finding_detail(FindingKind kind);
}
