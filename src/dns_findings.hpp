// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "passive_metadata.hpp"
#include "rule_registry.hpp"
namespace ks {
// Review the newest displayed sample, never the durable packet index.
// One session only, with capture authorization already applied by the collector.
struct DnsFinding {
    Address responder, recipient;
    unsigned vlan{}, transport{}, base_rcode{};
    std::uint64_t minute{}, example_id{}, last_ms{};
    std::size_t distinct_names{};
};
struct DnsFindingsReport {
    std::size_t examined{}, eligible{}, total{};
    std::vector<DnsFinding> findings;
};
inline constexpr std::size_t dns_findings_display_limit=32;
DnsFindingsReport review_dns(const ApplicationSnapshot& snapshot,const RulePolicy& policy = {});
}
