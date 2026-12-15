// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "local_log_store.hpp"
#include "rule_registry.hpp"
namespace ks {
// Retained claims only, not network observations or authenticated endpoint events.
inline std::optional<RuleId> imported_rule(const logs::Stored& row,const RulePolicy& policy){
    if(row.id<=0||row.record.format!=logs::Format::endpoint||!logs::valid(row.record))return {};
    const auto& r=row.record;
    using K=logs::Kind;using O=logs::Outcome;
    RuleId id=RuleId::count;
    if(r.kind==K::authentication&&r.outcome==O::failure)id=RuleId::log_auth_failure;
    if(r.kind==K::privilege&&(r.outcome==O::success||r.outcome==O::failure))id=RuleId::log_privilege;
    if(r.kind==K::integrity&&r.outcome==O::changed)id=RuleId::log_integrity;
    if(!policy.enabled(id))return {};
    return id;
}
}
