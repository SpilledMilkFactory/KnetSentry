// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "risk_model.hpp"
#include "normalized_event.hpp"
#include <optional>
#include <vector>

namespace ks::risk {
// Extract documented risk-input claims from event-explorer snapshot events.
// Saved findings and live alerts are distinguished by event origin source;
// scoped asset and software observations by payload type. Attribution is by
// observed address only. Alert-history rows and imported log findings are
// deliberately NOT scored (they can double-count session alerts); every other
// event type is not a risk input.
struct Extraction { std::size_t examined{}, attributed{}, omitted{}; };
inline Extraction claims_from_events(const std::vector<events::Event>& rows,std::vector<Claim>& out){
    Extraction stats;stats.examined=rows.size();
    for(const auto& event:rows){
        std::optional<Claim> claim;
        if(const auto* finding=std::get_if<events::FindingData>(&event.payload)){
            if(event.origin.source==events::Source::saved_finding||event.origin.source==events::Source::live_alert){
                const auto kind=event.origin.source==events::Source::saved_finding?FactorKind::saved_finding:FactorKind::live_alert;
                claim=Claim{kind,finding->source,finding->rule_key.empty()?finding->rule:finding->rule_key};
            }
        }else if(const auto* scoped=std::get_if<events::ScopedAssetData>(&event.payload)){
            if(const auto address=parse_address(scoped->observation.address))
                claim=Claim{FactorKind::asset_observation,*address,assets::title(scoped->observation.kind)};
        }else if(const auto* software=std::get_if<events::SoftwareData>(&event.payload)){
            std::string label=software->product;
            if(!software->vendor.empty())label=software->vendor+(label.empty()?"":" ")+label;
            if(label.empty())label=software->scoped_key;
            claim=Claim{FactorKind::software_observation,software->address,label};
        }
        if(claim){out.push_back(std::move(*claim));++stats.attributed;}else ++stats.omitted;
    }
    return stats;
}
}
