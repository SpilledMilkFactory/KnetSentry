// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "ip_address.hpp"
#include <algorithm>
#include <array>
#include <cstddef>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace ks::risk {
// Explainable address risk REVIEW INDICATORS over documented input claims.
// Pure computation: integer arithmetic only; no I/O, no persistence, no wall
// clock, no randomness. Inputs remain unverified claims attributed by observed
// address; no identity resolution, compromise inference or safety verdict.
//
// Scoring rule (also documented in the review UI): claims are grouped per
// address by (factor kind, label); each group contributes
//   min(group count, factor_count_cap) * weight(kind)
// and the address score is the sum of group contributions, capped at score_cap.
// Weight 0 excludes that factor category. Default weights are arbitrary review
// heuristics, not calibrated measurements; analysts configure them through the
// session-local policy model (GUI-owned, defaults on restart, not persisted).
enum class FactorKind { saved_finding, live_alert, asset_observation, software_observation };
inline const char* factor_kind_name(FactorKind kind){
    switch(kind){
        case FactorKind::saved_finding:return "saved finding";
        case FactorKind::live_alert:return "live alert";
        case FactorKind::asset_observation:return "scoped asset observation";
        case FactorKind::software_observation:return "software observation";
    }
    return "unknown factor";
}
inline constexpr unsigned max_weight=100, factor_count_cap=10, score_cap=1000, address_cap=256, factor_cap=16;
class Weights {
public:
    Weights(){restore_defaults();}
    unsigned get(FactorKind kind) const {return weights_[index(kind)];}
    bool set(FactorKind kind,unsigned value){if(value>max_weight)return false;weights_[index(kind)]=value;return true;}
    void restore_defaults(){for(std::size_t i=0;i<weights_.size();++i)weights_[i]=default_weight(kind_at(i));}
    static unsigned default_weight(FactorKind kind){
        switch(kind){
            case FactorKind::saved_finding:return 5;
            case FactorKind::live_alert:return 3;
            case FactorKind::asset_observation:return 1;
            case FactorKind::software_observation:return 2;
        }
        return 0;
    }
private:
    static constexpr std::size_t index(FactorKind kind){return static_cast<std::size_t>(kind);}
    static constexpr FactorKind kind_at(std::size_t i){return static_cast<FactorKind>(i);}
    std::array<unsigned,4> weights_{};
};
struct Claim { FactorKind kind; Address address; std::string label; };
struct Factor {
    FactorKind kind; std::string label;
    unsigned count{}, weight{}, contribution{};
    bool count_capped{};
};
struct AddressScore {
    Address address;
    unsigned score{};
    std::vector<Factor> factors;
    bool factors_truncated{}, score_capped{};
};
struct Report {
    std::vector<AddressScore> scores;
    std::size_t claims_examined{}, claims_scored{}, claims_excluded{}, addresses_omitted{};
    bool truncated{};
};
inline Report score_claims(const std::vector<Claim>& claims,const Weights& weights){
    Report report;
    report.claims_examined=claims.size();
    std::map<Address,std::map<std::pair<FactorKind,std::string>,unsigned>> groups;
    for(const auto& claim:claims){
        if(weights.get(claim.kind)==0){++report.claims_excluded;continue;}
        ++groups[claim.address][{claim.kind,claim.label}];
    }
    report.claims_scored=report.claims_examined-report.claims_excluded;
    std::vector<AddressScore> all;
    for(const auto& [address,by_label]:groups){
        AddressScore score;score.address=address;
        unsigned long long total=0;
        for(const auto& [key,count]:by_label){
            Factor factor;factor.kind=key.first;factor.label=key.second;factor.count=count;
            factor.weight=weights.get(key.first);
            factor.count_capped=count>factor_count_cap;
            factor.contribution=std::min(count,factor_count_cap)*factor.weight;
            total+=factor.contribution;
            score.factors.push_back(std::move(factor));
        }
        std::sort(score.factors.begin(),score.factors.end(),[](const Factor& a,const Factor& b){
            if(a.contribution!=b.contribution)return a.contribution>b.contribution;
            if(a.kind!=b.kind)return a.kind<b.kind;
            return a.label<b.label;
        });
        if(score.factors.size()>factor_cap){score.factors.resize(factor_cap);score.factors_truncated=true;}
        score.score_capped=total>score_cap;
        score.score=static_cast<unsigned>(std::min<unsigned long long>(total,score_cap));
        all.push_back(std::move(score));
    }
    std::sort(all.begin(),all.end(),[](const AddressScore& a,const AddressScore& b){
        if(a.score!=b.score)return a.score>b.score;
        return a.address<b.address;
    });
    if(all.size()>address_cap){report.addresses_omitted=all.size()-address_cap;all.resize(address_cap);report.truncated=true;}
    report.scores=std::move(all);
    return report;
}
}
