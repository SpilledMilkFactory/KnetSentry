// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "event_correlation.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
#include <utility>

namespace ks::explorer {
// Cross-asset security correlation over an already authorized explorer snapshot.
// Pure computation: no I/O, acquisition, storage, SQLite, or widget access.
//
// Relationship rule: events with two DISTINCT endpoint addresses (observed
// communication between monitored assets) form associations within the same
// bounded, sequential, deterministic windows and clock domains used by
// `correlate()`. Endpoint pairs are canonicalized so A->B and B->A share one
// association; direction is not inferred as client/server or causation.
//
// Identity rule: each endpoint is annotated with its retained SCOPED CLAIMS
// (asset-history observations and inventory snapshot claims). Claims are
// attached by address across the snapshot and are deliberately NOT time- or
// scope-joined to the association window, because their clocks differ.
// Consequences, documented and intentional:
// - exactly one distinct claim -> single_claim;
// - more than one distinct claim (different scoped key, MAC or kind) ->
//   conflicting_claims, reported as AMBIGUOUS, never resolved;
// - no retained claim -> no_claim, also reported as AMBIGUOUS (insufficient
//   identity evidence).
// Repeated observations of the same scoped claim do not create a conflict.
// No endpoint process, user, verified identity or shared-address assumption is
// inferred. Conflicting or stale claims remain ambiguous by design.
inline constexpr std::size_t max_claims_per_address=8;
struct AssetClaim {
    std::string scope; // acquisition/scoped key; a claim, never verified identity
    std::string mac;   // reported MAC claim; empty when not reported
    std::string kind;  // observation kind title
    bool operator<(const AssetClaim& other)const{return std::tie(scope,mac,kind)<std::tie(other.scope,other.mac,other.kind);}
    bool operator==(const AssetClaim& other)const=default;
};
enum class ClaimStatus { no_claim, single_claim, conflicting_claims };
inline const char* claim_status_name(ClaimStatus status){
    switch(status){case ClaimStatus::no_claim:return "no scoped claim";case ClaimStatus::single_claim:return "single scoped claim";case ClaimStatus::conflicting_claims:return "conflicting scoped claims";}
    return "unknown";
}
struct AssetAssociation {
    Address a,b;                     // canonical unordered distinct addresses
    std::optional<unsigned> vlan;    // observed VLAN; nullopt = unknown
    TimeBasis basis{};               // clock domain
    std::string scope;               // exact origin scope, or session UUID
    std::int64_t first_ms{},last_ms{}; // window bounds in domain time
    std::vector<std::size_t> rows;   // indices into CorrelationInput::rows
    ClaimStatus a_status{ClaimStatus::no_claim},b_status{ClaimStatus::no_claim};
    std::vector<AssetClaim> a_claims,b_claims; // bounded distinct claims
    bool partial{};                  // a constituent source reported partial coverage
    std::string note;                // human-readable limitation
};
struct AssetCorrelationReport {
    std::vector<AssetAssociation> associations;
    std::size_t events_examined{},omitted{},candidates{},ambiguous_addresses{};
    bool truncated{};
};
namespace asset_correlation_detail {
struct Endpoints { Address a,b; std::optional<unsigned> vlan; };
inline std::optional<Endpoints> endpoints(const Event& e){
    const auto f=fields(e);
    if(!f.a||!f.b||*f.a==*f.b)return std::nullopt;
    return Endpoints{*f.a,*f.b,f.vlan};
}
inline std::pair<Address,Address> canonical(Address a,Address b){if(b<a)std::swap(a,b);return {a,b};}
inline std::optional<std::pair<Address,AssetClaim>> claim(const Event& e){
    if(const auto* scoped=std::get_if<events::ScopedAssetData>(&e.payload)){
        const auto& r=scoped->observation;
        const auto address=parse_address(r.address);
        if(!address)return std::nullopt;
        return std::make_pair(*address,AssetClaim{r.scope,r.mac,assets::title(r.kind)});
    }
    if(const auto* asset=std::get_if<events::AssetData>(&e.payload))
        return std::make_pair(asset->address,AssetClaim{asset->acquisition_scope,asset->mac,"asset_snapshot"});
    return std::nullopt;
}
struct PairKey {
    Address a,b;
    std::optional<unsigned> vlan;
    TimeBasis basis{};
    std::string scope;
    bool operator<(const PairKey& other)const{return std::tie(a,b,vlan,basis,scope)<std::tie(other.a,other.b,other.vlan,other.basis,other.scope);}
};
inline ClaimStatus status_for(const std::map<Address,std::set<AssetClaim>>& claims,const Address& address){
    const auto it=claims.find(address);
    if(it==claims.end()||it->second.empty())return ClaimStatus::no_claim;
    return it->second.size()==1?ClaimStatus::single_claim:ClaimStatus::conflicting_claims;
}
inline std::vector<AssetClaim> claims_for(const std::map<Address,std::set<AssetClaim>>& claims,const Address& address){
    std::vector<AssetClaim> out;
    const auto it=claims.find(address);
    if(it==claims.end())return out;
    for(const auto& claim:it->second){if(out.size()>=max_claims_per_address)break;out.push_back(claim);}
    return out;
}
inline void append_note(std::string& note,const std::string& text){note+=note.empty()?text:"; "+text;}
}
inline AssetCorrelationReport asset_correlate(const CorrelationInput& input,const CorrelationOptions& options={}){
    using namespace correlation_detail;
    using namespace asset_correlation_detail;
    AssetCorrelationReport report;
    if(!input.rows)return report;
    const auto opt=validated(options);
    report.events_examined=input.rows->size();
    std::set<Source> partial_sources;
    for(const auto& c:input.coverage)if(c.source&&c.partial)partial_sources.insert(*c.source);
    std::map<Address,std::set<AssetClaim>> claims;
    std::map<PairKey,std::vector<Entry>> buckets;
    for(std::size_t i=0;i<input.rows->size();++i){
        const auto& e=(*input.rows)[i];
        if(const auto c=claim(e))claims[c->first].insert(c->second);
        const auto clk=clock(e);
        if(!clk){++report.omitted;continue;}
        const auto ends=endpoints(e);
        if(!ends)continue;
        ++report.candidates;
        const bool session_based=clk->basis==TimeBasis::session_relative||clk->basis==TimeBasis::derived_session;
        const std::string scope_key=session_based?clk->session:e.origin.scope;
        const auto pair=canonical(ends->a,ends->b);
        buckets[PairKey{pair.first,pair.second,ends->vlan,clk->basis,scope_key}].push_back(Entry{i,clk->time});
    }
    std::set<Address> ambiguous;
    for(auto& [pair_key,entries]:buckets){
        if(report.associations.size()>=opt.max_groups){report.truncated=true;break;}
        std::sort(entries.begin(),entries.end(),[&](const Entry& x,const Entry& y){
            if(x.time!=y.time)return x.time<y.time;
            const auto& ex=(*input.rows)[x.row];const auto& ey=(*input.rows)[y.row];
            return std::tie(ex.origin.source,ex.origin.scope,ex.origin.record)<std::tie(ey.origin.source,ey.origin.scope,ey.origin.record);
        });
        std::size_t i=0;
        while(i<entries.size()){
            if(report.associations.size()>=opt.max_groups){report.truncated=true;break;}
            std::vector<Entry> window;
            while(i+window.size()<entries.size()&&window.size()<opt.max_group_events){
                const auto& candidate=entries[i+window.size()];
                if(!window.empty()&&candidate.time-entries[i].time>opt.window_ms)break;
                window.push_back(candidate);
            }
            if(window.size()>=opt.min_group_events){
                AssetAssociation association;
                association.a=pair_key.a;association.b=pair_key.b;association.vlan=pair_key.vlan;
                association.basis=pair_key.basis;association.scope=pair_key.scope;
                association.first_ms=window.front().time;association.last_ms=window.back().time;
                for(const auto& entry:window){
                    association.rows.push_back(entry.row);
                    if(partial_sources.count((*input.rows)[entry.row].origin.source))association.partial=true;
                }
                association.a_status=status_for(claims,association.a);
                association.b_status=status_for(claims,association.b);
                association.a_claims=claims_for(claims,association.a);
                association.b_claims=claims_for(claims,association.b);
                if(association.a_status!=ClaimStatus::single_claim)ambiguous.insert(association.a);
                if(association.b_status!=ClaimStatus::single_claim)ambiguous.insert(association.b);
                if(association.partial)append_note(association.note,"Partial source coverage; association may be incomplete");
                if(pair_key.basis==TimeBasis::session_relative)append_note(association.note,"Session-relative clock; not capture UTC");
                if(pair_key.basis==TimeBasis::derived_session)append_note(association.note,"Derived session clock; not capture UTC");
                for(const auto status:{association.a_status,association.b_status}){
                    if(status==ClaimStatus::conflicting_claims){append_note(association.note,"Conflicting scoped identity claims; ambiguous, not resolved");break;}
                    if(status==ClaimStatus::no_claim){append_note(association.note,"Insufficient scoped identity evidence; ambiguous");break;}
                }
                if((association.a_claims.size()>=max_claims_per_address&&status_for(claims,association.a)==ClaimStatus::conflicting_claims)||
                   (association.b_claims.size()>=max_claims_per_address&&status_for(claims,association.b)==ClaimStatus::conflicting_claims))
                    append_note(association.note,"Claim list capped");
                report.associations.push_back(std::move(association));
            }
            i+=window.size();
        }
        if(report.truncated)break;
    }
    report.ambiguous_addresses=ambiguous.size();
    return report;
}
}
