// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "event_explorer.hpp"
#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace ks::explorer {
using events::TimeBasis;
// Bounded, deterministic multi-event temporal correlation over an already
// authorized explorer snapshot. Pure computation: no I/O, acquisition,
// storage, SQLite, or widget access.
//
// Relationship rule: events participate in a correlation group when they
// share at least one endpoint address AND the same observed VLAN (unknown
// VLAN matches only unknown VLAN) AND the same clock domain AND the same
// scope. An event with two endpoints may participate in one group per shared
// address. Scope is the exact origin scope for UTC-based clocks and the
// capture-session UUID for session-based clocks, so different indexed shards
// or capture sessions are never merged.
//
// Clock domains (documented, conservative):
// - capture, reported, operator_clock, checkpoint, source_claim: windowed by
//   epoch_ms; a missing or non-positive epoch is unknown and is omitted.
// - session_relative and derived_session: windowed by elapsed_ms within the
//   same capture session. Session identity comes from a valid session UUID in
//   origin.scope or origin.record. Missing elapsed time or session identity
//   is unknown and is omitted. derived_session epoch_ms is never mixed with
//   capture/reported UTC.
// Windows are sequential, non-overlapping, and anchored at the earliest event
// in each window. No causation is inferred from adjacency or shared addresses.
struct CorrelationOptions {
    std::int64_t window_ms=5*60*1000;
    std::size_t min_group_events=2;
    std::size_t max_groups=64;
    std::size_t max_group_events=128;
};
struct SourceCoverage { std::optional<Source> source; bool partial{}; };
struct CorrelationInput {
    const std::vector<Event>* rows{};
    std::vector<SourceCoverage> coverage;
};
struct CorrelationGroup {
    Address address;                 // shared endpoint address
    std::optional<unsigned> vlan;    // observed VLAN; nullopt = unknown
    TimeBasis basis{};               // clock domain
    std::string scope;               // exact origin scope, or session UUID
    std::int64_t first_ms{},last_ms{}; // window bounds in domain time
    std::vector<std::size_t> rows;   // indices into CorrelationInput::rows
    bool partial{};                  // a constituent source reported partial coverage
    std::string note;                // human-readable limitation
};
struct CorrelationReport {
    std::vector<CorrelationGroup> groups;
    std::size_t events_examined{},omitted{};
    bool truncated{};                // group/event cap stopped correlation early
};
namespace correlation_detail {
inline CorrelationOptions validated(CorrelationOptions o){
    o.window_ms=std::clamp(o.window_ms,std::int64_t{1},std::int64_t{86400000});
    o.min_group_events=std::clamp(o.min_group_events,std::size_t{2},std::size_t{64});
    o.max_groups=std::clamp(o.max_groups,std::size_t{1},std::size_t{256});
    o.max_group_events=std::clamp(o.max_group_events,o.min_group_events,std::size_t{512});
    return o;
}
inline bool session_uuid(std::string_view s){
    if(s.size()!=36)return false;
    bool nonzero=false;
    for(std::size_t i=0;i<s.size();++i){
        const char c=s[i];
        if(i==8||i==13||i==18||i==23){if(c!='-')return false;}
        else{if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))return false;if(c!='0')nonzero=true;}
    }
    return nonzero;
}
inline std::optional<std::string> session_key(const Event& e){
    for(const auto* text:{&e.origin.scope,&e.origin.record}){
        const std::string_view view(*text);
        const auto candidate=view.substr(0,view.find(':'));
        if(session_uuid(candidate))return std::string(candidate);
    }
    return std::nullopt;
}
struct Clock { TimeBasis basis; std::string session; std::int64_t time{}; };
inline std::optional<Clock> clock(const Event& e){
    const auto& t=e.time;
    switch(t.basis){
    case TimeBasis::capture:
    case TimeBasis::reported:
    case TimeBasis::operator_clock:
    case TimeBasis::checkpoint:
    case TimeBasis::source_claim:
        if(t.epoch_ms&&*t.epoch_ms>0)return Clock{t.basis,{},*t.epoch_ms};
        return std::nullopt;
    case TimeBasis::session_relative:
    case TimeBasis::derived_session:{
        if(!t.elapsed_ms||*t.elapsed_ms>static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))return std::nullopt;
        const auto session=session_key(e);
        if(!session)return std::nullopt;
        return Clock{t.basis,*session,static_cast<std::int64_t>(*t.elapsed_ms)};
    }
    }
    return std::nullopt;
}
struct GroupKey {
    Address address;
    std::optional<unsigned> vlan;
    TimeBasis basis{};
    std::string scope;
    bool operator<(const GroupKey& other)const{
        return std::tie(address,vlan,basis,scope)<std::tie(other.address,other.vlan,other.basis,other.scope);
    }
};
struct Entry { std::size_t row; std::int64_t time{}; };
}
inline CorrelationReport correlate(const CorrelationInput& input,const CorrelationOptions& options={}){
    using namespace correlation_detail;
    CorrelationReport report;
    if(!input.rows)return report;
    const auto opt=validated(options);
    report.events_examined=input.rows->size();
    std::set<Source> partial_sources;
    for(const auto& c:input.coverage)if(c.source&&c.partial)partial_sources.insert(*c.source);
    std::map<GroupKey,std::vector<Entry>> buckets;
    for(std::size_t i=0;i<input.rows->size();++i){
        const auto& e=(*input.rows)[i];
        const auto clk=clock(e);
        const auto f=fields(e);
        if(!clk||(!f.a&&!f.b)){++report.omitted;continue;}
        // Self-addressed events are not correlation material: counting both
        // endpoint fields of one packet would form phantom groups with
        // duplicate row indices. Matches asset_correlate endpoint exclusion
        // and the live path's self-traffic refusal.
        if(f.a&&f.b&&*f.a==*f.b){++report.omitted;continue;}
        const bool session_based=clk->basis==TimeBasis::session_relative||clk->basis==TimeBasis::derived_session;
        const std::string scope_key=session_based?clk->session:e.origin.scope;
        for(const auto* address:{&f.a,&f.b}){
            if(!*address)continue;
            buckets[GroupKey{**address,f.vlan,clk->basis,scope_key}].push_back(Entry{i,clk->time});
        }
    }
    for(auto& [group_key,entries]:buckets){
        if(report.groups.size()>=opt.max_groups){report.truncated=true;break;}
        std::sort(entries.begin(),entries.end(),[&](const Entry& a,const Entry& b){
            if(a.time!=b.time)return a.time<b.time;
            const auto& ea=(*input.rows)[a.row];const auto& eb=(*input.rows)[b.row];
            return std::tie(ea.origin.source,ea.origin.scope,ea.origin.record)<std::tie(eb.origin.source,eb.origin.scope,eb.origin.record);
        });
        std::size_t i=0;
        while(i<entries.size()){
            if(report.groups.size()>=opt.max_groups){report.truncated=true;break;}
            std::vector<Entry> window;
            while(i+window.size()<entries.size()&&window.size()<opt.max_group_events){
                const auto& candidate=entries[i+window.size()];
                if(!window.empty()&&candidate.time-entries[i].time>opt.window_ms)break;
                window.push_back(candidate);
            }
            if(window.size()>=opt.min_group_events){
                CorrelationGroup g;
                g.address=group_key.address;g.vlan=group_key.vlan;g.basis=group_key.basis;g.scope=group_key.scope;
                g.first_ms=window.front().time;g.last_ms=window.back().time;
                for(const auto& entry:window){
                    g.rows.push_back(entry.row);
                    if(partial_sources.count((*input.rows)[entry.row].origin.source))g.partial=true;
                }
                if(g.partial)g.note="Partial source coverage; group may be incomplete";
                if(group_key.basis==TimeBasis::session_relative)g.note+=g.note.empty()?"Session-relative clock; not capture UTC":"; session-relative clock; not capture UTC";
                if(group_key.basis==TimeBasis::derived_session)g.note+=g.note.empty()?"Derived session clock; not capture UTC":"; derived session clock; not capture UTC";
                if(window.size()==opt.max_group_events&&i+window.size()<entries.size()&&entries[i+window.size()].time-entries[i].time<=opt.window_ms){
                    g.note+=g.note.empty()?"Group event cap reached":"; group event cap reached";
                    report.truncated=true;
                }
                report.groups.push_back(std::move(g));
            }
            i+=window.size();
        }
        if(report.truncated)break;
    }
    return report;
}
}
