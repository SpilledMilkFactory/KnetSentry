// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "event_explorer.hpp"
#include <array>
#include <map>
#include <set>
namespace ks::timeline {
using events::Event;
using events::Source;
enum class Clock { observation, receipt, untimed };
enum class Lane { traffic, findings, assets, software, incidents, capture, logs, operations };
inline constexpr std::size_t lane_count=8, bins=64;
inline constexpr std::array<const char*,lane_count> labels={"Traffic","Findings / alerts","Asset claims","Software claims","Incident decisions","Capture checkpoints","Imported logs","Operations"};
inline Lane lane(Source s){
    switch(s){
    case Source::saved_packet:case Source::live_packet:case Source::flow:case Source::application:return Lane::traffic;
    case Source::saved_finding:case Source::live_alert:case Source::history:case Source::imported_finding:return Lane::findings;
    case Source::asset:case Source::scoped_asset:return Lane::assets;
    case Source::software:return Lane::software;
    case Source::incident:return Lane::incidents;
    case Source::checkpoint:return Lane::capture;
    case Source::imported_log:return Lane::logs;
    case Source::operational:return Lane::operations;
    }
    return Lane::operations;
}
inline std::optional<std::int64_t> time(const Event& e,Clock clock){
    if(clock==Clock::observation)return e.time.epoch_ms;
    if(clock==Clock::receipt){
        if(const auto* log=std::get_if<events::ImportedLogData>(&e.payload))return log->row.imported;
        if(const auto* finding=std::get_if<events::ImportedFindingData>(&e.payload))return finding->import_ms;
    }
    return {};
}
struct Range{std::int64_t first{},last{};};
inline std::optional<Range> extent(const std::vector<Event>& rows,Clock clock){
    std::optional<Range> r;
    for(const auto& e:rows)if(const auto t=time(e,clock)){if(!r)r=Range{*t,*t};else{r->first=std::min(r->first,*t);r->last=std::max(r->last,*t);}}
    return r;
}
inline Range zoom(Range r,bool in){
    const auto span=r.last-r.first;if(!span)return r;
    if(in){const auto cut=span/4;if(cut){r.first+=cut;r.last-=cut;}else if(span>1)++r.first;}
    else {const auto extra=std::max<std::int64_t>(1,span/2);r.first-=std::min(r.first,extra);r.last+=std::min(INT64_MAX-r.last,extra);}
    return r;
}
inline Range pan(Range r,bool later){
    const auto delta=std::max<std::int64_t>(1,r.last-r.first);
    const auto shift=later?std::min(delta,INT64_MAX-r.last):-std::min(delta,r.first);
    return {r.first+shift,r.last+shift};
}
inline std::vector<std::size_t> ordered(const std::vector<Event>& rows,Clock clock,std::optional<Range> range={}){
    std::vector<std::size_t> found;
    for(std::size_t i=0;i<rows.size();++i){
        const auto t=time(rows[i],clock);
        if(clock==Clock::untimed){if(!rows[i].time.epoch_ms)found.push_back(i);}
        else if(t&&(!range||(*t>=range->first&&*t<=range->last)))found.push_back(i);
    }
    std::sort(found.begin(),found.end(),[&](auto i,auto j){
        const auto& a=rows[i];const auto& b=rows[j];
        const auto ta=time(a,clock),tb=time(b,clock);if(ta!=tb)return ta<tb;
        if(clock==Clock::observation){const auto sub=[](const Event& e){return e.time.exact_us?*e.time.exact_us%1000:0;};if(sub(a)!=sub(b))return sub(a)<sub(b);}
        return std::tie(a.origin.source,a.origin.scope,a.origin.record,i)<std::tie(b.origin.source,b.origin.scope,b.origin.record,j);
    });
    return found;
}
inline std::size_t bucket(std::int64_t t,Range r){
    if(r.first==r.last||t<=r.first)return 0;
    if(t>=r.last)return bins-1;
    return std::min(bins-1,static_cast<std::size_t>(static_cast<long double>(t-r.first)*bins/(r.last-r.first)));
}
using Markers=std::array<std::array<std::vector<std::size_t>,bins>,lane_count>;
inline Markers markers(const std::vector<Event>& rows,const std::vector<std::size_t>& indices,Clock clock,std::optional<Range> range){
    Markers out;
    for(auto i:indices){const auto t=time(rows[i],clock);const auto b=t&&range?bucket(*t,*range):0;out[static_cast<std::size_t>(lane(rows[i].origin.source))][b].push_back(i);}
    return out;
}
// Compare only explicit source ordering within a PCAP segment or one incident.
// No cross-clock correction or causal inference.
inline std::set<std::size_t> conflicts(const std::vector<Event>& rows){
    using Group=std::tuple<Source,std::string,std::string>;
    std::map<Group,std::vector<std::pair<std::int64_t,std::size_t>>> groups;
    for(std::size_t i=0;i<rows.size();++i){
        const auto& e=rows[i];if(!e.time.epoch_ms)continue;
        if(e.origin.source==Source::saved_packet){if(const auto* n=std::get_if<events::Network>(&e.payload);n&&n->ordinal)groups[{e.origin.source,e.origin.scope,n->segment}].emplace_back(*n->ordinal,i);}
        else if(const auto* d=std::get_if<events::IncidentData>(&e.payload))groups[{e.origin.source,e.origin.scope,d->session+":"+std::to_string(d->alert_id)+":"+std::to_string(d->history_key)}].emplace_back(d->sequence,i);
    }
    std::set<std::size_t> result;
    const auto stamp=[&](auto i){const auto& t=rows[i].time;return std::pair{*t.epoch_ms,t.exact_us?*t.exact_us%1000:0};};
    for(auto& entry:groups){auto& seq=entry.second;std::sort(seq.begin(),seq.end());for(std::size_t i=1;i<seq.size();++i)if(seq[i-1].first<seq[i].first&&stamp(seq[i-1].second)>stamp(seq[i].second)){result.insert(seq[i-1].second);result.insert(seq[i].second);}}
    return result;
}
struct Relations{std::vector<std::size_t> indices;std::size_t unmatched{};};
inline Relations related(const std::vector<Event>& rows,std::size_t selected){
    Relations out;if(selected>=rows.size())return out;
    const auto& e=rows[selected];
    const auto add=[&](auto predicate,bool expected){bool found=false;for(std::size_t i=0;i<rows.size();++i)if(i!=selected&&predicate(rows[i])){found=true;out.indices.push_back(i);}if(expected&&!found)++out.unmatched;};
    const auto same=[&](const Event& a){return a.origin.scope==e.origin.scope;};
    const auto history_prefix=[](const events::IncidentData& d){return d.session+":"+std::to_string(d.alert_id)+":"+std::to_string(d.history_key);};
    if(const auto* d=std::get_if<events::IncidentData>(&e.payload)){
        const auto parent=history_prefix(*d);
        add([&](const Event& a){return same(a)&&a.origin.source==Source::history&&a.origin.record==parent;},true);
        add([&](const Event& a){const auto* p=std::get_if<events::IncidentData>(&a.payload);return same(a)&&p&&history_prefix(*p)==parent;},false);
    }
    if(e.origin.source==Source::history){
        add([&](const Event& a){const auto* d=std::get_if<events::IncidentData>(&a.payload);return same(a)&&d&&history_prefix(*d)==e.origin.record;},false);
        if(const auto* f=std::get_if<events::FindingData>(&e.payload)){
            const auto session=e.origin.record.substr(0,e.origin.record.find(':'));
            std::set<std::uint64_t> refs{f->constituent_a,f->constituent_b};refs.erase(0);
            for(auto ref:refs){auto prefix=session+":"+std::to_string(ref)+":";add([&](const Event& a){return same(a)&&a.origin.source==Source::history&&a.origin.record.starts_with(prefix);},true);}
        }
    }
    if(e.origin.source==Source::saved_finding)if(const auto* f=std::get_if<events::FindingData>(&e.payload)){
        std::set<std::uint64_t> refs{f->first_ref,f->last_ref};refs.erase(0);
        for(auto ref:refs){const auto prefix=std::to_string(ref)+":";add([&](const Event& a){return same(a)&&a.origin.source==Source::saved_packet&&a.origin.record.starts_with(prefix);},true);}
    }
    if(e.origin.source==Source::imported_finding)add([&](const Event& a){return same(a)&&a.origin.source==Source::imported_log&&a.origin.record==e.origin.record;},true);
    if(e.origin.source==Source::imported_log)add([&](const Event& a){return same(a)&&a.origin.source==Source::imported_finding&&a.origin.record==e.origin.record;},false);
    std::sort(out.indices.begin(),out.indices.end());out.indices.erase(std::unique(out.indices.begin(),out.indices.end()),out.indices.end());return out;
}
}
