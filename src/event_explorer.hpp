// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "normalized_event.hpp"
#include <tuple>
namespace ks::explorer {
inline constexpr std::size_t page_size=50, source_budget=200, shard_budget=8;
using events::Event;
using events::Source;
struct Filter {
    std::optional<Source> source;
    std::optional<std::int64_t> from,to;
    std::optional<Address> address;
    std::optional<unsigned> family,vlan,protocol,port,severity;
    std::string mac,rule,scope,reference,level;
};
struct Key { // unknown UTC last; stable source-local identity, no chronology invented
    std::optional<std::int64_t> time;
    Source source;
    std::string scope,record;
    bool operator==(const Key&) const=default;
};
inline Key key(const Event& e){return {e.time.epoch_ms,e.origin.source,e.origin.scope,e.origin.record};}
inline bool before(const Key& a,const Key& b){
    if(a.time!=b.time)return a.time>b.time;
    return std::tie(a.source,a.scope,a.record)<std::tie(b.source,b.scope,b.record);
}
inline bool valid(const Filter& f){return (!f.from||(*f.from>=0&&*f.from<=assets::max_time))&&(!f.to||(*f.to>=0&&*f.to<=assets::max_time))&&(!f.from||!f.to||*f.from<=*f.to)&&(!f.family||*f.family==4||*f.family==6)&&(!f.vlan||*f.vlan<=4094)&&(!f.protocol||*f.protocol<=255)&&(!f.port||*f.port<=65535)&&(!f.severity||*f.severity<=6)&&f.mac.size()<=32&&f.rule.size()<=80&&f.scope.size()<=4096&&f.reference.size()<=8192&&(f.level.empty()||f.level=="Review"||f.level=="Information");}
struct Fields {
    std::optional<Address> a,b;
    std::optional<unsigned> vlan,protocol,port_a,port_b;
    std::string mac,rule,scope,reference,level;
};
inline Fields fields(const Event& e){
    Fields f;f.scope=e.origin.scope;f.reference=e.origin.record;
    if(const auto* n=std::get_if<events::Network>(&e.payload)){f.a=n->a;f.b=n->b;f.vlan=n->vlan;f.protocol=n->protocol;f.port_a=n->a_port;f.port_b=n->b_port;if(!n->segment.empty())f.reference=n->segment;}
    else if(const auto* finding=std::get_if<events::FindingData>(&e.payload)){f.a=finding->source;f.b=finding->destination;f.vlan=finding->vlan;f.protocol=finding->protocol;f.port_b=finding->port;f.rule=finding->rule_key;}
    else if(const auto* a=std::get_if<events::AssetData>(&e.payload)){f.a=a->address;f.mac=a->mac;if(!a->acquisition_scope.empty())f.scope=a->acquisition_scope;}
    else if(const auto* software=std::get_if<events::SoftwareData>(&e.payload)){f.a=software->address;f.port_b=software->port;f.scope=software->scoped_key;}
    else if(const auto* asset=std::get_if<events::ScopedAssetData>(&e.payload)){const auto& r=asset->observation;f.a=parse_address(r.address);f.b=parse_address(r.peer);f.mac=r.mac;f.vlan=r.vlan;f.scope=r.scope;f.reference=r.reference;if(r.kind==assets::Kind::flow)f.protocol=r.protocol;}
    else if(const auto* imported=std::get_if<events::ImportedFindingData>(&e.payload)){f.rule=imported->rule_key;f.scope=imported->source_label;}
    else if(const auto* log=std::get_if<events::ImportedLogData>(&e.payload)){f.scope=log->row.scope;}
    for(const auto& definition:rule_registry)if(f.rule==definition.key)f.level=definition.level;
    return f;
}
inline bool matches(const Event& e,const Filter& q){
    if(!valid(q)||(q.source&&*q.source!=e.origin.source)||(q.from&&(!e.time.epoch_ms||*e.time.epoch_ms<*q.from))||(q.to&&(!e.time.epoch_ms||*e.time.epoch_ms>*q.to))||(q.severity&&e.severity!=*q.severity))return false;
    const auto f=fields(e);const auto family=[&](const std::optional<Address>& a){return a&&((std::holds_alternative<Ip>(a->value)?4u:6u)==*q.family);};
    return (!q.address||f.a==q.address||f.b==q.address)&&(!q.family||family(f.a)||family(f.b))&&(!q.vlan||f.vlan==q.vlan)&&(!q.protocol||f.protocol==q.protocol)&&(!q.port||f.port_a==q.port||f.port_b==q.port)&&(q.mac.empty()||f.mac==q.mac)&&(q.rule.empty()||f.rule==q.rule)&&(q.level.empty()||f.level==q.level)&&(q.scope.empty()||f.scope==q.scope||e.origin.scope==q.scope)&&(q.reference.empty()||f.reference==q.reference||e.origin.record==q.reference);
}
inline void order(std::vector<Event>& rows){std::stable_sort(rows.begin(),rows.end(),[](const Event& a,const Event& b){if(a.time.epoch_ms!=b.time.epoch_ms)return a.time.epoch_ms>b.time.epoch_ms;return std::tie(a.origin.source,a.origin.scope,a.origin.record)<std::tie(b.origin.source,b.origin.scope,b.origin.record);});rows.erase(std::unique(rows.begin(),rows.end(),[](const Event& a,const Event& b){return key(a)==key(b);}),rows.end());}
struct Page {std::vector<std::size_t> indices;bool more{};};
inline Page page(const std::vector<Event>& rows,const Filter& q,const std::optional<Key>& after={}){
    Page out;for(std::size_t i=0;i<rows.size();++i){if(after&&!before(*after,key(rows[i])))continue;if(!matches(rows[i],q))continue;if(out.indices.size()==page_size){out.more=true;break;}out.indices.push_back(i);}return out;
}
}
