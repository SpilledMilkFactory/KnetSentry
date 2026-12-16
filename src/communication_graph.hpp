// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "event_explorer.hpp"
#include <set>
#include <limits>
namespace ks::communication {
using events::Event;
using events::Source;
inline constexpr std::size_t input_limit=explorer::source_budget*explorer::shard_budget, edge_limit=48,node_limit=32;
struct Prefix { Address address; unsigned bits{}; };
inline std::optional<Prefix> prefix(std::string_view s){
    const auto slash=s.find('/');if(slash==s.npos)return {};
    const auto a=parse_address(s.substr(0,slash));unsigned n{};const auto b=s.substr(slash+1);
    const auto p=std::from_chars(b.data(),b.data()+b.size(),n);
    if(!a||b.empty()||p.ec!=std::errc{}||p.ptr!=b.data()+b.size()||n>(std::holds_alternative<Ip>(a->value)?32u:128u))return {};
    return Prefix{*a,n};
}
inline bool contains(const Prefix& p,const Address& a){
    if(p.address.value.index()!=a.value.index())return false;
    if(const auto* v4=std::get_if<Ip>(&a.value)){if(p.bits>32)return false;return !p.bits||((*v4^std::get<Ip>(p.address.value))>>(32-p.bits))==0;}
    if(p.bits>128)return false;
    for(unsigned i=0;i<p.bits;++i)if((std::get<Ip6>(a.value)[i/8]^std::get<Ip6>(p.address.value)[i/8])&(0x80u>>(i%8)))return false;
    return true;
}
struct Node { std::string scope; unsigned vlan{},family{}; std::optional<Address> address; auto operator<=>(const Node&) const=default; };
struct Key { Node from,to;unsigned protocol{};auto operator<=>(const Key&) const=default; };
struct Edge { Key key;Count count{};std::vector<std::size_t> evidence;std::uint64_t last{};bool known_counts{}; };
struct Graph { std::vector<Edge> edges;std::size_t matched{},omitted_edges{},omitted_nodes{},omitted_inputs{},unsupported{};std::uint64_t newest{}; };
inline std::uint64_t plus(std::uint64_t a,std::uint64_t b){return b>UINT64_MAX-a?UINT64_MAX:a+b;}
inline std::uint64_t time(const Event& e){return e.time.elapsed_ms.value_or(static_cast<std::uint64_t>(std::max<std::int64_t>(0,e.time.epoch_ms.value_or(0))));}
// Separate source views: never add packet counts to flow summaries or asset references.
// Relative window is anchored at newest matching sampled record, not a wall-clock coverage claim.
inline Graph build(const std::vector<Event>& rows,Source source,const std::optional<Prefix>& group={},std::uint64_t window_ms=0){
    Graph out;std::map<Key,Edge> all;std::set<Node> nodes,shown;std::set<std::pair<std::string,std::string>> seen;
    const auto limit=std::min(rows.size(),input_limit);out.omitted_inputs=rows.size()-limit;
    const auto supported=[&](const Event& e){if(e.origin.source!=source)return false;if(source==Source::scoped_asset){const auto* a=std::get_if<events::ScopedAssetData>(&e.payload);return a&&a->observation.kind==assets::Kind::flow;}return (source==Source::flow||source==Source::saved_packet)&&std::holds_alternative<events::Network>(e.payload);};
    for(std::size_t i=0;i<limit;++i)if(supported(rows[i]))out.newest=std::max(out.newest,time(rows[i]));
    for(std::size_t i=0;i<limit;++i){const auto& e=rows[i];if(!supported(e)){++out.unsupported;continue;}const auto at=time(e);if(window_ms&&out.newest-at>window_ms)continue;
        if(!seen.emplace(e.origin.scope,e.origin.record).second)continue;
        Address a,b;unsigned vlan{},protocol{},directions{};std::string scope=e.origin.scope;Count ab{},ba{};const bool known=source!=Source::scoped_asset;
        if(const auto* n=std::get_if<events::Network>(&e.payload)){a=n->a;b=n->b;vlan=n->vlan;protocol=n->protocol;ab=n->ab.value_or(Count{});ba=n->ba.value_or(Count{});directions=(ab.packets?1u:0u)|(ba.packets?2u:0u);}
        else {const auto& r=std::get<events::ScopedAssetData>(e.payload).observation;const auto left=parse_address(r.address),right=parse_address(r.peer);if(!left||!right){++out.unsupported;continue;}a=*left;b=*right;vlan=r.vlan;protocol=r.protocol;directions=r.directions;scope=r.scope;}
        if(!directions){++out.unsupported;continue;}++out.matched;
        const auto node=[&](const Address& addr){const unsigned family=std::holds_alternative<Ip>(addr.value)?4u:6u;return Node{scope,vlan,family,group&&group->address.value.index()==addr.value.index()&&!contains(*group,addr)?std::nullopt:std::optional<Address>{addr}};};
        const auto add=[&](Node from,Node to,Count count){Key k{std::move(from),std::move(to),protocol};nodes.insert(k.from);nodes.insert(k.to);auto& edge=all.try_emplace(k,Edge{k,{}, {},0,known}).first->second;edge.count.packets=plus(edge.count.packets,count.packets);edge.count.bytes=plus(edge.count.bytes,count.bytes);edge.last=std::max(edge.last,at);if(edge.evidence.empty()||edge.evidence.back()!=i)edge.evidence.push_back(i);};
        if(directions&1u)add(node(a),node(b),ab);
        if(directions&2u)add(node(b),node(a),ba);
    }
    std::vector<Edge> ranked;for(auto& [k,e]:all){(void)k;ranked.push_back(std::move(e));}
    std::sort(ranked.begin(),ranked.end(),[](const Edge& a,const Edge& b){if(a.known_counts&&a.count.packets!=b.count.packets)return a.count.packets>b.count.packets;if(a.evidence.size()!=b.evidence.size())return a.evidence.size()>b.evidence.size();return a.key<b.key;});
    for(auto& e:ranked){const auto extra=static_cast<std::size_t>(!shown.contains(e.key.from))+static_cast<std::size_t>(e.key.to!=e.key.from&&!shown.contains(e.key.to));if(out.edges.size()==edge_limit||shown.size()+extra>node_limit)continue;shown.insert(e.key.from);shown.insert(e.key.to);out.edges.push_back(std::move(e));}
    out.omitted_edges=all.size()-out.edges.size();out.omitted_nodes=nodes.size()-shown.size();return out;
}
}
