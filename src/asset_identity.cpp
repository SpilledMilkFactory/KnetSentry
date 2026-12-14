// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "asset_history.hpp"
#include "flow_tracker.hpp"
#include <algorithm>
#include <set>
namespace ks::assets {
namespace {
bool printable(const std::string& value,std::size_t limit,bool empty=false) {
    return (empty||!value.empty())&&value.size()<=limit&&std::all_of(value.begin(),value.end(),[](unsigned char c){return c>=32&&c!=127;});
}
bool canonical(const std::string& value) {
    const auto ip=parse_address(value);
    if(!ip||address_text(*ip)!=value)return false;
    if(const auto* v4=std::get_if<Ip>(&ip->value))return *v4!=0&&(*v4>>24)<224&&(*v4>>24)!=127;
    return unicast6(std::get<Ip6>(ip->value));
}
}
bool valid_query(const Query& q){return printable(q.scope,4096,true)&&(q.address.empty()||canonical(q.address))&&(!q.vlan||*q.vlan<=4094)&&q.at>0&&q.at<=q.now&&q.now<=max_time&&q.before>=0&&(q.mac.empty()||normalize_mac(q.mac)==q.mac);}
const char* title(Kind kind){switch(kind){case Kind::neighbor:return "OS neighbor cache hint";case Kind::local_os:return "Local OS interface claim";case Kind::dhcp:return "Imported DHCP claim";case Kind::tcp_response:return "TCP response (address only)";case Kind::flow:return "Sampled communication (no MAC)";case Kind::software:return "Retained software reference (no MAC)";}return "Unknown";}
bool valid(const Observation& r){
    if(!printable(r.scope,4096)||!printable(r.reference,1024)||!canonical(r.address)||r.vlan>4094||r.first<=0||r.last<r.first||r.last>max_time||r.expiry<0||r.expiry>max_time)return false;
    if(r.kind==Kind::flow)return r.scope.starts_with("C:")&&r.mac.empty()&&canonical(r.peer)&&parse_address(r.address)->value.index()==parse_address(r.peer)->value.index()&&r.protocol<=255&&r.directions>=1&&r.directions<=3&&r.expiry==0;
    if(!r.scope.starts_with("D:")||r.vlan||!parse_ipv4(r.address)||!r.peer.empty()||r.protocol||r.directions||r.first!=r.last)return false;
    if(r.kind==Kind::tcp_response||r.kind==Kind::software)return r.mac.empty()&&r.expiry==0;
    if(r.kind!=Kind::neighbor&&r.kind!=Kind::local_os&&r.kind!=Kind::dhcp)return false;
    const auto mac=normalize_mac(r.mac);if(!mac||*mac!=r.mac)return false;
    return r.kind==Kind::dhcp?(r.expiry==0||r.expiry>r.last):r.expiry==0;
}
std::optional<Observation> sampled_flow(const std::string& scope,const std::string& session,const FlowRecord& flow,std::int64_t started,std::int64_t now){
    if(started<=0||started>now||now>max_time||flow.id==0||flow.first_ms>flow.last_ms||flow.last_ms>static_cast<std::uint64_t>(now-started)||!printable(session,128))return {};
    const auto first=started+static_cast<std::int64_t>(flow.first_ms),last=started+static_cast<std::int64_t>(flow.last_ms);
    Observation row{scope,address_text(flow.key.a.address),{},address_text(flow.key.b.address),session+":"+std::to_string(flow.id),Kind::flow,flow.key.vlan,flow.key.protocol,(flow.ab.count.packets?1u:0u)|(flow.ba.count.packets?2u:0u),first,last,0,0};
    if(!valid(row))return {};
    return row;
}
Association assess(const Page& page,const Query& q){
    if(!valid_query(q)||!q.scope.starts_with("D:")||q.address.empty()||!q.mac.empty()||!q.vlan||*q.vlan!=0||!parse_ipv4(q.address))return Association::unsupported;
    if(!page.error.empty()||page.more||q.before)return Association::incomplete;
    std::set<std::string> claims;
    for(const auto& r:page.rows){if(r.scope!=q.scope||r.address!=q.address||r.vlan!=*q.vlan||r.last>q.at||r.last<std::max<std::int64_t>(0,q.now-age_ms)||r.mac.empty()||!valid(r))continue;
        // No-expiry DHCP claims are only recent hints, not perpetual assignments.
        const bool recent=r.kind==Kind::dhcp&&r.expiry?r.expiry>q.at:q.at-r.last<=hint_ms;
        if(recent)claims.insert(r.mac);
    }
    if(claims.empty())return Association::no_recent_claim;
    return claims.size()==1?Association::single_claim:Association::conflicting_claims;
}
}
