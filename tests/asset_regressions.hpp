// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "asset_history.hpp"
#include "flow_tracker.hpp"
#include <stdexcept>
namespace {
void asset_require(bool ok,const char* message){if(!ok)throw std::runtime_error(message);}
std::vector<ks::assets::Observation> asset_fixture(std::int64_t at){
    using ks::assets::Kind;
    const std::string scope="D:[\"discovery\",\"fixture-lan\",1,\"02:00:00:00:00:01\",\"10.77.0.1\",24]";
    const std::string other="D:[\"discovery\",\"other-lan\",2,\"02:00:00:00:00:02\",\"10.77.0.1\",24]";
    const std::string capture="C:[\"capture\",\"fixture-receiver\"]";
    return {
        {scope,"10.77.0.20","02:00:00:00:00:20",{},"lease-a",Kind::dhcp,0,0,0,at,at,at+120000,0},
        {scope,"10.77.0.20","02:00:00:00:00:21",{},"lease-b",Kind::dhcp,0,0,0,at+60000,at+60000,at+600000,0},
        {scope,"10.77.0.21","02:00:00:00:00:21",{},"cache-a",Kind::neighbor,0,0,0,at+60000,at+60000,0,0},
        {other,"10.77.0.20","02:00:00:00:00:22",{},"cache-b",Kind::neighbor,0,0,0,at+30000,at+30000,0,0},
        {scope,"10.77.0.23",{}, {},"tcp-a",Kind::tcp_response,0,0,0,at+30000,at+30000,0,0},
        {scope,"10.77.0.20",{}, {},"synthetic-software-ref",Kind::software,0,0,0,at+90000,at+90000,0,0},
        {capture,"fd30:0000:0000:0000:0000:0000:0000:0001",{},"fd30:0000:0000:0000:0000:0000:0000:0002","session-a:1",Kind::flow,30,17,3,at+20000,at+40000,0,0},
        {capture,"fd30:0000:0000:0000:0000:0000:0000:0001",{},"fd30:0000:0000:0000:0000:0000:0000:0002","session-a:2",Kind::flow,20,17,1,at+20000,at+40000,0,0},
        {capture,"10.77.0.20",{},"192.0.2.10","session-a:3",Kind::flow,0,6,2,at+10000,at+50000,0,0},
        {scope,"10.77.0.24","02:00:00:00:00:24",{},"lease-unknown",Kind::dhcp,0,0,0,at,at,0,0}
    };
}
[[maybe_unused]] void asset_core_regressions(){
    namespace a=ks::assets;
    constexpr std::int64_t at=1767225600000LL;
    const auto rows=asset_fixture(at);
    for(const auto& row:rows)asset_require(a::valid(row),"valid scoped fixture");
    const a::Page page{rows,false,{}};
    a::Query q{rows[0].scope,rows[0].address,0u,at+30000,at+600000,0,{}};
    asset_require(a::assess(page,q)==a::Association::single_claim,"future reassignment excluded, overlapping scope isolated");
    q.at=at+60000;asset_require(a::assess(page,q)==a::Association::conflicting_claims,"overlapping DHCP claims remain ambiguous");
    q.at=at+120000;asset_require(a::assess(page,q)==a::Association::single_claim,"expired lease excluded at exact boundary");
    q.at=at+600000;asset_require(a::assess(page,q)==a::Association::no_recent_claim,"all expired and software reference no identity");
    q.address=rows[2].address;q.at=at+360001;asset_require(a::assess(page,q)==a::Association::no_recent_claim,"stale cache excluded");
    q.address=rows.back().address;q.at=at+300001;asset_require(a::assess(page,q)==a::Association::no_recent_claim,"no-expiry DHCP not perpetual");
    q.address=rows[4].address;asset_require(a::assess(page,q)==a::Association::no_recent_claim,"IP only no identity");
    q.scope=rows[6].scope;q.address=rows[6].address;q.vlan=30;asset_require(a::assess(page,q)==a::Association::unsupported,"tagged IPv6 no independent binding");
    q.scope=rows[8].scope;q.address=rows[8].address;q.vlan=0;asset_require(a::assess(page,q)==a::Association::unsupported,"capture MAC not inferred");
    q.scope=rows[0].scope;q.address=rows[0].address;q.at=at+60000;auto partial=page;partial.more=true;asset_require(a::assess(partial,q)==a::Association::incomplete,"partial page cannot decide");
    q.mac=rows[0].mac;asset_require(a::assess(page,q)==a::Association::unsupported,"MAC filter cannot hide conflicts");q.mac.clear();
    auto bad=rows[6];bad.mac=rows[0].mac;asset_require(!a::valid(bad),"no routed MAC attribution");bad=rows[0];bad.vlan=30;asset_require(!a::valid(bad),"no tagged DHCP binding");bad=rows[0];bad.scope=rows[6].scope;asset_require(!a::valid(bad),"capture scope cannot store discovery MAC claim");bad=rows[0];bad.expiry=bad.last;asset_require(!a::valid(bad),"invalid DHCP expiry");
    bad=rows[0];bad.scope=std::string(4097,'x');asset_require(!a::valid(bad),"scope bound");bad=rows[0];bad.reference="bad\nref";asset_require(!a::valid(bad),"source reference control refusal");
    ks::FlowTracker tracker;tracker.begin_session();
    const auto left=*ks::parse_ipv6("fd30::1"),right=*ks::parse_ipv6("fd30::2");
    tracker.observe(ks::PacketMetadata6{ks::Packet6{left,right,60,17,30},1234u,53u,{}},20);
    tracker.observe(ks::PacketMetadata6{ks::Packet6{right,left,60,17,30},53u,1234u,{}},40);
    const auto snapshot=tracker.snapshot();asset_require(snapshot&&snapshot->rows.size()==1,"one bidirectional observed tuple");
    const auto sample=a::sampled_flow(rows[6].scope,"fixture-session",snapshot->rows.front(),at,at+50);
    asset_require(sample&&sample->mac.empty()&&sample->vlan==30&&sample->directions==3&&sample->first==at+20&&sample->last==at+40,"exact flow scope, direction, time and no MAC");
    asset_require(!a::sampled_flow(rows[6].scope,"fixture-session",snapshot->rows.front(),at,at+39),"future-derived flow refused");
}
}
