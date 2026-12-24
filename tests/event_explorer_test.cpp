// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "event_explorer.hpp"
#include "event_search.hpp"
#include "event_correlation.hpp"
#include "asset_correlation.hpp"
#include <iostream>
using namespace ks;
int main(){
#define check(value) do{if(!(value)){std::cerr<<"event explorer regression failed at line " << __LINE__ << ": " #value "\n";std::exit(1);}}while(0)
    std::vector<events::Event> rows;
    for(int i=1;i<=105;++i){IndexedPacket p{};p.id=i;p.ordinal=i;p.time_us=1000000;p.source=Address{0x0a4d0014u};p.destination=Address{0x0a4d0032u};p.protocol=17;p.source_port=1234;p.destination_port=53;p.segment="capture-00000000-0000-4000-8000-000000000004.pcap";p.vlan=20;auto e=events::packet(p,"index-a",false);check(e.has_value());rows.push_back(*e);}
    auto other=rows.front();other.origin.scope="index-b";rows.push_back(other);rows.push_back(other);
    auto unknown=rows.front();unknown.origin.source=events::Source::flow;unknown.time.epoch_ms.reset();rows.push_back(unknown);
    explorer::order(rows);check(rows.size()==107);check(!rows.back().time.epoch_ms);
    explorer::Filter f{};auto first=explorer::page(rows,f);check(first.indices.size()==50&&first.more);
    auto second=explorer::page(rows,f,explorer::key(rows[first.indices.back()]));check(second.indices.size()==50&&second.more&&second.indices.front()==50);
    auto third=explorer::page(rows,f,explorer::key(rows[second.indices.back()]));check(third.indices.size()==7&&!third.more);
    f.vlan=20;f.family=4;f.protocol=17;f.port=53;f.address=Address{0x0a4d0014u};f.from=1000;f.to=1000;check(explorer::matches(rows.front(),f));check(!explorer::matches(rows.back(),f));f.port=54;check(!explorer::matches(rows.front(),f));f.port.reset();f.vlan=0;check(!explorer::matches(rows.front(),f));
    auto op=events::operational({1,1000,0,audit::Kind::launch},"audit");check(op.has_value()&&!op->exportable());f={};f.vlan=0;check(!explorer::matches(*op,f));f={};f.reference="1";check(explorer::matches(*op,f));
    assets::Observation a{"D:scope","10.77.0.20","02:00:00:00:00:20",{},"lease-a",assets::Kind::dhcp,0,0,0,1000,1000,2000,1};auto asset=events::scoped_asset(a,"asset-db");check(asset.has_value());f={};f.mac=a.mac;f.scope=a.scope;check(explorer::matches(*asset,f));check(!explorer::matches(rows.front(),f));
    check(events::json(*asset).find("\"verified_identity\":false")!=std::string::npos);check(!asset->exportable());
    // M10.1 bounded temporal correlation regressions.
    const auto address_of=[](const char* text){return *parse_address(text);};
    const auto net_event=[&](events::Source src,std::string scope,std::string record,events::Time time,Address a,Address b,unsigned vlan){
        events::Network n{};n.a=a;n.b=b;n.protocol=6;n.vlan=vlan;
        return events::Event{{src,std::move(scope),std::move(record)},time,4,4001,0,0,0,events::Payload{n}};
    };
    const auto capture_at=[](std::int64_t ms){return events::Time{events::TimeBasis::capture,ms,ms*1000,{}};};
    const auto session_at=[](std::uint64_t elapsed){return events::Time{events::TimeBasis::session_relative,{},{},elapsed};};
    const auto derived_at=[](std::int64_t start,std::uint64_t elapsed){return events::Time{events::TimeBasis::derived_session,start+static_cast<std::int64_t>(elapsed),{},elapsed};};
    const auto correlation_input=[&](explorer::Search& search){explorer::CorrelationInput input;input.rows=&search.rows;for(const auto& c:search.coverage)if(c.source)input.coverage.push_back({c.source,c.partial});return input;};
    const std::string session_a="00000000-0000-4000-8000-000000000001",session_b="00000000-0000-4000-8000-000000000002";
    constexpr std::int64_t base=1000000;
    // Shared address + VLAN + capture clock + scope within the window forms one
    // group; the window boundary is inclusive; later or single events do not group.
    explorer::Search capture_search;
    capture_search.rows.push_back(net_event(events::Source::saved_packet,"index-a","1",capture_at(base),address_of("10.0.0.1"),address_of("10.0.0.2"),20));
    capture_search.rows.push_back(net_event(events::Source::saved_packet,"index-a","2",capture_at(base+60000),address_of("10.0.0.1"),address_of("10.0.0.3"),20));
    capture_search.rows.push_back(net_event(events::Source::saved_packet,"index-a","3",capture_at(base+300000),address_of("10.0.0.1"),address_of("10.0.0.4"),20));
    capture_search.rows.push_back(net_event(events::Source::saved_packet,"index-a","4",capture_at(base+300001),address_of("10.0.0.1"),address_of("10.0.0.5"),20));
    capture_search.rows.push_back(net_event(events::Source::saved_packet,"index-a","5",capture_at(base+1000),address_of("10.0.0.1"),address_of("10.0.0.6"),21));
    capture_search.rows.push_back(net_event(events::Source::saved_packet,"index-b","6",capture_at(base+1000),address_of("10.0.0.1"),address_of("10.0.0.7"),20));
    capture_search.rows.push_back(net_event(events::Source::saved_packet,"index-a","7",events::Time{events::TimeBasis::capture,{},{},{}} ,address_of("10.0.0.1"),address_of("10.0.0.8"),20));
    capture_search.rows.push_back(net_event(events::Source::saved_packet,"index-a","8",capture_at(0),address_of("10.0.0.1"),address_of("10.0.0.9"),20));
    capture_search.coverage.push_back({"traffic.sqlite · /tmp/index-a","Read bounded sample",4,true,events::Source::saved_packet});
    const auto capture_report=explorer::correlate(correlation_input(capture_search));
    check(capture_report.groups.size()==1);
    check(capture_report.groups.front().rows.size()==3);
    check(capture_report.groups.front().partial);
    check(capture_report.groups.front().vlan==20u);
    check(capture_report.omitted==2);
    check(capture_report.events_examined==8);
    // Reversing input order preserves groups and constituent identities.
    explorer::Search reversed=capture_search;std::reverse(reversed.rows.begin(),reversed.rows.end());
    const auto reversed_report=explorer::correlate(correlation_input(reversed));
    check(reversed_report.groups.size()==capture_report.groups.size());
    {
        std::vector<std::string> expected,actual;
        for(auto i:capture_report.groups.front().rows)expected.push_back(capture_search.rows[i].origin.record);
        for(auto i:reversed_report.groups.front().rows)actual.push_back(reversed.rows[i].origin.record);
        std::sort(expected.begin(),expected.end());std::sort(actual.begin(),actual.end());
        check(expected==actual);
    }
    // Session-relative events correlate only within the same capture session.
    explorer::Search session_search;
    session_search.rows.push_back(net_event(events::Source::flow,session_a,"f1",session_at(1000),address_of("10.0.0.1"),address_of("10.0.0.2"),0));
    session_search.rows.push_back(net_event(events::Source::flow,session_a,"f2",session_at(2000),address_of("10.0.0.1"),address_of("10.0.0.3"),0));
    session_search.rows.push_back(net_event(events::Source::flow,session_b,"f3",session_at(1500),address_of("10.0.0.1"),address_of("10.0.0.4"),0));
    session_search.rows.push_back(net_event(events::Source::flow,session_a,"f4",session_at(999999999),address_of("10.0.0.1"),address_of("10.0.0.5"),0));
    session_search.rows.push_back(net_event(events::Source::flow,session_a,"f5",events::Time{events::TimeBasis::session_relative,{},{},{}} ,address_of("10.0.0.1"),address_of("10.0.0.6"),0));
    const auto session_report=explorer::correlate(correlation_input(session_search));
    check(session_report.groups.size()==1);
    check(session_report.groups.front().rows.size()==2);
    check(session_report.groups.front().scope==session_a);
    check(session_report.groups.front().basis==events::TimeBasis::session_relative);
    check(session_report.omitted==1);
    // Derived-session alerts/history share a session clock; derived events without
    // elapsed time or session identity remain unknown and are omitted.
    explorer::Search derived_search;
    derived_search.rows.push_back(net_event(events::Source::live_alert,session_a,"a1",derived_at(base,2000),address_of("10.0.0.1"),address_of("10.0.0.2"),0));
    derived_search.rows.push_back(net_event(events::Source::history,"alert-history.sqlite",session_a+":1:1",derived_at(base,3000),address_of("10.0.0.1"),address_of("10.0.0.3"),0));
    derived_search.rows.push_back(net_event(events::Source::scoped_asset,"asset-history.sqlite","s1",events::Time{events::TimeBasis::derived_session,base,{},{}} ,address_of("10.0.0.1"),address_of("10.0.0.4"),0));
    const auto derived_report=explorer::correlate(correlation_input(derived_search));
    check(derived_report.groups.size()==1);
    check(derived_report.groups.front().rows.size()==2);
    check(derived_report.groups.front().basis==events::TimeBasis::derived_session);
    check(derived_report.groups.front().scope==session_a);
    check(derived_report.omitted==1);
    // Unknown VLAN matches only unknown VLAN; reported-clock observations group.
    explorer::Search claim_search;
    assets::Observation observation{"D:store-scope","10.77.0.20","02:00:00:00:00:20",{},"ref-a",assets::Kind::dhcp,0,0,0,1000,1000,2000,1};
    const auto scoped=events::scoped_asset(observation,"store");check(scoped.has_value());
    claim_search.rows.push_back(*scoped);
    const auto software_event=[&](const char* record,std::int64_t at){
        events::SoftwareData data{};data.address=address_of("10.77.0.20");data.scoped_key="scoped-key";data.source="TCP inspection";data.outcome="Open";data.protocol="TCP";data.vendor="vendor";data.product="product";data.version="1";
        return events::Event{{events::Source::software,"store",record},events::Time{events::TimeBasis::reported,at,{},{}} ,0,0,0,0,0,events::Payload{data}};
    };
    claim_search.rows.push_back(software_event("sw1",1000));
    claim_search.rows.push_back(software_event("sw2",2000));
    const auto claim_report=explorer::correlate(correlation_input(claim_search));
    check(claim_report.groups.size()==1);
    check(claim_report.groups.front().rows.size()==2);
    check(!claim_report.groups.front().vlan.has_value());
    check(claim_report.groups.front().basis==events::TimeBasis::reported);
    // Group caps are reported as truncated rather than silently dropped.
    explorer::Search capped_search;
    for(const auto* host:{"10.1.0.1","10.1.0.2"}){
        capped_search.rows.push_back(net_event(events::Source::saved_packet,"index-a",std::string(host)+":1",capture_at(base),address_of(host),address_of("10.9.0.1"),0));
        capped_search.rows.push_back(net_event(events::Source::saved_packet,"index-a",std::string(host)+":2",capture_at(base+1000),address_of(host),address_of("10.9.0.2"),0));
    }
    explorer::CorrelationOptions capped_options{};capped_options.max_groups=1;
    const auto capped_report=explorer::correlate(correlation_input(capped_search),capped_options);
    check(capped_report.groups.size()==1);
    check(capped_report.truncated);
    // M10.2 cross-asset associations preserve scoped identity claims and ambiguity.
    const auto neighbor_claim=[&](const char* scope,const char* address,const char* mac,const char* reference,std::int64_t id){
        assets::Observation row{scope,address,mac,{},reference,assets::Kind::neighbor,0,0,0,1000,1000,0,id};
        const auto event=events::scoped_asset(row,"asset-db");check(event.has_value());return *event;
    };
    explorer::Search cross_search;
    cross_search.rows.push_back(net_event(events::Source::saved_packet,"index-a","c1",capture_at(base),address_of("10.0.0.1"),address_of("10.0.0.2"),0));
    cross_search.rows.push_back(net_event(events::Source::saved_packet,"index-a","c2",capture_at(base+1000),address_of("10.0.0.1"),address_of("10.0.0.2"),0));
    cross_search.rows.push_back(net_event(events::Source::saved_packet,"index-a","self",capture_at(base+2000),address_of("10.0.0.1"),address_of("10.0.0.1"),0));
    cross_search.rows.push_back(neighbor_claim("D:scope-a","10.0.0.1","02:00:00:00:00:01","ref-a",1));
    const auto cross_report=explorer::asset_correlate(correlation_input(cross_search));
    check(cross_report.associations.size()==1);
    check(cross_report.candidates==2);
    check(cross_report.omitted==0);
    const auto& association=cross_report.associations.front();
    check(association.a==address_of("10.0.0.1")&&association.b==address_of("10.0.0.2"));
    check(association.rows.size()==2);
    check(association.a_status==explorer::ClaimStatus::single_claim);
    check(association.b_status==explorer::ClaimStatus::no_claim);
    check(association.a_claims.size()==1);
    check(cross_report.ambiguous_addresses==1);
    // A repeated observation of the SAME scoped claim does not create a conflict.
    explorer::Search dedup_search=cross_search;
    dedup_search.rows.push_back(neighbor_claim("D:scope-a","10.0.0.1","02:00:00:00:00:01","ref-a-dup",2));
    const auto dedup_report=explorer::asset_correlate(correlation_input(dedup_search));
    check(dedup_report.associations.size()==1);
    check(dedup_report.associations.front().a_status==explorer::ClaimStatus::single_claim);
    check(dedup_report.associations.front().a_claims.size()==1);
    // A different scoped claim for the same address is conflicting and stays ambiguous.
    explorer::Search conflict_search=cross_search;
    conflict_search.rows.push_back(neighbor_claim("D:scope-b","10.0.0.1","02:00:00:00:00:02","ref-b",3));
    const auto conflict_report=explorer::asset_correlate(correlation_input(conflict_search));
    check(conflict_report.associations.size()==1);
    check(conflict_report.associations.front().a_status==explorer::ClaimStatus::conflicting_claims);
    check(conflict_report.associations.front().a_claims.size()==2);
    check(conflict_report.ambiguous_addresses==2);
    check(conflict_report.associations.front().note.find("ambiguous")!=std::string::npos);
    // Input order does not change associations or claim statuses.
    explorer::Search reversed_cross=conflict_search;std::reverse(reversed_cross.rows.begin(),reversed_cross.rows.end());
    const auto reversed_cross_report=explorer::asset_correlate(correlation_input(reversed_cross));
    check(reversed_cross_report.associations.size()==conflict_report.associations.size());
    check(reversed_cross_report.associations.front().a_status==conflict_report.associations.front().a_status);
    check(reversed_cross_report.ambiguous_addresses==conflict_report.ambiguous_addresses);
    // Association caps are reported as truncated.
    explorer::Search capped_cross;
    capped_cross.rows.push_back(net_event(events::Source::saved_packet,"index-a","p1",capture_at(base),address_of("10.2.0.1"),address_of("10.2.0.2"),0));
    capped_cross.rows.push_back(net_event(events::Source::saved_packet,"index-a","p2",capture_at(base+1000),address_of("10.2.0.1"),address_of("10.2.0.2"),0));
    capped_cross.rows.push_back(net_event(events::Source::saved_packet,"index-a","p3",capture_at(base),address_of("10.2.0.3"),address_of("10.2.0.4"),0));
    capped_cross.rows.push_back(net_event(events::Source::saved_packet,"index-a","p4",capture_at(base+1000),address_of("10.2.0.3"),address_of("10.2.0.4"),0));
    explorer::CorrelationOptions cross_options{};cross_options.max_groups=1;
    const auto capped_cross_report=explorer::asset_correlate(correlation_input(capped_cross),cross_options);
    check(capped_cross_report.associations.size()==1);
    check(capped_cross_report.truncated);
    std::cout<<"PASS: cross-source keyset, exact filters, unknown time, VLAN and claim isolation, bounded temporal correlation, cross-asset claim ambiguity\n";
}
