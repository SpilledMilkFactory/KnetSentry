// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "event_explorer.hpp"
#include "event_search.hpp"
#include "event_correlation.hpp"
#include "asset_correlation.hpp"
#include "risk_events.hpp"
#include "hunt_explorer.hpp"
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
    // M10.4 explainable address risk review indicators with session-local weights.
    const auto claim=[&](risk::FactorKind kind,const char* address,const std::string& label){return risk::Claim{kind,address_of(address),label};};
    risk::Weights weights;
    check(weights.get(risk::FactorKind::saved_finding)==5u&&weights.get(risk::FactorKind::live_alert)==3u&&weights.get(risk::FactorKind::asset_observation)==1u&&weights.get(risk::FactorKind::software_observation)==2u);
    check(!weights.set(risk::FactorKind::saved_finding,101u)&&weights.set(risk::FactorKind::saved_finding,7u)&&weights.get(risk::FactorKind::saved_finding)==7u);
    weights.restore_defaults();check(weights.get(risk::FactorKind::saved_finding)==5u);
    const auto empty_report=risk::score_claims({},weights);
    check(empty_report.scores.empty()&&empty_report.claims_examined==0u);
    const auto single=risk::score_claims({claim(risk::FactorKind::saved_finding,"10.9.0.1","net.tcp.ports")},weights);
    check(single.scores.size()==1u&&single.scores[0].score==5u&&single.scores[0].factors.size()==1u&&single.scores[0].factors[0].contribution==5u&&single.claims_scored==1u&&single.claims_excluded==0u);
    // Multi-category address: 5+3+2+1 = 11, factors sorted by contribution descending.
    const std::vector<risk::Claim> multi_claims{claim(risk::FactorKind::saved_finding,"10.9.0.1","net.tcp.ports"),claim(risk::FactorKind::live_alert,"10.9.0.1","net.tcp.ports"),claim(risk::FactorKind::asset_observation,"10.9.0.1","OS neighbor cache hint"),claim(risk::FactorKind::software_observation,"10.9.0.1","Acme Widget")};
    const auto multi=risk::score_claims(multi_claims,weights);
    check(multi.scores.size()==1u&&multi.scores[0].score==11u&&multi.scores[0].factors.size()==4u);
    check(multi.scores[0].factors[0].contribution==5u&&multi.scores[0].factors[1].contribution==3u&&multi.scores[0].factors[2].contribution==2u&&multi.scores[0].factors[3].contribution==1u);
    // Input order does not change scores or factor ordering.
    auto reversed_claims=multi_claims;std::reverse(reversed_claims.begin(),reversed_claims.end());
    const auto reversed_multi=risk::score_claims(reversed_claims,weights);
    check(reversed_multi.scores.size()==1u&&reversed_multi.scores[0].score==11u&&reversed_multi.scores[0].factors.size()==4u&&reversed_multi.scores[0].factors[0].label==multi.scores[0].factors[0].label);
    // Group count cap: 12 identical claims contribute 10 x weight, flagged as capped.
    std::vector<risk::Claim> dozen;for(int i=0;i<12;++i)dozen.push_back(claim(risk::FactorKind::saved_finding,"10.9.0.2","net.tcp.ports"));
    const auto capped_group=risk::score_claims(dozen,weights);
    check(capped_group.scores.size()==1u&&capped_group.scores[0].factors[0].count==12u&&capped_group.scores[0].factors[0].count_capped&&capped_group.scores[0].factors[0].contribution==50u&&capped_group.scores[0].score==50u);
    // Weight 0 excludes the category; all-zero weights produce no scores.
    risk::Weights zero_weights;check(zero_weights.set(risk::FactorKind::saved_finding,0u));
    const auto excluded=risk::score_claims({claim(risk::FactorKind::saved_finding,"10.9.0.3","net.tcp.ports"),claim(risk::FactorKind::live_alert,"10.9.0.3","net.tcp.ports")},zero_weights);
    check(excluded.claims_excluded==1u&&excluded.claims_scored==1u&&excluded.scores.size()==1u&&excluded.scores[0].score==3u&&excluded.scores[0].factors.size()==1u);
    risk::Weights all_zero;for(const auto kind:{risk::FactorKind::saved_finding,risk::FactorKind::live_alert,risk::FactorKind::asset_observation,risk::FactorKind::software_observation})check(all_zero.set(kind,0u));
    check(risk::score_claims({claim(risk::FactorKind::saved_finding,"10.9.0.4","x")},all_zero).scores.empty());
    // Score cap: two groups at weight 100 with 10 claims each total 2000, capped at 1000.
    risk::Weights high;check(high.set(risk::FactorKind::saved_finding,100u));
    std::vector<risk::Claim> heavy;for(int i=0;i<10;++i){heavy.push_back(claim(risk::FactorKind::saved_finding,"10.9.0.5","rule-a"));heavy.push_back(claim(risk::FactorKind::saved_finding,"10.9.0.5","rule-b"));}
    const auto capped_score=risk::score_claims(heavy,high);
    check(capped_score.scores.size()==1u&&capped_score.scores[0].score==1000u&&capped_score.scores[0].score_capped&&capped_score.scores[0].factors.size()==2u);
    // Factor list cap: 20 distinct labels on one address keep 16 groups, flagged.
    std::vector<risk::Claim> many_labels;for(int i=0;i<20;++i)many_labels.push_back(claim(risk::FactorKind::saved_finding,"10.9.0.6","rule-"+std::to_string(i)));
    const auto capped_factors=risk::score_claims(many_labels,weights);
    check(capped_factors.scores.size()==1u&&capped_factors.scores[0].factors.size()==16u&&capped_factors.scores[0].factors_truncated);
    // Address cap: 300 distinct addresses keep the 256 lowest (score ties break by address).
    std::vector<risk::Claim> many_addresses;
    for(unsigned i=0;i<300;++i){const std::string text="10.7."+std::to_string(i/254)+"."+std::to_string(i%254+1);many_addresses.push_back(risk::Claim{risk::FactorKind::saved_finding,address_of(text.c_str()),"net.tcp.ports"});}
    const auto capped_addresses=risk::score_claims(many_addresses,weights);
    check(capped_addresses.scores.size()==256u&&capped_addresses.addresses_omitted==44u&&capped_addresses.truncated&&capped_addresses.scores.front().address==address_of("10.7.0.1"));
    // Event extraction: findings, live alerts, scoped asset and software observations
    // are attributed by observed address; other events are not risk inputs.
    Finding risk_finding{};risk_finding.kind=FindingKind::port_fanout;risk_finding.source=address_of("10.9.1.1");risk_finding.port=80;risk_finding.count=12;risk_finding.first_us=1000;risk_finding.last_us=2000;risk_finding.example_id=1;risk_finding.applied_threshold=12;
    const auto risk_finding_event=events::finding(risk_finding,"index-a","Many TCP destination ports",6);
    check(risk_finding_event.has_value());
    LiveAlert risk_live{};risk_live.id=1;risk_live.rule=LiveRule::tcp_ports;risk_live.count=12;
    risk_live.first={1,1000,address_of("10.9.1.2"),address_of("10.9.1.9"),0,6,80,false};
    risk_live.last={2,2000,address_of("10.9.1.2"),address_of("10.9.1.9"),0,6,80,false};
    const auto risk_alert_event=events::alert(risk_live,session_a,base,false);
    check(risk_alert_event.has_value());
    SoftwareRow risk_sw{};risk_sw.at=1000;risk_sw.id="sw-1";risk_sw.address="10.9.1.4";risk_sw.source="TCP inspection";risk_sw.port=80;risk_sw.outcome="Open";risk_sw.protocol="TCP";risk_sw.vendor="Acme";risk_sw.product="Widget";risk_sw.version="1.0";
    const auto risk_sw_event=events::software(risk_sw,"D:scope-a");
    check(risk_sw_event.has_value());
    std::vector<events::Event> risk_rows{*risk_finding_event,*risk_alert_event,neighbor_claim("D:scope-a","10.9.1.3","02:00:00:00:00:01","ref-r1",11),*risk_sw_event,net_event(events::Source::saved_packet,"index-a","p1",capture_at(base),address_of("10.9.1.5"),address_of("10.9.1.6"),0)};
    std::vector<risk::Claim> extracted;const auto extraction=risk::claims_from_events(risk_rows,extracted);
    check(extraction.examined==5u&&extraction.attributed==4u&&extraction.omitted==1u&&extracted.size()==4u);
    check(extracted[0].kind==risk::FactorKind::saved_finding&&extracted[0].address==address_of("10.9.1.1")&&extracted[0].label=="net.tcp.ports");
    check(extracted[1].kind==risk::FactorKind::live_alert&&extracted[1].address==address_of("10.9.1.2")&&extracted[1].label=="net.tcp.ports");
    check(extracted[2].kind==risk::FactorKind::asset_observation&&extracted[2].address==address_of("10.9.1.3")&&extracted[2].label=="OS neighbor cache hint");
    check(extracted[3].kind==risk::FactorKind::software_observation&&extracted[3].address==address_of("10.9.1.4")&&extracted[3].label=="Acme Widget");
    // Full pipeline: four distinct addresses score 5, 3, 2, 1 in descending order.
    const auto pipeline=risk::score_claims(extracted,weights);
    check(pipeline.scores.size()==4u);
    check(pipeline.scores[0].score==5u&&pipeline.scores[0].address==address_of("10.9.1.1"));
    check(pipeline.scores[1].score==3u&&pipeline.scores[1].address==address_of("10.9.1.2"));
    check(pipeline.scores[2].score==2u&&pipeline.scores[2].address==address_of("10.9.1.4"));
    check(pipeline.scores[3].score==1u&&pipeline.scores[3].address==address_of("10.9.1.3"));
    // M10.5 hunt session model: saved searches, annotations, hypotheses, documentation.
    check(hunt::utc_text(0)=="1970-01-01T00:00:00.000Z");
    check(hunt::utc_text(1000000)=="1970-01-01T00:16:40.000Z");
    check(hunt::utc_text(1767225600000)=="2026-01-01T00:00:00.000Z");
    check(hunt::utc_text(1767225600123)=="2026-01-01T00:00:00.123Z");
    check(hunt::valid_text("plain note",512)&&!hunt::valid_text("",512)&&!hunt::valid_text("bad\nline",512)&&!hunt::valid_text(std::string(600,'x'),512));
    check(hunt::valid_text("utf8 \xc3\xa9 ok",512)&&!hunt::valid_text("\xc3\x28",512)&&hunt::valid_text("",512,true));
    // Filter <-> SearchFields round trip preserves every field.
    explorer::Filter full;
    full.source=events::Source::saved_packet;full.from=base;full.to=base+60000;full.address=address_of("10.3.0.1");
    full.family=4;full.vlan=20;full.protocol=6;full.port=443;full.severity=5;
    full.mac="02:00:00:00:00:01";full.rule="net.tcp.ports";full.scope="index-a";full.reference="42";full.level="Review";
    const auto full_fields=hunt::fields_from(full);
    check(full_fields.has_value());
    const auto round_trip=hunt::filter_from(*full_fields);
    check(round_trip.has_value());
    check(round_trip->source==full.source&&round_trip->from==full.from&&round_trip->to==full.to&&round_trip->address==full.address);
    check(round_trip->family==full.family&&round_trip->vlan==full.vlan&&round_trip->protocol==full.protocol&&round_trip->port==full.port&&round_trip->severity==full.severity);
    check(round_trip->mac==full.mac&&round_trip->rule==full.rule&&round_trip->scope==full.scope&&round_trip->reference==full.reference&&round_trip->level==full.level);
    const auto empty_fields=hunt::fields_from(explorer::Filter{});
    check(empty_fields.has_value());
    const auto empty_round=hunt::filter_from(*empty_fields);
    check(empty_round.has_value()&&!empty_round->source&&!empty_round->from&&!empty_round->to&&!empty_round->address&&empty_round->scope.empty()&&empty_round->level.empty());
    // Malformed or out-of-range saved fields are refused, never clamped.
    auto bad_fields=*full_fields;
    bad_fields.set(hunt::Field::vlan,"99999");
    check(!hunt::filter_from(bad_fields).has_value());
    bad_fields=*full_fields;bad_fields.set(hunt::Field::source,"not_a_source");
    check(!hunt::filter_from(bad_fields).has_value());
    bad_fields=*full_fields;bad_fields.set(hunt::Field::address,"999.1.1.1");
    check(!hunt::filter_from(bad_fields).has_value());
    bad_fields=*full_fields;bad_fields.set(hunt::Field::mac,"not-a-mac");
    check(!hunt::filter_from(bad_fields).has_value());
    bad_fields=*full_fields;bad_fields.set(hunt::Field::level,"High");
    check(!hunt::filter_from(bad_fields).has_value());
    bad_fields=*full_fields;bad_fields.set(hunt::Field::from,"12x5");
    check(!hunt::filter_from(bad_fields).has_value());
    bad_fields=*full_fields;bad_fields.set(hunt::Field::family,"5");
    check(!hunt::filter_from(bad_fields).has_value());
    explorer::Filter long_filter;long_filter.scope=std::string(600,'s');
    check(!hunt::fields_from(long_filter).has_value());
    // Annotation identity matches the event key tuple, including unknown time.
    const explorer::Key annotated_key{base,events::Source::saved_packet,"index-a","42"};
    const auto annotation=hunt::annotation_from(annotated_key,"reviewed");
    check(annotation.has_time&&annotation.time_ms==base&&annotation.source=="saved_packet"&&annotation.scope=="index-a"&&annotation.record=="42"&&annotation.text=="reviewed");
    check(hunt::matches(annotation,annotated_key));
    check(!hunt::matches(annotation,explorer::Key{base,events::Source::saved_packet,"index-a","43"}));
    check(!hunt::matches(annotation,explorer::Key{base+1,events::Source::saved_packet,"index-a","42"}));
    check(!hunt::matches(annotation,explorer::Key{base,events::Source::live_alert,"index-a","42"}));
    const explorer::Key unknown_time_key{std::nullopt,events::Source::flow,"session-a","f1"};
    const auto unknown_annotation=hunt::annotation_from(unknown_time_key,"no clock");
    check(!unknown_annotation.has_time&&hunt::matches(unknown_annotation,unknown_time_key));
    check(!hunt::matches(unknown_annotation,annotated_key)&&!hunt::matches(annotation,unknown_time_key));
    // Hunt session document contains hypotheses, annotations and saved searches.
    const std::vector<hunt::Hypothesis> hunt_hypotheses{{"scanning hypothesis",base}};
    const std::vector<hunt::Annotation> hunt_annotations{annotation};
    const std::vector<hunt::SavedSearch> hunt_searches{{"fanout review",*full_fields}};
    const auto record=hunt::document(hunt_hypotheses,hunt_annotations,hunt_searches,base);
    check(record.find("KnetSentry hunt session record")!=std::string::npos);
    check(record.find("scanning hypothesis")!=std::string::npos&&record.find("reviewed")!=std::string::npos);
    check(record.find("fanout review")!=std::string::npos&&record.find("net.tcp.ports")!=std::string::npos);
    check(record.find("saved_packet / index-a / 42")!=std::string::npos);
    check(record.find("no automatic acquisition")!=std::string::npos);
    const auto empty_record=hunt::document({},{},{},base);
    check(empty_record.find("(none)")!=std::string::npos);
    // M10.5 increment 2: pivot address extraction (primary address, peer fallback).
    check(hunt::pivot_address(*risk_finding_event)==address_of("10.9.1.1"));
    check(hunt::pivot_address(*risk_alert_event)==address_of("10.9.1.2"));
    check(hunt::pivot_address(*risk_sw_event)==address_of("10.9.1.4"));
    check(hunt::pivot_address(risk_rows[2])==address_of("10.9.1.3"));
    check(hunt::pivot_address(risk_rows[4])==address_of("10.9.1.5"));
    check(!hunt::pivot_address(*op).has_value());
    // Defensive peer fallback when the primary address is absent or unparseable.
    assets::Observation peer_row{"D:scope-a","not-an-address","02:00:00:00:00:09","10.9.1.77","ref-peer",assets::Kind::neighbor,0,0,0,1000,1000,0,12};
    const events::Event peer_event{{events::Source::scoped_asset,"asset-db","peer-rec"},{events::TimeBasis::reported,1000,{},{}},0,0,0,0,0,events::Payload{events::ScopedAssetData{peer_row}}};
    check(hunt::pivot_address(peer_event)==address_of("10.9.1.77"));
    std::cout<<"PASS: cross-source keyset, exact filters, unknown time, VLAN and claim isolation, bounded temporal correlation, cross-asset claim ambiguity, explainable risk review indicators, hunt session model and pivots\n";
}
