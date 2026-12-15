// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "continuous_detection.hpp"
#include "findings.hpp"
#include "rule_review.hpp"
#include "normalized_event.hpp"
#include <set>
#include <stdexcept>
#include <iostream>
namespace { void check(bool ok,const char* message){if(!ok)throw std::runtime_error(message);} }
int main(){
    using namespace ks;
    try {
        std::set<std::string_view> keys;
        for(const auto& def:rule_registry){check(keys.insert(def.key).second,"unique rule keys");check(def.id==static_cast<RuleId>(keys.size()-1),"stable registry order");}
        RulePolicy policy;
        check(policy.threshold(RuleId::dns_rcode,3)==8&&policy.threshold(RuleId::dns_rcode,2)==5,"DNS defaults");
        check(!policy.set(RuleId::count,true)&&!policy.set(RuleId::tcp_ports,true,13)&&!policy.set(RuleId::tcp_ports,true,1),"invalid threshold rejected");
        check(policy.set(RuleId::tcp_ports,true,2)&&policy.set(RuleId::tcp_peers,false),"valid policy");
        check(policy.threshold(RuleId::tcp_ports)==2&&!policy.enabled(RuleId::tcp_peers),"policy snapshot");
        ContinuousDetection detector;check(detector.configure_policy(policy),"configure inactive");
        const auto ip=[](const char* text){return *parse_ipv4(text);};
        const auto scope=*Scope::create(ip("10.77.0.1"),24);detector.begin_session(scope);
        check(!detector.configure_policy(RulePolicy{}),"active change refused");
        const auto submit=[&](unsigned port,std::uint64_t elapsed){detector.observe(PacketMetadata{Packet{ip("10.77.0.20"),ip("10.77.0.50"),40,6,0},49152u,port,{}},elapsed);};
        submit(22000,1);submit(22000,2);check(detector.snapshot().rows.empty(),"duplicate does not cross threshold");
        submit(22001,3);auto snapshot=detector.snapshot();check(snapshot.rows.size()==1&&snapshot.rows.front().rule==LiveRule::tcp_ports&&snapshot.rows.front().count==2,"exact crossing");
        const auto event=events::alert(snapshot.rows.front(),"00000000-0000-4000-8000-000000000001",1,false);check(event&&events::json(*event).find("net.tcp.ports")!=std::string::npos,"stable normalized rule key");
        submit(22002,4);submit(22003,60000);check(detector.snapshot().rows.size()==1,"same bucket suppression / boundary");submit(22004,60001);check(detector.snapshot().rows.size()==2,"next bucket");
        detector.end_session();check(detector.configure_policy(RulePolicy{}),"restore defaults");detector.begin_session(scope);submit(22000,1);submit(22001,2);check(detector.snapshot().rows.empty(),"default restored at boundary");
        const auto claim=[](std::string_view text){logs::Stored row;row.record=logs::parse(text,logs::Format::endpoint).rows.at(0);row.id=1;row.scope="lab";row.imported=1797200000000LL;row.file_bytes=100;row.occurrence=1;row.file_digest=std::string(64,'a');row.record_digest=std::string(64,'b');return row;};
        auto auth=claim("2026-01-01T00:00:00Z\thost\tssh\tauthentication\tfailure");
        check(imported_rule(auth,policy)==RuleId::log_auth_failure,"explicit failure");const auto imported=events::imported_finding(auth,"local_logs.sqlite",policy);check(imported&&!imported->exportable()&&imported->time.basis==events::TimeBasis::source_claim&&events::json(*imported).find("\"authenticated_source\":false")!=std::string::npos,"unverified imported normalization");auth.id=0;check(!imported_rule(auth,policy),"preview not evaluated");auth.id=1;
        check(policy.set(RuleId::log_auth_failure,false)&&!imported_rule(auth,policy),"import suppression");
        check(imported_rule(claim("2026-01-01T00:00:00Z\thost\tsudo\tprivilege\tsuccess"),policy)==RuleId::log_privilege,"privilege claim");
        check(imported_rule(claim("2026-01-01T00:00:00Z\thost\tfim\tintegrity\tchanged"),policy)==RuleId::log_integrity,"integrity claim");
        check(!imported_rule(claim("2026-01-01T00:00:00Z\thost\tssh\tauthentication\tsuccess"),policy),"success not failure");
        check(!imported_rule(claim("2026-01-01T00:00:00Z\thost\tfim\tintegrity\tunchanged"),policy),"unchanged not change");
        std::cout<<"Registry, threshold, suppression, policy lifecycle, provenance and explicit claims: PASS\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
