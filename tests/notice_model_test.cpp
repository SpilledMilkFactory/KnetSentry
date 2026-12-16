// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "notice_model.hpp"
#include "continuous_detection.hpp"
#include <iostream>
#include <stdexcept>
namespace {void check(bool ok,const char* reason){if(!ok)throw std::runtime_error(reason);}}
int main(){using namespace ks;using namespace ks::notices;try{
    Model model;constexpr std::int64_t utc=1797300000000LL;
    auto first=model.publish(Kind::capture_started,utc,0);check(first&&first->attention&&first->inserted,"first notice");
    auto repeat=model.publish(Kind::capture_started,utc+1000,1000);check(repeat&&!repeat->attention&&!repeat->inserted&&repeat->row.count==2&&repeat->row.id==first->row.id,"coalesce");
    check(model.state(first->row.id,false)&&model.find(first->row.id)->read&&!model.find(first->row.id)->acknowledged,"read independent");
    check(model.state(first->row.id,true)&&model.find(first->row.id)->acknowledged,"ack implies read");
    repeat=model.publish(Kind::capture_started,utc+2000,2000);check(repeat&&!repeat->row.read&&!repeat->row.acknowledged,"new occurrence reopens notice");
    auto other=model.publish(Kind::catalog_fault,utc+3000,3000);check(other&&!other->attention&&model.suppressed()==3,"global rate limit");
    check(model.erase(other->row.id)&&!model.find(other->row.id),"clear only selected");
    other=model.publish(Kind::capture_stopped,utc+5000,5000);check(other&&other->attention,"attention boundary");
    repeat=model.publish(Kind::capture_started,utc-100,32000);check(repeat&&repeat->inserted&&repeat->row.id>first->row.id,"monotonic coalescing despite UTC reversal");
    check(!model.publish(static_cast<Kind>(99),utc,1)&&!model.publish(Kind::live_review,utc,1,0),"invalid input");
    check(!from_audit(audit::Kind::incident_open)&&from_audit(audit::Kind::catalog_completed)==Kind::catalog_completed,"fixed audit allowlist");
    ContinuousDetection detector;RulePolicy policy;check(policy.set(RuleId::tcp_ports,true,2)&&detector.configure_policy(policy),"synthetic policy");
    const auto ip=[](const char* text){return *parse_ipv4(text);};const auto scope=*Scope::create(ip("10.77.0.1"),24);
    detector.begin_session(scope);LiveCursor cursor;
    const auto submit=[&](unsigned port,std::uint64_t elapsed){detector.observe(PacketMetadata{Packet{ip("10.77.0.20"),ip("10.77.0.50"),40,6,0},49152u,port,{}},elapsed);};
    submit(22000,1);check(cursor.consume(detector.snapshot())==0,"no threshold yet");submit(22001,2);check(cursor.consume(detector.snapshot())==1&&cursor.consume(detector.snapshot())==0,"real detector immutable ID once");
    auto snap=detector.snapshot();LiveAlert dns{};dns.id=2;dns.rule=LiveRule::dns_rcode;snap.rows.push_back(dns);check(cursor.consume(snap)==0,"DNS excluded");
    detector.end_session();detector.begin_session(scope);submit(22000,1);submit(22001,2);check(cursor.consume(detector.snapshot())==1,"new epoch same ID");
    for(std::size_t i=0;i<capacity+4;++i){const auto delta=static_cast<std::int64_t>(i)*repeat_ms;check(model.publish(Kind::live_review,utc+delta,40000+delta).has_value(),"bounded transient insert");}
    const auto rows=model.rows();check(std::count_if(rows.begin(),rows.end(),[](const auto& r){return !durable(r.kind);})==static_cast<std::ptrdiff_t>(capacity),"temporary bound");
    model.expire(utc+age_ms+10000);check(model.rows().size()==capacity,"generic expiry independent of temporary");
    Model restored;check(!restored.restore({Row{1,utc,utc,1,Kind::live_review,false,false}}),"refuse persisted temporary");check(restored.restore({},400),"restore highwater");auto fresh=restored.publish(Kind::catalog_completed,utc,0);check(fresh&&fresh->row.id==401&&fresh->attention,"restart no replay / new attention");
    std::cout<<"PASS: detector IDs, DNS exclusion, coalescing, attention rate, lifecycle, bounds and restart\n";
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
