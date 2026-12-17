// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "dashboard_model.hpp"
#include "workspace_model.hpp"
#include <cstdlib>
#include <iostream>
using namespace ks::dashboard;
static void check(bool ok){if(!ok)std::abort();}
int main(){
    using namespace ks::workspace;
    check(preset(Profile::dashboard)==Layout{});
    check(preset(Profile::investigation)==Layout{Profile::investigation,false,true,60});
    check(preset(Profile::wallboard)==Layout{Profile::wallboard,true,false,60});
    check(profile(-1)==Profile::dashboard&&profile(3)==Profile::dashboard);
    check(share(24)==60&&share(25)==25&&share(75)==75&&share(76)==60);
    Series series; Counters c;
    series.observe(1000,c);check(series.rows().empty());
    c.bytes={100,200,300};c.packets={1,2,3};c.alerts=2;
    series.observe(2000,c);check(series.rows().size()==1&&series.rows().back().delta.bytes[2]==300&&series.rows().back().delta.alerts==2);
    series.observe(2000,c);check(series.rows().size()==1);
    c.bytes[0]+=500;series.observe(6000,c);check(series.rows().size()==1); // gap, not zero or averaged spike
    c.bytes[0]+=100;series.observe(7500,c);check(series.rows().back().duration_ms==1500&&series.rows().back().delta.bytes[0]==100);
    c={};series.observe(8500,c);check(series.rows().size()==2); // counter regression
    series.observe(100,c);check(series.rows().empty());
    series.reset();check(series.end()==0);
    for(std::uint64_t i=0;i<5000;++i)series.observe(i*1000,c);
    check(series.rows().size()==Series::capacity&&series.rows().front().end_ms==1400000);
    const auto bins=event_minutes({0,60000,60001,240000,300000},5);
    check(bins==std::vector<unsigned>({2,0,0,1,1}));check(event_minutes({},15).size()==15);check(event_minutes({0},7).empty());
    PacketSample packets;
    for(unsigned i=0;i<36;++i)check(packets.add(17,28,480000+i*1000));
    check(packets.add(6,40,516000));check(packets.protocols==std::array<std::uint64_t,4>{1,36,0,0});
    check(packets.bytes==std::array<std::uint64_t,4>{40,1008,0,0});check(event_minutes(packets.times,5).back()==37);
    for(unsigned i=37;i<200;++i){check(packets.add(58,40,520000));}check(!packets.add(6,40,520001)&&packets.times.size()==200);
    RuleSample rules;check(rules.add("net.udp.ports",1000));check(rules.add("Many UDP destination ports",2000));check(rules.add("untrusted unknown title",{}));
    check(rules.total==3&&rules.ranked().front()==std::pair<unsigned,std::size_t>{2,static_cast<std::size_t>(ks::RuleId::udp_ports)}&&rules.times.size()==2);
    for(unsigned i=3;i<RuleSample::capacity;++i){check(rules.add("net.tcp.admin",{}));}check(!rules.add("net.tcp.admin",{}));
    std::cout<<"PASS: bounded rates, gap/reset semantics and exact event-minute totals\n";
}
