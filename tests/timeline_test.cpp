// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "timeline.hpp"
#include <iostream>
#include <cstdlib>
using namespace ks;
namespace {
void check(bool ok,const char* why){if(!ok){std::cerr<<why<<'\n';std::exit(1);}}
events::Event packet(std::int64_t id,std::int64_t us,std::string scope="index"){
    IndexedPacket p{};p.id=id;p.ordinal=id;p.time_us=us;p.source=Address{0x0a4d0014u};p.destination=Address{0x0a4d0032u};p.protocol=17;p.segment="capture-fixture.pcap";return *events::packet(p,std::move(scope),false);
}
}
int main(){
    using events::Source;
    using timeline::Clock;
    std::vector<events::Event> rows{packet(1,2000123),packet(2,1000999),packet(3,1000123),packet(1,1000123,"other")};
    auto untimed=rows.front();untimed.origin.source=Source::flow;untimed.time.epoch_ms.reset();untimed.time.exact_us.reset();untimed.time.elapsed_ms=12;rows.push_back(untimed);
    check(timeline::ordered(rows,Clock::observation)==std::vector<std::size_t>({2,3,1,0}),"microsecond chronological tie order");
    check(timeline::ordered(rows,Clock::untimed)==std::vector<std::size_t>({4}),"unknown separate");
    check(timeline::conflicts(rows)==std::set<std::size_t>({0,1,2}),"clock reverse exact segment only");
    check(timeline::ordered(rows,Clock::observation,timeline::Range{1000,1000}).size()==3,"inclusive range");
    const auto range=timeline::extent(rows,Clock::observation);check(range&&range->first==1000&&range->last==2000,"extent");
    check(timeline::zoom(*range,true).first==1250&&timeline::pan(*range,true).last==3000,"zoom pan");
    const auto marks=timeline::markers(rows,timeline::ordered(rows,Clock::observation),Clock::observation,range);
    check(marks[0][0].size()==3&&marks[0][63].size()==1,"bounded grouped markers");
    events::FindingData f{};f.first_ref=1;f.last_ref=999;
    rows.push_back({{Source::saved_finding,"index","finding"},{events::TimeBasis::capture,2000,{},{}},0,0,0,0,0,f});
    auto links=timeline::related(rows,5);check(links.indices==std::vector<std::size_t>({0})&&links.unmatched==1,"missing packet; no cross-store substitution");
    const std::string session="00000000-0000-4000-8000-000000000001";
    f.constituent_a=1;f.constituent_b=2;
    rows.push_back({{Source::history,"history",session+":3:3"},{events::TimeBasis::derived_session,2000,{},{}},0,0,0,0,0,f});
    rows.push_back({{Source::history,"history",session+":1:1"},{events::TimeBasis::derived_session,1000,{},{}},0,0,0,0,0,events::FindingData{}});
    rows.push_back({{Source::incident,"history",session+":3:3:1"},{events::TimeBasis::operator_clock,4000,{},{}},0,0,0,0,0,events::IncidentData{session,3,3,1,IncidentState::open}});
    rows.push_back({{Source::incident,"history",session+":3:3:2"},{events::TimeBasis::operator_clock,3000,{},{}},0,0,0,0,0,events::IncidentData{session,3,3,2,IncidentState::investigating}});
    links=timeline::related(rows,6);check(links.indices==std::vector<std::size_t>({7,8,9})&&links.unmatched==1,"explicit constituent and decisions");
    check(timeline::related(rows,8).indices==std::vector<std::size_t>({6,9}),"incident parent and sibling");check(timeline::conflicts(rows).contains(8)&&timeline::conflicts(rows).contains(9),"incident reversal");
    logs::Stored log{};log.imported=8000;
    events::ImportedFindingData imported{};imported.import_ms=8000;
    rows.push_back({{Source::imported_log,"log-db","one"},{events::TimeBasis::source_claim,{}, {},{}},0,0,0,0,0,events::ImportedLogData{log}});
    rows.push_back({{Source::imported_finding,"log-db","one"},{events::TimeBasis::source_claim,{}, {},{}},0,0,0,0,0,imported});
    check(timeline::ordered(rows,Clock::receipt)==std::vector<std::size_t>({11,10}),"receipt only and deterministic tie");
    check(timeline::related(rows,11).indices==std::vector<std::size_t>({10}),"imported origin match");
    explorer::Filter filter;filter.vlan=4095;check(!explorer::valid(filter),"invalid filter");
    check(timeline::ordered({},Clock::observation).empty()&&!timeline::extent({},Clock::receipt),"empty");
    std::cout<<"PASS: timeline ordering, clock separation and reversals, range, grouped markers and exact sampled relations\n";
}
