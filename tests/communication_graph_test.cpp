// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "communication_graph.hpp"
#include <cstdlib>
#include <iostream>
namespace {
using namespace ks;
using namespace ks::communication;
void check(bool ok){if(!ok){std::cerr<<"Communication graph regression failed\n";std::exit(1);}}
Event packet_event(std::string a,std::string b,unsigned vlan,std::string scope,std::string id,std::uint64_t at=1000){
    events::Network n{};n.a=*parse_address(a);n.b=*parse_address(b);n.vlan=vlan;n.protocol=17;n.ab=Count{1,28};
    return {{Source::saved_packet,std::move(scope),std::move(id)},{events::TimeBasis::capture,static_cast<std::int64_t>(at),{},{}},4,4001,0,0,0,n};
}
}
int main(){
    using namespace ks;using namespace ks::communication;
    const auto local=prefix("10.77.0.0/24");check(local&&contains(*local,*parse_address("10.77.0.20"))&&!contains(*local,*parse_address("192.0.2.1")));check(!prefix("10.77.0.0/33")&&!prefix("bad/24")&&!prefix("::/129"));check(contains(*prefix("::/0"),*parse_address("2001:db8::1")));check(!contains(*local,*parse_address("2001:db8::1")));
    std::vector<Event> rows{packet_event("10.77.0.20","192.0.2.1",0,"a","1"),packet_event("10.77.0.20","192.0.2.2",0,"a","2"),packet_event("192.0.2.1","10.77.0.20",0,"a","3"),packet_event("10.77.0.20","192.0.2.1",3,"a","4"),packet_event("10.77.0.20","192.0.2.1",0,"b","1"),packet_event("2001:db8::1","2001:db8::2",0,"a","5")};
    auto graph=build(rows,Source::saved_packet,local);check(graph.edges.size()==5&&graph.matched==6&&graph.edges.front().count.packets==2&&graph.edges.front().count.bytes==56&&graph.edges.front().evidence.size()==2&&!graph.edges.front().key.to.address);check(build(rows,Source::saved_packet).edges.size()==6);rows.push_back(rows.front());check(build(rows,Source::saved_packet).matched==6);rows.push_back(packet_event("10.77.0.20","192.0.2.1",0,"a","6",100000));check(build(rows,Source::saved_packet,{},60000).matched==1);
    FlowRecord flow{};flow.key={7,6,{*parse_address("2001:db8::1"),100u},{*parse_address("2001:db8::2"),200u}};flow.id=1;flow.first_ms=1;flow.last_ms=2000;flow.ab.count={3,120};flow.ba.count={2,80};auto event=events::flow(flow,"00000000-0000-4000-8000-000000000001");check(event.has_value());graph=build({*event},Source::flow);check(graph.edges.size()==2&&graph.edges.front().count.packets==3&&graph.edges.back().count.packets==2&&graph.edges.front().key.from.vlan==7);check(build({*event},Source::saved_packet).edges.empty());check(build({},Source::flow).edges.empty());
    assets::Observation claim{"C:fixture","10.77.0.20",{},"10.77.0.50","fixture:1",assets::Kind::flow,0,17,3,1000,2000,0,1};Event asset{{Source::scoped_asset,"store","1"},{events::TimeBasis::derived_session,2000,{},{}},0,0,0,0,0,events::ScopedAssetData{claim}};graph=build({asset},Source::scoped_asset);check(graph.edges.size()==2&&!graph.edges[0].known_counts&&graph.edges[0].key.from.scope=="C:fixture");claim.kind=assets::Kind::software;asset.payload=events::ScopedAssetData{claim};check(build({asset},Source::scoped_asset).edges.empty());
    rows.clear();for(unsigned i=1;i<=100;++i)rows.push_back(packet_event("10.77.0.20","192.0.2."+std::to_string(i),0,"a",std::to_string(i)));graph=build(rows,Source::saved_packet);check(graph.edges.size()==31&&graph.omitted_edges==69&&graph.omitted_nodes==69);check(build(rows,Source::saved_packet,local).edges.size()==1);check(plus(UINT64_MAX,1)==UINT64_MAX);
    std::cout<<"PASS: directions, counts, scope/VLAN/family, grouping, time, unknown counts, identity separation and bounds\n";
}
