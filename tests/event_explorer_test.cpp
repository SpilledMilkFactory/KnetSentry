// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "event_explorer.hpp"
#include <iostream>
using namespace ks;
int main(){
    const auto check=[](bool value){if(!value){std::cerr<<"event explorer regression failed\n";std::exit(1);}};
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
    std::cout<<"PASS: cross-source keyset, exact filters, unknown time, VLAN and claim isolation\n";
}
