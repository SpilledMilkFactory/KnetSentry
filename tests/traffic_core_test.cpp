// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "traffic_core.hpp"
#include "capture_queue.hpp"
#include "live_traffic_index.hpp"
#include "flow_tracker.hpp"
#include "passive_metadata.hpp"
#include "dns_findings.hpp"
#include "normalized_event.hpp"
#include <atomic>
#include <thread>
#include <array>
#include <cstdlib>
#include <iostream>
#include <source_location>

namespace {
void check(bool value, std::source_location loc = std::source_location::current()) { if (!value) { std::cerr << loc.file_name() << ":" << loc.line() << " assertion failed\n"; std::abort(); } }
ks::Ip ip(std::string_view text) { return *ks::parse_ipv4(text); }
std::array<std::uint8_t, 34> frame(ks::Ip source, ks::Ip destination) {
    std::array<std::uint8_t, 34> f{};
    f[12] = 8; f[14] = 0x45; f[16] = 0; f[17] = 60; f[23] = 6;
    for (unsigned i = 0; i < 4; ++i) {
        f[26 + i] = static_cast<std::uint8_t>(source >> (24 - 8*i));
        f[30 + i] = static_cast<std::uint8_t>(destination >> (24 - 8*i));
    }
    return f;
}
}
int main() {
    using namespace ks;
    // Lazy OCSF projection; no I/O, no implicit outcome or durable live identity.
    {
        using namespace ks::events;
        const std::string session_id="00000000-0000-4000-8000-000000000001";
        IndexedPacket sample;sample.id=7;sample.ordinal=9;sample.segment="capture-fixture.pcap";sample.time_us=1234567;sample.source=Address{ip("10.77.0.20")};sample.destination=Address{ip("10.77.0.66")};sample.protocol=17;sample.vlan=42;sample.source_port=49152;sample.destination_port=53;sample.ip_bytes=28;sample.captured_bytes=42;sample.wire_bytes=60;
        const auto saved=ks::events::packet(sample,"fixture/traffic.sqlite",false);check(saved&&saved->class_uid==4001u&&saved->category==4u&&saved->activity==0u&&saved->severity==0u&&saved->status==0u&&saved->exportable());
        check(saved->time.epoch_ms==1234&&saved->time.exact_us==1234567&&saved->time.basis==TimeBasis::capture);
        const auto encoded=json(*saved);check(encoded==json(*ks::events::packet(sample,"fixture/traffic.sqlite",false))&&encoded.find("\"ocsf_version\":\"1.4.0\"")!=std::string::npos&&encoded.find("\"observed_vlan\":42")!=std::string::npos);
        const auto live=ks::events::packet(sample,session_id,true);check(live&&!live->exportable()&&live->origin.source==Source::live_packet&&json(*live).find("capture-fixture.pcap")==std::string::npos);
        check(!ks::events::packet(sample,"",false));auto invalid=sample;invalid.vlan=4095;check(!ks::events::packet(invalid,"index",false));invalid=sample;invalid.source_port=65536;check(!ks::events::packet(invalid,"index",false));invalid=sample;invalid.time_us=-1;check(!ks::events::packet(invalid,"index",false));invalid=sample;invalid.segment=std::string(513,'x');check(!ks::events::packet(invalid,"index",false));invalid=sample;invalid.segment="\xc0\x80";check(!ks::events::packet(invalid,"index",false));
        sample.source=*parse_address("2001:db8::1");sample.destination=*parse_address("2001:db8::2");sample.source_port.reset();sample.destination_port.reset();sample.protocol=58;
        const auto ipv6_event=ks::events::packet(sample,"index",false);check(ipv6_event&&std::get<Network>(ipv6_event->payload).a_port==std::nullopt&&json(*ipv6_event).find("\"port\"")==std::string::npos);
        FlowRecord flow_row;flow_row.id=1;flow_row.key={42,6,{sample.source,443},{sample.destination,49152}};flow_row.first_ms=10;flow_row.last_ms=20;flow_row.ab.count={2,40};flow_row.ba.count={3,60};flow_row.ab.tcp_flags=2;
        const auto flow_event=ks::events::flow(flow_row,session_id);check(flow_event&&!flow_event->exportable()&&!flow_event->time.epoch_ms&&flow_event->time.elapsed_ms==20&&json(*flow_event).find("src_endpoint")==std::string::npos&&json(*flow_event).find("endpoint_a")!=std::string::npos);
        flow_row.first_ms=21;check(!ks::events::flow(flow_row,session_id));
        ApplicationObservation app;app.id=1;app.elapsed_ms=12;app.source=Address{ip("10.77.0.20")};app.destination=Address{ip("10.77.0.66")};app.vlan=42;app.transport=17;app.source_port=53;app.destination_port=49152;app.metadata.protocol="DNS/UDP";app.metadata.summary="private-name.example";app.metadata.dns=DnsMetadata{"private-name.example",123,1,3,true,{}};
        check(!application(app,session_id,false));const auto dns_event=application(app,session_id,true);check(dns_event&&dns_event->class_uid==4003u&&!dns_event->exportable()&&json(*dns_event).find("private-name")==std::string::npos&&std::get<Network>(dns_event->payload).dns_rcode==3u);
        app.metadata.dns.reset();app.metadata.protocol="TLS record hint";app.transport=6;app.source_port=443;const auto tls=application(app,session_id,true);check(tls&&tls->class_uid==4001u&&json(*tls).find("private-name")==std::string::npos);app.metadata.protocol="unsupported";check(!application(app,session_id,true));
        Finding finding_row;finding_row.kind=FindingKind::udp_peer_fanout;finding_row.source=app.source;finding_row.count=8;finding_row.port=53;finding_row.example_id=7;finding_row.first_us=1000;finding_row.last_us=2000;finding_row.vlan=42;
        const auto saved_finding=ks::events::finding(finding_row,"index","Many LAN destinations on one UDP port",17);check(saved_finding&&!saved_finding->exportable()&&saved_finding->class_uid==2004u&&!std::get<FindingData>(saved_finding->payload).destination);
        LiveAlert alert_row;alert_row.id=3;alert_row.rule=LiveRule::udp_ports;alert_row.count=12;alert_row.first={12,1000,app.source,app.destination,42,17,53,false};alert_row.last={19,2000,app.source,app.destination,42,17,53,false};
        const auto live_alert=ks::events::alert(alert_row,session_id,100000,false);check(live_alert&&!live_alert->exportable()&&live_alert->activity==1u&&live_alert->time.epoch_ms==102000&&live_alert->time.basis==TimeBasis::derived_session);
        check(ks::events::alert(alert_row,"00000000-0000-4000-8000-000000000002",100000,false)->origin.scope!=live_alert->origin.scope);alert_row.rule=LiveRule::dns_rcode;alert_row.first.application=alert_row.last.application=true;check(!ks::events::alert(alert_row,session_id,100000,false));check(ks::events::alert(alert_row,session_id,100000,true).has_value());
        HistoryRow history_row;history_row.key=3;history_row.session=session_id;history_row.alert_id=3;history_row.started_ms=100000;history_row.elapsed_ms=2000;history_row.version=2;history_row.rule=live_rule_title(LiveRule::udp_correlation);history_row.source="10.77.0.20";history_row.destination="10.77.0.66";history_row.vlan=42;history_row.transport=17;history_row.count=2;history_row.constituent_a=1;history_row.constituent_b=2;history_row.evidence="not copied";
        const auto history_event=history(history_row,"history.sqlite");check(history_event&&history_event->exportable()&&json(*history_event).find("not copied")==std::string::npos&&std::get<FindingData>(history_event->payload).constituent_b==2u);
        const auto lifecycle=incident(history_row,{2,104000,IncidentState::resolved},"history.sqlite");check(lifecycle&&lifecycle->class_uid==0u&&lifecycle->exportable()&&lifecycle->time.basis==TimeBasis::operator_clock&&json(*lifecycle).find("Resolved")!=std::string::npos);check(!incident(history_row,{3,104000,IncidentState::resolved},"history.sqlite"));history_row.rule=live_rule_title(LiveRule::dns_rcode);check(!history(history_row,"history.sqlite"));
        const auto asset_event=asset({app.source,"02:00:00:00:00:20","fixture","reported","vendor",900,true},"inventory-scope",1000);check(asset_event&&asset_event->exportable()&&asset_event->class_uid==0u&&asset_event->time.basis==TimeBasis::checkpoint&&std::get<AssetData>(asset_event->payload).last_response_ms==900);
        check(!asset({app.source,"invalid-mac","fixture","reported","vendor",{},false},"inventory-scope",1000));
        SoftwareRow software_row{1000,"observation-id","10.77.0.20","TCP inspection",22,"Open","SSH","openbsd","openssh","9.2p1","private banner"};
        const auto sw=software(software_row,"scoped-key");check(sw&&sw->class_uid==0u&&sw->exportable()&&json(*sw).find("private banner")==std::string::npos&&json(*sw).find("9.2p1")!=std::string::npos);
        software_row.product="quote\"\nline";const auto escaped=software(software_row,"scoped-key");check(escaped&&json(*escaped).find("quote\\\"\\u000aline")!=std::string::npos);software_row.product=std::string(257,'x');check(!software(software_row,"scoped-key"));
        const auto health=checkpoint(session_id,105000,{"stopped",20,{},false});check(health&&health->class_uid==0u&&health->exportable()&&json(*health).find("kernel_drops")==std::string::npos);check(!checkpoint(session_id,105000,{"invalid",{}, {},false}));
        std::cout << "OCSF 1.4.0 typed projection: source identity, timestamp bases, IPv6/VLAN, unknowns, consent, redaction and bounded JSON: PASS\n";
    }
    // Count and byte pressure independently; no external traffic or disk writes.
    CaptureQueue<unsigned> bounded(3, 10);
    check(bounded.push(1,4) && bounded.push(2,6));
    check(!bounded.push(3,1)); // byte saturation
    check(bounded.pop()==1u && bounded.push(4,1) && bounded.push(5,1));
    check(!bounded.push(6,1)); // item saturation
    check(bounded.pop()==2u && bounded.pop()==4u && bounded.pop()==5u && !bounded.pop());
    check(!bounded.push(7,11) && !bounded.push(8,0));
    const auto counts=bounded.counters();
    check(counts.items==0u && counts.bytes==0u && counts.peak_items==3u && counts.peak_bytes==10u);
    check(counts.admitted==4u && counts.removed==4u && counts.dropped==4u && counts.dropped_bytes==13u);
    CaptureQueue<unsigned> concurrent(32,128);
    std::atomic<bool> done=false;
    std::thread producer([&] {
        for (unsigned i=1;i<=5000u;++i) concurrent.push(i,4);
        done.store(true);
    });
    unsigned last=0; std::uint64_t received=0;
    for (;;) {
        if (const auto next=concurrent.pop()) { check(*next>last); last=*next; ++received; }
        else if (done.load()) { if (concurrent.counters().items==0u) break; }
        else std::this_thread::yield();
    }
    producer.join();
    const auto final=concurrent.counters();
    check(final.admitted+final.dropped==5000u && final.removed==received && final.admitted==received);
    check(final.items==0u && final.bytes==0u && final.peak_items<=32u && final.peak_bytes<=128u && final.dropped_bytes==final.dropped*4u);
    std::cout << "Bounded FIFO count/byte saturation, drop-newest, concurrent accounting and drain: PASS\n";
    const auto scope = *Scope::create(ip("192.168.1.2"), 24);
    const auto a = scope.local, b = ip("192.168.1.3"), remote = ip("203.0.113.7");
    const auto f = frame(a, b);
    const auto packet = ipv4_packet(f, 74, scope);
    check(packet && packet->source == a && packet->destination == b && packet->bytes == 60 && packet->protocol == 6);
    check(!ipv4_packet(f, 73, scope));
    for (std::size_t i = 0; i < f.size(); ++i) check(!ipv4_packet(std::span(f).first(i), 74, scope));
    auto bad = f; bad[14] = 0x44; check(!ipv4_packet(bad, 74, scope));
    bad = f; bad[14] = 0x4f; check(!ipv4_packet(bad, 74, scope));
    bad = f; bad[17] = 19; check(!ipv4_packet(bad, 74, scope));
    bad = f; bad[12] = 0x81; check(!ipv4_packet(bad, 74, scope));
    check(!ipv4_packet(frame(a, scope.broadcast), 74, scope));
    check(!ipv4_packet(frame(a, ip("224.0.0.1")), 74, scope));
    check(!ipv4_packet(frame(remote, ip("198.51.100.1")), 74, scope));
    check(capture_filter(scope) == "ip and net 192.168.1.0/24");
    auto forged = scope; forged.network = 0; check(capture_filter(forged).empty());
    Traffic t; t.reset(scope);
    check(t.observe(*packet, 0));
    check(t.observe({b, a, 40, 17}, 10));
    check(t.observe({a, remote, 100, 1}, 20));
    check(t.observe({remote, b, 200, 99}, 30));
    check(!t.observe({remote, scope.broadcast, 60, 6}, 40));
    check(t.local.packets == 2 && t.local.bytes == 100 && t.outbound.bytes == 100 && t.inbound.bytes == 200);
    check(t.bytes() == 400 && t.addresses().size() == 2 && t.links().size() == 1);
    check(t.links().begin()->second.count.bytes == 100 && t.links().begin()->second.last_ms == 10);
    check(t.addresses().at(a).sent.bytes == 160 && t.addresses().at(a).received.bytes == 40);
    check(t.addresses().at(b).received.bytes == 260 && t.addresses().at(b).sent.bytes == 40);
    for (const auto& count : t.protocols) check(count.packets == 1);
    t.expire_links(10010); check(t.links().size() == 1);
    t.expire_links(10011); check(t.links().empty() && t.bytes() == 400);
    t.reset(scope);
    for (Ip source = scope.network + 1; source < scope.network + 6; ++source)
        for (Ip dest = scope.network + 6; dest < scope.broadcast; ++dest)
            check(t.observe({source, dest, 20, 6}, 5));
    check(t.links().size() == Traffic::max_links && t.omitted_link_packets > 0);
    check(t.local.packets == t.links().size() + t.omitted_link_packets);
    t.expire_links(10006); check(t.links().empty());
    check(t.observe({a, b, 20, 6}, 10007) && t.links().size() == 1);
    t.reset(forged); check(!t.observe(*packet, 0) && t.addresses().empty() && t.bytes() == 0);
    // Mirrored gateway traffic need not involve the management workstation.
    t.reset(scope);
    const auto c = ip("192.168.1.4");
    for (const auto& observed : {frame(b, remote), frame(remote, c), frame(b, c)}) {
        const auto mirrored = ipv4_packet(observed, 74, scope);
        check(mirrored && t.observe(*mirrored, 0));
    }
    check(t.inbound.packets == 1 && t.outbound.packets == 1 && t.local.packets == 1);
    check(t.non_host_packets == 3 && t.non_host_inbound == 1 && t.non_host_outbound == 1);
    check(t.addresses().size() == 2 && !t.addresses().contains(a) && !t.addresses().contains(remote));
    check(!ipv4_packet(frame(remote, ip("198.51.100.1")),74,scope));
    check(t.observe({a,remote,20,6},1) && t.non_host_packets==3);
    t.reset(scope); check(t.non_host_packets==0 && t.non_host_inbound==0 && t.non_host_outbound==0);
    // Exercise every legal compressed-word layout, including both edges of
    // the 16-byte output and the full uncompressed form.
    for (std::size_t left_count=0;left_count<8;++left_count) {
        for (std::size_t right_count=0;right_count<8-left_count;++right_count) {
            std::string literal;
            Ip6 expected{};
            for (std::size_t i=0;i<left_count;++i) {
                if (i) literal+=':';
                literal+="abcd";
                expected[2*i]=0xab; expected[2*i+1]=0xcd;
            }
            literal+="::";
            for (std::size_t i=0;i<right_count;++i) {
                if (i) literal+=':';
                literal+="1234";
                const auto offset=16-2*(right_count-i);
                expected[offset]=0x12; expected[offset+1]=0x34;
            }
            check(parse_ipv6(literal)==expected);
            check(parse_ipv6(ipv6(expected))==expected);
        }
    }
    const Ip6 full{0x20,0x01,0x0d,0xb8,0x12,0x34,0x56,0x78,
                   0x9a,0xbc,0xde,0xf0,0x00,0x01,0xff,0xff};
    check(parse_ipv6("2001:db8:1234:5678:9abc:def0:1:ffff")==full);
    check(parse_scopes6("2001:db8:1234:5678:9abc:def0:1:ffff/128") ==
          std::vector<Scope6>{{full,128}});
    check(parse_scopes6("2001::1:2:3:4:5:6/64").has_value());
    check(parse_scopes6("2001:1:2:3:4:5:6::/64").has_value());
    for (const auto* malformed : {"1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7",
          "1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7:8", "1:2:3:4::5:6:7:8",
          "1:2:3:4:5:6:7:", ":1:2:3:4:5:6:7", "1::2::3"}) {
        check(!parse_ipv6(malformed));
        check(!parse_scopes6(std::string(malformed)+"/64"));
    }
    check(!parse_scopes6("2001:db8:1:2:3:4:5:6::/64"));
    check(!parse_monitor_prefixes("30@fd30:1:2:3:4:5:6:7::/128"));
    std::cout << "IPv6 fixed-output bounds, all 36 compressed layouts and excess-word refusal: PASS\n";
    const auto v6=[](std::string_view value){return *parse_ipv6(value);};
    const Scope6 subnet{v6("fd77::2"),64};
    const auto peer=v6("fd77::3"), outside=v6("2001:db8::1");
    check(parse_ipv6("FD77:0:0:0:0:0:0:3")==peer && ipv6(peer)=="fd77:0000:0000:0000:0000:0000:0000:0003");
    check(!parse_ipv6("fd77:::3") && !parse_ipv6("fd77::3::4") && !parse_ipv6("fd77::3%eth0") && !parse_ipv6("fd77::10000"));
    check(parse_scopes6("fd77::2/64").value().front()==subnet && !parse_scopes6("fd77::2/0") && !parse_scopes6("fd77::2/64;"));
    check(subnet.contains(peer) && !subnet.contains(outside) && !subnet.contains(v6("fe80::1")));
    check(capture_filter(scope,{subnet}).find("ip6 and net fd77:0000:0000:0000:0000:0000:0000:0000/64")!=std::string::npos);
    check(capture_filter(scope,{{v6("::1"),64}}).empty());
    std::array<std::uint8_t,82> six{};
    six[12]=0x86; six[13]=0xdd; six[14]=0x60; six[19]=28; six[20]=6;
    std::copy(peer.begin(),peer.end(),six.begin()+22); std::copy(outside.begin(),outside.end(),six.begin()+38);
    six[54]=0xc0; six[55]=1; six[56]=1; six[57]=0xbb;
    six[66]=0x50; six[67]=0x12;
    const auto m6=ethernet_ipv6(six,six.size()); check(m6 && m6->packet.bytes==68 && m6->destination_port==443u && m6->tcp_flags==0x12u);
    const auto short6=ethernet_ipv6(std::span(six).first(58),six.size()); check(short6 && short6->destination_port==443u && !short6->tcp_flags);
    for (std::size_t i=0;i<54;++i) check(!ethernet_ipv6(std::span(six).first(i),six.size()));
    check(!ethernet_ipv6(six,six.size()-1));
    t.reset(scope,{subnet}); check(t.observe6(m6->packet) && t.ipv6_total.packets==1 && t.outbound.packets==1 && t.non_host_outbound==1);
    auto back=m6->packet; std::swap(back.source,back.destination); back.protocol=58;
    check(t.observe6(back) && t.inbound.packets==1 && t.protocols[2].packets==1 && t.non_host_inbound==1);
    back.destination=v6("fd88::1"); check(!t.observe6(back)); back.destination=v6("ff02::1"); check(!t.observe6(back));
    check(t.addresses().empty() && t.links().empty()); // IPv4 map not polluted
    t.reset(scope); check(!t.observe6(m6->packet) && t.ipv6_total.packets==0);
    // Hop-by-hop followed by TCP, then noninitial Fragment and opaque ESP.
    six[20]=0; six[54]=6; six[55]=0; six[62]=0xc0; six[63]=1; six[64]=0; six[65]=23;
    auto ext=ethernet_ipv6(six,six.size()); check(ext && ext->destination_port==23u);
    check(!ethernet_ipv6(std::span(six).first(60),six.size()));
    six[55]=255; check(!ethernet_ipv6(six,six.size())); six[55]=0;
    six[20]=44; six[54]=6; six[55]=0; six[56]=0; six[57]=8;
    ext=ethernet_ipv6(six,six.size()); check(ext && !ext->source_port && !ext->destination_port);
    six[57]=0; ext=ethernet_ipv6(six,six.size()); check(ext && ext->destination_port==23u);
    six[20]=50; ext=ethernet_ipv6(six,six.size()); check(ext && !ext->destination_port);
    six[19]=0; check(!ethernet_ipv6(six,six.size()));
    const auto extra=parse_monitor_prefixes("0@10.20.0.0/16;30@10.30.0.0/24;30@fd30::/64;31@10.30.0.0/24");
    check(extra && extra->size()==4 && parse_monitor_prefixes(monitor_prefixes_text(*extra))==extra);
    for (const auto* malformed : {"30@10.30.0.1/24","4095@10.30.0.0/24","30@0.0.0.0/0","30@198.51.100.0/24","30@172.0.0.0/8","30@192.0.0.0/8","30@fe80::/64","30@fd30::1/64","30@10.30.0.0/24;","30@10.30.0.0/24;30@10.30.0.0/24","30@10.30.0.0/24 or ip"}) check(!parse_monitor_prefixes(malformed));
    const auto tag=[](const auto& input,unsigned vid){
        std::vector<std::uint8_t> tagged(input.begin(),input.begin()+12);
        tagged.insert(tagged.end(),{0x81,0,static_cast<std::uint8_t>(vid>>8),static_cast<std::uint8_t>(vid)});
        tagged.insert(tagged.end(),input.begin()+12,input.end()); return tagged;
    };
    auto tagged=tag(frame(ip("10.30.0.3"),remote),30);
    const auto m=ethernet_ipv4(tagged,78); check(m && m->packet.vlan==30u);
    t.reset(scope,{subnet}); check(!t.observe(m->packet,0));
    t.reset(scope,{subnet},*extra); check(t.observe(m->packet,0));
    check(t.observe({ip("10.20.1.3"),remote,40,6},0));
    check(!t.observe({ip("10.30.0.3"),remote,40,6,32},0));
    check(!t.observe({ip("10.30.0.3"),remote,40,6},0));
    check(!t.observe({ip("10.30.0.255"),remote,40,6,30},0));
    check(!t.observe({b,remote,40,6,30},0));
    check(t.observe({ip("10.30.0.3"),ip("10.30.0.4"),40,6,31},0));
    check(t.tagged_total.packets==2 && t.outbound.packets==2 && t.local.packets==1 && t.addresses().empty() && t.links().empty());
    for (std::size_t i=0;i<38;++i) check(!ethernet_ipv4(std::span(tagged).first(i),78));
    auto nested=tag(tagged,30); check(!ethernet_ipv4(nested,82));
    check(!ethernet_ipv4(tag(frame(b,remote),0),78) && !ethernet_ipv4(tag(frame(b,remote),4095),78));
    six[19]=28; six[20]=6;
    const auto tagged_peer=v6("fd30::3"); std::copy(tagged_peer.begin(),tagged_peer.end(),six.begin()+22);
    const auto tagged6=tag(six,30); const auto mv6=ethernet_ipv6(tagged6,tagged6.size());
    check(mv6 && mv6->packet.vlan==30u && t.observe6(mv6->packet));
    auto wrong6=mv6->packet; wrong6.vlan=31; check(!t.observe6(wrong6));
    check(t.tagged_total.packets==3 && t.ipv6_total.packets==1);
    check(capture_filter(scope,{subnet},*extra).find("vlan and (")!=std::string::npos);
    std::cout << "Explicit VLAN/prefix approval, dual-stack tags, wrong scope and map isolation: PASS\n";
    // No payload or raw-recording dependency. Admission follows the existing
    // scope gate, while live filtering and memory limits are independent.
    LiveTrafficIndex live;
    live.begin_session(); live.observe(*m,38u,78u,100,1);
    check(!live.enabled() && live.snapshot()->rows.empty());
    live.set_enabled(true);
    live.observe(*m,38u,78u,100,1);
    live.observe(*mv6,static_cast<unsigned>(tagged6.size()),static_cast<unsigned>(tagged6.size()),100,2);
    auto page=live.snapshot(); check(page && page->active && page->received==2u && page->rows.size()==2u);
    check(page->rows.front().source==Address(tagged_peer) && page->rows.front().vlan==30u && page->rows.front().segment.empty());
    check(page->rows.back().time_us==100000001 && page->rows.back().captured_bytes==38u && page->rows.back().wire_bytes==78u);
    check(!live.snapshot({},page->revision));
    PacketQuery filter; filter.address=Address(tagged_peer); filter.vlan=30u; filter.protocol=6u; filter.port=mv6->destination_port;
    check(live.snapshot(filter)->rows.size()==1u); filter.vlan=31u; check(live.snapshot(filter)->rows.empty());
    filter={}; filter.cutoff_us=100000002; check(live.snapshot(filter)->rows.size()==1u);
    live.observe(*m,38u,78u,100,1000000); check(live.snapshot()->invalid==1u);
    for (std::size_t i=0;i<LiveTrafficIndex::capacity;++i) live.observe(*m,38u,78u,101,0);
    page=live.snapshot(); check(page->retained==LiveTrafficIndex::capacity && page->evicted==2u && page->rows.size()==LiveTrafficIndex::page_size);
    check(page->rows.front().id>page->rows.back().id && page->received==LiveTrafficIndex::capacity+2u);
    live.end_session(); check(!live.snapshot()->active && live.snapshot()->retained==LiveTrafficIndex::capacity);
    live.observe(*m,38u,78u,101,0); check(live.snapshot()->received==LiveTrafficIndex::capacity+2u);
    live.begin_session(); check(live.snapshot()->active && live.snapshot()->rows.empty());
    std::atomic_bool live_done{false};
    std::thread live_producer([&]{for (unsigned i=0;i<5000u;++i) live.observe(*m,38u,78u,102,i); live_done.store(true);});
    do { const auto state=live.snapshot(); check(state->retained<=LiveTrafficIndex::capacity && state->rows.size()<=LiveTrafficIndex::page_size && state->received==state->retained+state->evicted); } while (!live_done.load());
    live_producer.join(); check(live.snapshot()->received==5000u);
    live.set_enabled(false); live.observe(*m,38u,78u,102,0); check(live.snapshot()->retained==0u);
    live.set_enabled(true); check(live.snapshot()->rows.empty()); live.end_session();
    std::cout << "Opt-in bounded live metadata, dual-stack/VLAN filters, revision, eviction, concurrency and session isolation: PASS\n";

    auto base=frame(ip("192.168.1.2"),ip("192.168.1.3"));
    std::vector<std::uint8_t> tcp(base.begin(),base.end()); tcp.resize(74);
    tcp[34]=0x12; tcp[35]=0x34; tcp[36]=1; tcp[37]=187;
    tcp[46]=0x50; tcp[47]=0x02;
    auto first=ethernet_ipv4(tcp,tcp.size()); check(first && first->tcp_flags==2u);
    auto truncated=ethernet_ipv4(std::span(tcp).first(38),tcp.size()); check(truncated && !truncated->tcp_flags && truncated->source_port);
    tcp[46]=0x40; check(!ethernet_ipv4(tcp,tcp.size())->tcp_flags); tcp[46]=0x50;
    tcp[21]=1; check(!ethernet_ipv4(tcp,tcp.size())->source_port && !ethernet_ipv4(tcp,tcp.size())->tcp_flags); tcp[21]=0;
    FlowTracker flows;
    flows.observe(*first,0); check(flows.counters().observed==0u);
    flows.begin_session(); flows.observe(*first,10);
    auto reverse=*first; std::swap(reverse.packet.source,reverse.packet.destination); std::swap(reverse.source_port,reverse.destination_port); reverse.tcp_flags=0x12u;
    flows.observe(reverse,20); auto fs=flows.snapshot();
    check(fs->rows.size()==1u && fs->rows[0].ab.count.packets==1u && fs->rows[0].ba.count.packets==1u);
    check(fs->rows[0].ab.count.bytes==60u && fs->rows[0].ba.tcp_flags==0x12u && fs->rows[0].ab.tcp_flags==2u);
    check(fs->rows[0].first_ms==10u && fs->rows[0].last_ms==20u && !flows.snapshot(fs->counters.revision));
    auto other=*first; other.packet.vlan=30u; flows.observe(other,21); other.packet.vlan=40u; flows.observe(other,22);
    flows.observe(*mv6,23); auto noports=*first; noports.source_port.reset(); flows.observe(noports,24);
    check(flows.counters().retained==4u && flows.counters().observed==5u && flows.counters().unclassified==1u);
    flows.expire(60020); check(flows.counters().expired==1u && flows.counters().retained==3u);
    flows.observe(*first,60020); check(flows.snapshot()->rows.front().id==5u);
    flows.end_session(); flows.expire(999999); flows.observe(*first,999999); check(!flows.counters().active && flows.counters().retained==4u);
    flows.begin_session(); check(flows.counters().created==0u && flows.snapshot()->rows.empty());
    for (unsigned i=0;i<FlowTracker::capacity;++i) { other=*first; other.source_port=i; flows.observe(other,i); }
    other=*first; other.source_port=0u; flows.observe(other,4096);
    other.source_port=5000u; flows.observe(other,4097);
    fs=flows.snapshot(); check(fs->counters.retained==FlowTracker::capacity && fs->counters.evicted==1u && fs->counters.peak==FlowTracker::capacity && fs->rows.size()==FlowTracker::page_size);
    other.source_port=1u; flows.observe(other,4098); check(flows.counters().evicted==2u);
    flows.begin_session();
    std::atomic_bool flow_done{false};
    std::thread flow_producer([&]{for (unsigned i=0;i<5000u;++i) { auto item=*first; item.source_port=i; flows.observe(item,i); } flow_done.store(true);});
    do {
        const auto snapshot = flows.snapshot();
        const auto& flow_counts = snapshot->counters;
        check(flow_counts.retained <= FlowTracker::capacity &&
              flow_counts.created == flow_counts.retained + flow_counts.expired + flow_counts.evicted &&
              snapshot->rows.size() <= FlowTracker::page_size);
    } while (!flow_done.load());
    flow_producer.join(); check(flows.counters().observed==5000u && flows.counters().evicted==904u);
    std::cout << "Stateful bidirectional flow tuples, TCP flag bounds, VLAN/IPv6 isolation, idle expiry, LRU and concurrent snapshots: PASS\n";

    // Passive application metadata: synthetic messages, no external resolver.
    const std::vector<std::uint8_t> dns_query{0x12,0x34,1,0,0,1,0,0,0,0,0,0,1,'a',4,'t','e','s','t',0,0,1,0,1};
    const auto query_metadata=parse_application(17u,53000u,53u,dns_query);
    check(query_metadata && query_metadata->dns && query_metadata->dns->question=="a.test" && !query_metadata->dns->response && query_metadata->dns->transaction==0x1234u);
    auto dns_response=dns_query; dns_response[2]=0x81; dns_response[3]=0x80; dns_response[7]=1;
    const std::vector<std::uint8_t> answer_bytes{0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,192,0,2,8};
    dns_response.insert(dns_response.end(),answer_bytes.begin(),answer_bytes.end());
    const auto response_metadata=parse_application(17u,53u,53000u,dns_response);
    check(response_metadata && response_metadata->dns && response_metadata->dns->response && response_metadata->dns->first_address && response_metadata->dns->first_address->address==Address{ip("192.0.2.8")} && response_metadata->dns->first_address->ttl==60u);
    auto dns_six=dns_response; dns_six[dns_query.size()+3]=28; dns_six[dns_query.size()+11]=16; dns_six.resize(dns_query.size()+12u); dns_six.insert(dns_six.end(),{0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,8});
    const auto six_answer=parse_application(17u,53u,53000u,dns_six);
    check(six_answer && six_answer->dns && six_answer->dns->first_address && six_answer->dns->first_address->address==*parse_address("2001:db8::8"));
    for (std::size_t n=0;n<dns_response.size();++n) check(!parse_application(17u,53u,53000u,std::span(dns_response).first(n)));
    auto bad_dns=dns_response; bad_dns[dns_query.size()+1]=static_cast<std::uint8_t>(dns_query.size()); check(!parse_application(17u,53u,53000u,bad_dns)); // self pointer
    bad_dns=dns_response; bad_dns[dns_query.size()+1]=13; check(!parse_application(17u,53u,53000u,bad_dns)); // not a label boundary
    bad_dns=dns_response; bad_dns[2]=static_cast<std::uint8_t>(bad_dns[2]|2u); check(!parse_application(17u,53u,53000u,bad_dns)); // TC flag
    bad_dns=dns_query; bad_dns[13]=0x1b; check(!parse_application(17u,53000u,53u,bad_dns)); // unsafe text
    bad_dns=dns_response; bad_dns[7]=33; check(!parse_application(17u,53u,53000u,bad_dns)); // record budget
    bad_dns=dns_response; bad_dns.push_back(0); check(!parse_application(17u,53u,53000u,bad_dns));
    check(!parse_application(17u,53000u,5353u,dns_query));
    std::vector<std::uint8_t> framed_dns{0,static_cast<std::uint8_t>(dns_query.size())}; framed_dns.insert(framed_dns.end(),dns_query.begin(),dns_query.end());
    check(parse_application(6u,53000u,53u,framed_dns)->protocol=="DNS/TCP segment hint"); framed_dns.push_back(0); check(!parse_application(6u,53000u,53u,framed_dns));
    const auto as_bytes=[](std::string_view value){return std::span(reinterpret_cast<const std::uint8_t*>(value.data()),value.size());};
    const auto http_hint=parse_application(6u,53000u,80u,as_bytes("GET /private?secret=123 HTTP/1.1\r\nAuthorization: secret\r\n"));
    check(http_hint && http_hint->summary=="GET HTTP/1.1" && !http_hint->dns);
    const auto http_reply=parse_application(6u,80u,53000u,as_bytes("HTTP/1.1 200 private reason\r\n")); check(http_reply && http_reply->summary=="HTTP/1.1 status 200");
    check(!parse_application(6u,53000u,80u,as_bytes("GET / HTTP/1.1")) && !parse_application(6u,53000u,80u,as_bytes("GET / bad HTTP/1.1\r\n")));
    const std::array<std::uint8_t,8> tls_record{23,3,3,0,3,0x11,0x22,0x33};
    const auto tls_hint=parse_application(6u,443u,53000u,tls_record); check(tls_hint && tls_hint->protocol=="TLS record hint" && tls_hint->summary.find("contents unknown")!=std::string::npos);
    check(!parse_application(6u,443u,53000u,std::span(tls_record).first(7)) && !parse_application(17u,443u,53000u,tls_record));
    const auto make_udp=[&](bool use_ipv6,bool use_tag) {
        const std::size_t link=use_tag?18u:14u, ip_header=use_ipv6?40u:20u, udp_length=8u+dns_query.size();
        std::vector<std::uint8_t> bytes(link+ip_header+udp_length,0);
        if (use_tag) { bytes[12]=0x81; bytes[15]=30; }
        bytes[link-2]=static_cast<std::uint8_t>(use_ipv6?0x86:0x08); bytes[link-1]=static_cast<std::uint8_t>(use_ipv6?0xdd:0);
        bytes[link]=static_cast<std::uint8_t>(use_ipv6?0x60:0x45);
        if (use_ipv6) { bytes[link+5]=static_cast<std::uint8_t>(udp_length); bytes[link+6]=17; bytes[link+8]=0xfd; bytes[link+23]=3; bytes[link+24]=0xfd; bytes[link+39]=1; }
        else { bytes[link+3]=static_cast<std::uint8_t>(ip_header+udp_length); bytes[link+9]=17; bytes[link+12]=10; bytes[link+15]=3; bytes[link+16]=10; bytes[link+19]=1; }
        const auto udp=link+ip_header; bytes[udp]=0xcf; bytes[udp+1]=8; bytes[udp+3]=53; bytes[udp+5]=static_cast<std::uint8_t>(udp_length);
        std::copy(dns_query.begin(),dns_query.end(),bytes.begin()+static_cast<std::ptrdiff_t>(udp+8u)); return bytes;
    };
    auto udp4=make_udp(false,false); auto udp6=make_udp(true,true);
    std::optional<TransportSlice> slice4,slice6;
    const auto parsed4=ethernet_ipv4(udp4,udp4.size(),&slice4); const auto parsed6=ethernet_ipv6(udp6,udp6.size(),&slice6);
    check(parsed4 && slice4 && slice4->offset==42u && slice4->length==dns_query.size());
    check(parsed6 && slice6 && slice6->offset==66u && parsed6->packet.vlan==30u);
    std::optional<TransportSlice> incomplete_slice;
    check(ethernet_ipv4(std::span(udp4).first(udp4.size()-1u),udp4.size(),&incomplete_slice) && !incomplete_slice);
    auto fragmented4=udp4; fragmented4[20]=0x20; check(ethernet_ipv4(fragmented4,fragmented4.size(),&incomplete_slice) && !incomplete_slice);
    auto malformed_udp=udp4; malformed_udp[39]--; check(ethernet_ipv4(malformed_udp,malformed_udp.size(),&incomplete_slice) && !incomplete_slice);
    auto fragmented6=udp6; fragmented6.insert(fragmented6.begin()+58,{17,0,0,1,0,0,0,1}); fragmented6[24]=44; fragmented6[23]=static_cast<std::uint8_t>(fragmented6[23]+8u); check(ethernet_ipv6(fragmented6,fragmented6.size(),&incomplete_slice) && !incomplete_slice);
    // IPv4 TCP data offset and IPv6 extension transport offsets must bound extraction.
    auto tcp_frame=udp4; tcp_frame.resize(14u+20u+24u+dns_query.size()); tcp_frame[23]=6;
    tcp_frame[17]=static_cast<std::uint8_t>(20u+24u+dns_query.size()); tcp_frame[46]=0x60;
    std::copy(dns_query.begin(),dns_query.end(),tcp_frame.begin()+58);
    check(ethernet_ipv4(tcp_frame,tcp_frame.size(),&incomplete_slice) && incomplete_slice && incomplete_slice->offset==58u && incomplete_slice->length==dns_query.size());
    tcp_frame[46]=0x40; check(ethernet_ipv4(tcp_frame,tcp_frame.size(),&incomplete_slice) && !incomplete_slice);
    auto extension6=udp6; extension6.insert(extension6.begin()+58,{17,0,0,0,0,0,0,0}); extension6[24]=60; extension6[23]=static_cast<std::uint8_t>(extension6[23]+8u);
    check(ethernet_ipv6(extension6,extension6.size(),&incomplete_slice) && incomplete_slice && incomplete_slice->offset==74u);
    // A valid DNS-shaped Ethernet pad is outside declared IP/UDP length.
    auto padded=udp4; padded[17]=28; padded[39]=8; check(ethernet_ipv4(padded,padded.size(),&incomplete_slice) && incomplete_slice && incomplete_slice->length==0u);
    PassiveMetadata application; application.begin_session(); application.observe(*parsed4,udp4,slice4,1); check(application.counters().candidates==0u);
    application.set_enabled(true); application.observe(*parsed4,udp4,slice4,2); application.observe(*parsed6,udp6,slice6,3); application.observe(*parsed4,udp4,{},4);
    auto app_snapshot=application.snapshot(); check(app_snapshot && app_snapshot->rows.size()==2u && app_snapshot->rows.front().vlan==30u && app_snapshot->rows.back().vlan==0u && app_snapshot->counters.unavailable==1u);
    check(!application.snapshot(app_snapshot->counters.revision));
    for (std::size_t i=0;i<PassiveMetadata::capacity;++i) application.observe(*parsed4,udp4,slice4,5+i);
    check(application.counters().evicted==2u && application.counters().retained==PassiveMetadata::capacity && application.snapshot()->rows.size()==PassiveMetadata::page_size);
    application.end_session(); application.observe(*parsed4,udp4,slice4,9999); check(!application.counters().active && application.counters().observed==PassiveMetadata::capacity+2u);
    application.set_enabled(false); const auto app_counts=application.counters(); check(app_counts.retained==0u && app_counts.observed==app_counts.cleared+app_counts.evicted && app_counts.candidates==app_counts.observed+app_counts.unavailable);
    application.set_enabled(true); application.begin_session(); check(application.counters().observed==0u && application.snapshot()->rows.empty());
    const auto prior_consent=application.consent_generation(); application.set_enabled(false); application.set_enabled(true);
    application.observe(*parsed4,udp4,slice4,0,prior_consent); check(application.counters().candidates==0u);
    std::atomic<bool> app_done{false}; std::thread app_producer([&]{for (unsigned i=0;i<2000u;++i) application.observe(*parsed4,udp4,slice4,i); app_done.store(true);});
    do { const auto app_view=application.snapshot(); const auto& app_stats=app_view->counters; check(app_stats.observed==app_stats.retained+app_stats.evicted+app_stats.cleared && app_stats.candidates==app_stats.observed+app_stats.unavailable && app_view->rows.size()<=PassiveMetadata::page_size); } while (!app_done.load());
    app_producer.join(); check(application.counters().observed==2000u);
    // Actual parsed DNS response metadata, with case-folded question diversity.
    ApplicationSnapshot review_sample; review_sample.counters.enabled=true;
    const auto review_row=[&](unsigned idx,unsigned code,unsigned review_vlan,unsigned transport,std::uint64_t when,
                              Address responder,Address recipient,bool response=true,bool upper=false) {
        auto query=dns_query; query[2]=response?0x81:0x01; query[3]=static_cast<std::uint8_t>(code);
        // The fixture begins with a one-byte label; replace only that label.
        query[13]=static_cast<std::uint8_t>((upper?'A':'a')+idx);
        if (transport==6u) { const auto length=query.size(); query.insert(query.begin(),{static_cast<std::uint8_t>(length>>8),static_cast<std::uint8_t>(length)}); }
        const auto decoded=parse_application(transport,53,53000,query); check(decoded.has_value());
        review_sample.rows.push_back({review_sample.rows.size()+1u,when,responder,recipient,review_vlan,transport,53,53000,*decoded});
    };
    const Address server{ip("192.168.1.1")}, client{ip("192.168.1.2")};
    const Address server6{*parse_ipv6("fd30::1")}, client6{*parse_ipv6("fd30::2")};
    for (unsigned i=0;i<7u;++i) review_row(i,3,30,17,1000,server,client);
    review_row(0,3,30,17,1001,server,client,true,true); // case duplicate
    review_row(7,3,31,17,1000,server,client); // VLAN separation
    review_row(7,3,30,6,1000,server,client); // transport separation
    review_row(7,3,30,17,60000,server,client); // minute separation
    review_row(7,3,30,17,1000,server,Address{ip("192.168.1.3")});
    check(review_dns(review_sample).findings.empty());
    review_row(7,3,30,17,1002,server,client);
    for (unsigned i=0;i<5u;++i) review_row(i,2,30,6,2000,server6,client6);
    for (unsigned i=0;i<4u;++i) review_row(i,5,30,17,3000,server6,client6);
    review_row(4,0,30,17,3000,server6,client6,false);
    auto review_report=review_dns(review_sample);
    check(review_report.total==2u && review_report.findings.size()==2u);
    check(review_report.findings[0].base_rcode==2u && review_report.findings[0].distinct_names==5u && review_report.findings[0].transport==6u);
    check(review_report.findings[1].base_rcode==3u && review_report.findings[1].distinct_names==8u && review_report.findings[1].vlan==30u && review_report.findings[1].last_ms==1002u);
    review_row(4,5,30,17,3000,server6,client6);
    check(review_dns(review_sample).total==3u);
    review_sample.rows.back().source_port=53000; check(review_dns(review_sample).total==2u);
    review_sample.counters.enabled=false; check(review_dns(review_sample).examined==0u && review_dns(review_sample).findings.empty());
    review_sample.counters.enabled=true; review_sample.rows.resize(PassiveMetadata::page_size+1u,review_sample.rows.front());
    check(review_dns(review_sample).examined==PassiveMetadata::page_size);
    review_sample.rows.clear();
    for (unsigned group=0;group<40u;++group)
        for (unsigned name_index=0;name_index<5u;++name_index)
            review_row(name_index,5,group,17,1000,server,client);
    review_report=review_dns(review_sample);
    check(review_report.examined==200u && review_report.total==40u && review_report.findings.size()==dns_findings_display_limit);
    // Continuous detection uses accepted ordinals, bounded groups and independent
    // session-local evidence. No SQLite, sockets or raw recording involved.
    ContinuousDetection detector;
    const auto detection_scope=*Scope::create(ip("10.77.0.1"),24);
    const auto detection_extra=*parse_monitor_prefixes("30@10.77.0.0/24;30@fd77::/64");
    detector.begin_session(detection_scope,{},detection_extra);
    const auto sender=ip("10.77.0.20"), target=ip("10.77.0.50");
    const auto submit=[&](Ip src,Ip dst,unsigned port_num,unsigned proto,unsigned vlan_id,std::uint64_t when) {
        detector.observe(PacketMetadata{Packet{src,dst,40,static_cast<std::uint8_t>(proto),vlan_id},49152u,port_num,{}},when);
    };
    for (unsigned idx=0;idx<11u;++idx) submit(sender,target,22000u+idx,17u,0u,1000);
    submit(sender,target,22000,17,0,1000); // duplicate
    submit(sender,target,22011,6,0,1000); // transport isolation
    submit(sender,target,22011,17,30,1000); // VLAN isolation
    submit(sender,target,22011,17,31,1000); // unauthorized
    check(detector.snapshot().rows.empty());
    submit(sender,target,22011,17,0,1000);
    check(detector.snapshot().rows.size()==1u && detector.snapshot().rows.front().rule==LiveRule::udp_ports);
    for (unsigned idx=0;idx<7u;++idx) submit(sender,ip("10.77.0.60")+idx,22000,17,0,2000);
    auto detection_view=detector.snapshot();
    check(detection_view.rows.size()==3u && detection_view.rows.front().rule==LiveRule::udp_correlation);
    const auto correlation=detection_view.rows.front();
    check(correlation.constituent_a!=correlation.constituent_b && correlation.first.observation!=correlation.last.observation && correlation.count==2u);
    for (unsigned idx=0;idx<20u;++idx) submit(sender,target,22000,17,0,2000);
    check(detector.counters().emitted==3u);
    // Same source, different fixed five-minute bucket: no stale constituent.
    for (unsigned idx=0;idx<8u;++idx) submit(sender,ip("10.77.0.60")+idx,22000,17,0,300000);
    check(detector.counters().emitted==4u && detector.snapshot().rows.front().rule==LiveRule::udp_peers);
    for (unsigned idx=0;idx<12u;++idx) submit(sender,target,23000u+idx,6,0,300001);
    check(detector.counters().emitted==5u && detector.snapshot().rows.front().rule==LiveRule::tcp_ports);
    for (unsigned idx=0;idx<8u;++idx) submit(sender,ip("10.77.0.60")+idx,23000,6,0,300002);
    check(detector.counters().emitted==7u && detector.snapshot().rows.front().rule==LiveRule::tcp_correlation);
    // Destination scope and self exclusion. Inbound admin includes monitor.
    for (unsigned idx=0;idx<12u;++idx) submit(detection_scope.local,target,24000u+idx,17,0,300003);
    check(detector.counters().emitted==7u);
    submit(ip("192.0.2.10"),detection_scope.local,3389,6,0,300004);
    submit(ip("192.0.2.10"),target,445,6,0,300005);
    submit(sender,target,23,6,0,300006);
    check(detector.counters().emitted==10u);
    for (unsigned idx=0;idx<12u;++idx) submit(sender,ip("192.0.2.20")+idx,53,17,0,300007);
    check(detector.counters().emitted==12u);
    for (unsigned idx=0;idx<12u;++idx) submit(sender,ip("192.0.2.20")+idx,443,6,0,300008);
    check(detector.counters().emitted==13u);
    for (unsigned idx=1;idx<5u;++idx) submit(sender,ip("192.0.2.20"),443,6,0,300008u+60000u*idx);
    check(detector.counters().emitted==14u && detector.snapshot().rows.front().rule==LiveRule::recurring);
    detector.end_session(); check(!detector.counters().active && detector.counters().groups==0u);
    submit(sender,target,23,6,0,600000); check(detector.counters().emitted==14u);
    detector.begin_session(detection_scope,{},detection_extra); check(detector.counters().emitted==0u && detector.snapshot().rows.empty());
    // Bounded DNS consent: positive IPv6 tagged response, case deduplication,
    // clear derived alerts and names on disable; stale consent cannot re-admit.
    auto dns_detector=std::make_shared<ContinuousDetection>();
    dns_detector->configure_history("00000000-0000-4000-8000-000000000001",1000);
    dns_detector->begin_session(detection_scope,{},detection_extra);
    PassiveMetadata dns_collector; dns_collector.set_detection(dns_detector); dns_collector.begin_session(); dns_collector.set_enabled(true);
    PacketMetadata6 dns_packet{Packet6{*parse_ipv6("fd77::1"),*parse_ipv6("fd77::2"),70,17,30},53u,53000u,{}};
    auto continuous_response=dns_query; continuous_response[2]=0x81; continuous_response[3]=3;
    for (unsigned idx=0;idx<7u;++idx) { continuous_response[13]=static_cast<std::uint8_t>('a'+idx); dns_collector.observe(dns_packet,continuous_response,TransportSlice{0,continuous_response.size()},1000); }
    continuous_response[13]='A'; dns_collector.observe(dns_packet,continuous_response,TransportSlice{0,continuous_response.size()},1000);
    continuous_response[13]='h'; auto wrong_tag=dns_packet; wrong_tag.packet.vlan=31u;
    dns_collector.observe(wrong_tag,continuous_response,TransportSlice{0,continuous_response.size()},1000);
    check(dns_detector->snapshot().rows.empty());
    dns_collector.observe(dns_packet,continuous_response,TransportSlice{0,continuous_response.size()},1000);
    const auto dns_alerts=dns_detector->snapshot();
    check(dns_alerts.rows.size()==1u && dns_alerts.rows.front().rule==LiveRule::dns_rcode && dns_alerts.rows.front().rcode==3u && dns_alerts.rows.front().last.application);
    const auto old_consent=dns_collector.consent_generation(); dns_collector.set_enabled(false);
    check(dns_detector->counters().cleared==1u && dns_detector->counters().retained==0u && dns_detector->counters().groups==0u);
    dns_collector.set_enabled(true); dns_collector.observe(dns_packet,continuous_response,TransportSlice{0,continuous_response.size()},1000,old_consent);
    check(dns_detector->counters().dns_evaluated==9u);
    dns_collector.observe(dns_packet,continuous_response,TransportSlice{0,continuous_response.size()},1000);
    check(dns_detector->counters().emitted==1u && dns_detector->counters().retained==0u);
    // Distinct DNS response codes are independent; a new consent generation
    // starts a fresh name set; distinct response codes do not share
    // their group counters.
    continuous_response[3]=2;
    for (unsigned idx=0;idx<4u;++idx) { continuous_response[13]=static_cast<std::uint8_t>('a'+idx); dns_collector.observe(dns_packet,continuous_response,TransportSlice{0,continuous_response.size()},1001); }
    continuous_response[3]=5; continuous_response[13]='e'; dns_collector.observe(dns_packet,continuous_response,TransportSlice{0,continuous_response.size()},1001);
    check(dns_detector->counters().emitted==1u);
    continuous_response[3]=2; dns_collector.observe(dns_packet,continuous_response,TransportSlice{0,continuous_response.size()},1001);
    check(dns_detector->counters().emitted==2u && dns_detector->snapshot().rows.front().rcode==2u);
    continuous_response[3]=5;
    for (unsigned idx=0;idx<4u;++idx) { continuous_response[13]=static_cast<std::uint8_t>('a'+idx); dns_collector.observe(dns_packet,continuous_response,TransportSlice{0,continuous_response.size()},1002); }
    check(dns_detector->counters().emitted==3u && dns_detector->snapshot().rows.front().rcode==5u);
    dns_collector.set_enabled(false); check(dns_detector->counters().cleared==3u && dns_detector->counters().retained==0u);
    check(dns_detector->history_batch().empty() && dns_detector->history_stats().admitted==0u);
    // Both diversity thresholds may cross on the same packet. The correlation
    // must preserve two distinct supporting accepted observation ordinals.
    ContinuousDetection simultaneous;
    simultaneous.begin_session(detection_scope);
    for (unsigned idx=0;idx<11u;++idx)
        simultaneous.observe(PacketMetadata{Packet{sender,target,40,17,0},49152u,22001u+idx,{}},1000);
    for (unsigned idx=0;idx<7u;++idx)
        simultaneous.observe(PacketMetadata{Packet{sender,ip("10.77.0.60")+idx,40,17,0},49152u,22000u,{}},1001);
    check(simultaneous.snapshot().rows.empty());
    simultaneous.observe(PacketMetadata{Packet{sender,target,40,17,0},49152u,22000u,{}},1002);
    const auto combined=simultaneous.snapshot();
    check(combined.rows.size()==3u && combined.rows.front().rule==LiveRule::udp_correlation && combined.rows.front().first.observation!=combined.rows.front().last.observation);
    // A tagged IPv6 transport group cannot be completed by a different VLAN
    // or the same IPv4 source. Actual accepted identities remain independent.
    ContinuousDetection dual_detection;
    dual_detection.begin_session(detection_scope,{},detection_extra);
    PacketMetadata6 v6_detect{Packet6{*parse_ipv6("fd77::20"),*parse_ipv6("fd77::50"),60,6,30},49152u,25000u,{}};
    for (unsigned idx=0;idx<11u;++idx) { v6_detect.destination_port=25000u+idx; dual_detection.observe(v6_detect,1000); }
    v6_detect.destination_port=25011u; v6_detect.packet.vlan=31u; dual_detection.observe(v6_detect,1000); check(dual_detection.snapshot().rows.empty());
    v6_detect.packet.vlan=30u; dual_detection.observe(v6_detect,1000); check(dual_detection.snapshot().rows.size()==1u && dual_detection.snapshot().rows.front().last.source.value.index()==1u);
    // Pressure: refuse new groups, retain dedup state until next window, evict
    // oldest alert summaries only. Concurrent snapshots remain bounded.
    std::atomic_bool detection_done=false;
    std::thread detection_producer([&] {
        for (unsigned idx=0;idx<2000u;++idx) submit(ip("192.0.2.1")+idx,target,3389,6,0,1000);
        detection_done.store(true);
    });
    do {
        const auto view=detector.snapshot(); const auto& dc=view.counters;
        check(dc.groups<=ContinuousDetection::group_limit+ContinuousDetection::recurring_limit+ContinuousDetection::dns_limit && dc.correlations<=ContinuousDetection::correlation_limit);
        check(dc.emitted==dc.retained+dc.evicted+dc.cleared && view.rows.size()<=ContinuousDetection::alert_limit);
    } while (!detection_done.load());
    detection_producer.join();
    const auto pressure=detector.counters(); check(pressure.group_refused>0u && pressure.evicted>0u && pressure.retained==ContinuousDetection::alert_limit);
    submit(ip("192.0.2.10"),target,3389,6,0,60000); check(detector.counters().emitted==pressure.emitted+1u);
    // History consent is independent, single-session and does not sample the
    // evicting live viewer. Pending records keep their original session identity.
    ContinuousDetection history_detector;
    const std::string session_one="00000000-0000-4000-8000-000000000001",session_two="00000000-0000-4000-8000-000000000002";
    const auto history_submit=[&](std::uint64_t when) {history_detector.observe(PacketMetadata{Packet{ip("192.0.2.10"),target,40,6,0},49152u,3389u,{}},when);};
    history_detector.begin_session(detection_scope);history_submit(0);check(history_detector.history_batch().empty());history_detector.end_session();
    history_detector.configure_history(session_one,1000);history_detector.begin_session(detection_scope);
    for (std::size_t idx=0;idx<ContinuousDetection::history_limit+3u;++idx) history_submit(idx*60000u);
    const auto history_pressure=history_detector.history_stats();
    check(history_pressure.pending==ContinuousDetection::history_limit&&history_pressure.refused==3u&&history_detector.counters().history_admitted==ContinuousDetection::history_limit);
    check(history_detector.history_batch().front().alert.id==1u&&history_detector.snapshot().rows.back().id>1u);
    history_detector.end_session();history_detector.configure_history(session_two,2000);history_detector.begin_session(detection_scope);
    const auto pending_batch=history_detector.history_batch();check(pending_batch.size()==ContinuousDetection::history_batch_limit&&pending_batch.front().session==session_one);
    history_detector.acknowledge_history(pending_batch.size());check(history_detector.counters().history_committed==0u);
    history_submit(0);history_detector.end_session();
    while(!history_detector.history_batch().empty()) {const auto batch=history_detector.history_batch();if(batch.back().session==session_two)check(batch.back().alert.id==1u);history_detector.acknowledge_history(batch.size());}
    check(history_detector.counters().history_committed==1u&&history_detector.history_stats().pending==0u);
    history_detector.begin_session(detection_scope);history_submit(0);check(history_detector.history_batch().empty()&&!history_detector.counters().history_enabled);history_detector.end_session();
    std::cout << "Opt-in history FIFO, DNS exclusion, live eviction independence, pressure and cross-session identity: PASS\n";
    std::cout << "Continuous defensive rules, distinct constituents, session windows, scope/transport separation, DNS consent and bounded concurrent alert accounting: PASS\n";
    std::cout << "Retained DNS response rules: exact thresholds, case deduplication, direction, time, VLAN, transport, consent and sample bound: PASS\n";
    std::cout << "Passive DNS/TCP framing, DNS compression and RR bounds, privacy-limited HTTP/TLS hints, dual-stack/VLAN transport boundaries, opt-in lifecycle and bounded concurrent metadata: PASS\n";
    std::cout << "IPv6 literal/prefix validation, bounded extension parsing, fragment handling, scoped dual-stack totals: PASS\n";
    std::cout << "Non-host observation counters and session reset: PASS\n";
    std::cout << "Third-party mirrored IPv4 traffic and scope exclusion: PASS\n";
    std::cout << "Scoped Ethernet IPv4 metadata, directional totals, protocol counts and bounded links: PASS\n";
}
