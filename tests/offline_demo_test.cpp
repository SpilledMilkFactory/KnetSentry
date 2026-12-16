// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
// Deterministic file-only qualification. No sockets, packet transmission or replay.
#include "packet_index.hpp"
#include "communication_graph.hpp"
#include "findings.hpp"
#include "cve_db.hpp"
#include "attack_db.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>
namespace {
namespace fs = std::filesystem;
using namespace ks;
constexpr auto control_name = "capture-00000000-0000-4000-8000-000000000001.pcap";
constexpr auto positive_name = "capture-00000000-0000-4000-8000-000000000002.pcap";
constexpr auto expanded_name = "capture-00000000-0000-4000-8000-000000000003.pcap";
constexpr auto rule_fixture_name = "capture-00000000-0000-4000-8000-000000000004.pcap";
constexpr Ip lan(unsigned last) { return 0x0a4d0000u + last; } // fictional 10.77.0.0/24
constexpr Ip outside = 0xc000020au, unrelated = 0xc6336414u; // documentation ranges
constexpr std::uint32_t base = 1767225600u; // 2026-01-01 00:00:00 UTC
using Bytes = std::vector<std::uint8_t>;
void check(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
void le(Bytes& b, std::uint32_t n, unsigned width = 4) {
    for (unsigned i = 0; i < width; ++i) b.push_back(static_cast<std::uint8_t>(n >> (8*i)));
}
void be(Bytes& b, std::size_t at, std::uint32_t n, unsigned width = 2) {
    for (unsigned i = 0; i < width; ++i) b.at(at+i) = static_cast<std::uint8_t>(n >> (8*(width-i-1)));
}
std::uint16_t checksum(const Bytes& b) {
    std::uint32_t sum = 0;
    for (std::size_t i=0; i<b.size(); i+=2) {
        sum += static_cast<unsigned>(b[i]) << 8;
        if (i+1 < b.size()) sum += b[i+1];
    }
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return static_cast<std::uint16_t>(~sum);
}
Bytes frame(Ip src, Ip dst, unsigned protocol, unsigned port = 0) {
    const unsigned length = protocol == 6 ? 20 : 8;
    Bytes ip(20, 0), transport(length, 0), eth(14, 0);
    // Locally administered fictional MAC addresses; no captured user data.
    eth[0]=2; eth[5]=static_cast<std::uint8_t>(dst); eth[6]=2; eth[11]=static_cast<std::uint8_t>(src); eth[12]=8;
    ip[0]=0x45; be(ip,2,20+length); ip[8]=64; ip[9]=static_cast<std::uint8_t>(protocol);
    be(ip,12,src,4); be(ip,16,dst,4); be(ip,10,checksum(ip));
    if (protocol == 1) { transport[0]=8; be(transport,2,checksum(transport)); }
    else {
        be(transport,0,49152); be(transport,2,port);
        if (protocol == 6) { transport[12]=0x50; transport[13]=2; be(transport,14,4096); }
        else be(transport,4,length);
        Bytes pseudo(12,0); be(pseudo,0,src,4); be(pseudo,4,dst,4); pseudo[9]=static_cast<std::uint8_t>(protocol); be(pseudo,10,length);
        pseudo.insert(pseudo.end(),transport.begin(),transport.end());
        auto sum=checksum(pseudo); if (protocol==17 && sum==0) sum=0xffff;
        be(transport,protocol==6 ? 16 : 6,sum);
    }
    eth.insert(eth.end(),ip.begin(),ip.end()); eth.insert(eth.end(),transport.begin(),transport.end());
    // Ethernet minimum frame size (no FCS in classic PCAP).
    eth.resize(std::max<std::size_t>(60,eth.size()),0); return eth;
}
struct Capture {
    Bytes bytes; unsigned count{}; std::uint32_t minute;
    explicit Capture(std::uint32_t t): minute(t) {
        le(bytes,0xa1b2c3d4); le(bytes,2,2); le(bytes,4,2); le(bytes,0); le(bytes,0); le(bytes,96); le(bytes,1);
    }
    void add(const Bytes& b) {
        le(bytes,minute+count); le(bytes,123456); le(bytes,static_cast<std::uint32_t>(b.size())); le(bytes,static_cast<std::uint32_t>(b.size()));
        bytes.insert(bytes.end(),b.begin(),b.end()); ++count;
    }
    void tcp(Ip source, Ip destination, unsigned port) { add(frame(source,destination,6,port)); }
    void write(const fs::path& path) const {
        std::ofstream out(path,std::ios::binary); out.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size())); out.close(); check(out.good(),"write capture");
    }
};
void write_fixtures(const fs::path& dir) {
    // Caller creates a new, dedicated directory; never append to user recordings.
    Capture control(base);
    for (unsigned i=0;i<11;++i) control.tcp(lan(10),lan(50),20000+i);
    for (unsigned i=0;i<7;++i) control.tcp(lan(11),lan(60+i),8443);
    for (unsigned i=0;i<12;++i) control.tcp(lan(1),lan(50),21000+i); // excluded monitor
    control.add(frame(lan(30),lan(53),17,53)); control.add(frame(lan(30),outside,17,443));
    control.add(frame(lan(30),lan(50),1)); control.tcp(outside,unrelated,445); // neither endpoint in scope
    Bytes unsupported(60,0); unsupported[12]=0x08; unsupported[13]=0x06; control.add(unsupported); // non-IPv4 parser exclusion (not an ARP transaction)
    check(control.count==35,"control record count"); control.write(dir/control_name);
    Capture positive(base+60);
    for (unsigned i=0;i<12;++i) positive.tcp(lan(20),lan(50),22000+i);
    positive.tcp(lan(20),lan(50),22011); positive.tcp(lan(20),lan(50),22011);
    for (unsigned i=0;i<8;++i) positive.tcp(lan(21),lan(60+i),8443);
    positive.tcp(lan(21),lan(67),8443);
    positive.tcp(lan(22),lan(30),23); positive.tcp(lan(22),lan(30),23);
    positive.tcp(lan(23),outside,445);
    check(positive.count==26,"positive record count"); positive.write(dir/positive_name);
    Capture expanded(base+120);
    for(unsigned i=0;i<12;++i) expanded.tcp(lan(40),lan(50),23000+i);
    for(unsigned i=0;i<8;++i) expanded.tcp(lan(40),lan(60+i),8443);
    for(unsigned i=0;i<12;++i) expanded.tcp(lan(41),outside+i,443);
    for(unsigned i=1;i<5;++i) {
        expanded.minute=base+120+i*60-expanded.count;
        expanded.tcp(lan(41),outside,443);
    }
    check(expanded.count==36,"expanded record count"); expanded.write(dir/expanded_name);
}
void write_rule_fixture(const fs::path& dir) {
    Capture rules(base+480);
    for (unsigned i=0;i<12u;++i) rules.add(frame(lan(20),lan(50),17,22000u+i));
    for (unsigned i=0;i<8u;++i) rules.add(frame(lan(21),lan(60u+i),17,5355));
    for (unsigned i=0;i<12u;++i) rules.add(frame(lan(22),outside+i,17,443));
    for (unsigned i=0;i<4u;++i) rules.add(frame(lan(23),outside+i,17,53));
    rules.tcp(outside,lan(30),3389);
    check(rules.count==37u,"expanded transport fixture record count"); rules.write(dir/rule_fixture_name);
}
void copy_cve(const std::string& source, const std::string& id, const fs::path& destination) {
    std::string error; const auto record=cve::detail(source,id,error);
    check(error.empty()&&!record.empty(),"CVE reference not available in source catalog");
    std::string page=R"({"format":"NVD_CVE","version":"2.0","startIndex":0,"totalResults":1,"resultsPerPage":1,"vulnerabilities":[{"cve":)";
    page+=record; page+="}]}";
    const auto imported=cve::import_page(destination.string(),page);
    check(imported.error.empty()&&imported.changed==1,"copy CVE through actual importer");
    const auto copied=cve::detail(destination.string(),id,error);
    check(error.empty()&&copied==record,"source CVE object preserved");
}
struct Temp {
    fs::path dir=fs::temp_directory_path()/("ks-offline-demo-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Temp(){check(fs::create_directory(dir),"create test directory");}
    ~Temp(){std::error_code ec;fs::remove_all(dir,ec);}
};
void qualify(const fs::path& dir) {
    write_fixtures(dir); const auto db=(dir/"traffic.sqlite").string(); std::atomic_bool stop{false};
    const auto scope=Scope::create(lan(1),24); check(scope.has_value(),"scope");
    std::string error; ImportResult result;
    const auto import=[&](const char* name){return import_capture(dir/name,name,db,0,stop,result,error);};
    check(import(control_name)==ImportStatus::imported&&result.indexed==34&&result.skipped==1,"control import counts");
    auto report=analyze_findings(db,*scope,0,stop,error);
    check(report&&report->examined==34&&report->scoped==33&&report->findings.empty()&&!report->row_limit,"control must not alert");
    check(import(positive_name)==ImportStatus::imported&&result.indexed==26&&result.skipped==0,"positive import counts");
    report=analyze_findings(db,*scope,0,stop,error);
    check(report&&report->examined==60&&report->scoped==59&&report->total_findings==4&&report->findings.size()==4&&!report->row_limit,"combined report counts");
    const auto packets=query_packets(db,{},error); check(packets&&packets->size()==60,"relational history");
    std::array<bool,4> seen{};
    for(const auto& f:report->findings) {
        const auto kind=static_cast<std::size_t>(f.kind); check(kind<seen.size()&&!seen[kind],"one of each kind"); seen[kind]=true;
        const auto p=std::find_if(packets->begin(),packets->end(),[&](const auto& row){return row.id==f.example_id;});
        check(p!=packets->end()&&p->segment==positive_name&&p->source==f.source&&p->protocol==6&&p->time_us==f.last_us,"supporting packet provenance");
        switch(f.kind) {
        case FindingKind::port_fanout: check(p->destination==lan(50)&&p->destination_port==22011&&f.source==lan(20)&&f.destination==lan(50)&&f.count==12&&std::string_view(finding_attack(f.kind))=="T1046","port fanout"); break;
        case FindingKind::peer_fanout: check(p->destination==lan(67)&&p->destination_port==8443&&f.source==lan(21)&&f.destination==0&&f.port==8443&&f.count==8&&std::string_view(finding_attack(f.kind))=="T1046","peer fanout"); break;
        case FindingKind::legacy_port: check(p->destination==lan(30)&&p->destination_port==23&&f.source==lan(22)&&f.destination==lan(30)&&f.port==23&&f.count==2&&!*finding_attack(f.kind),"legacy port"); break;
        case FindingKind::external_smb: check(p->destination==outside&&p->destination_port==445&&f.source==lan(23)&&f.destination==outside&&f.port==445&&f.count==1&&!*finding_attack(f.kind),"boundary SMB"); break;
        default: throw std::runtime_error("Unexpected expanded finding in original control");
        }
    }
    PacketQuery q; q.address=lan(20); q.protocol=6; check(query_packets(db,q,error).value().size()==14,"source filter including duplicates");
    q={}; q.port=23; check(query_packets(db,q,error).value().size()==2,"legacy filter");
    q={}; q.protocol=17; check(query_packets(db,q,error).value().size()==2,"UDP filter");
    check(import(control_name)==ImportStatus::already&&import(positive_name)==ImportStatus::already,"duplicate imports");
    check(query_packets(db,{},error).value().size()==60,"duplicate import row count");
    const auto wrong=Scope::create(0x0a4e0001u,24); check(wrong.has_value(),"alternate scope");
    const auto none=analyze_findings(db,*wrong,0,stop,error); check(none&&none->scoped==0&&none->findings.empty(),"unrelated scope");
    // Independent intelligence research, test-only records (never exported into a demo catalog).
    const auto cve_source=(dir/"source.sqlite").string();
    const auto cve_json=R"({"format":"NVD_CVE","version":"2.0","startIndex":0,"totalResults":1,"resultsPerPage":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-99999","published":"2025-01-01T00:00:00.000","lastModified":"2025-01-02T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Synthetic independent CVE research fixture"}]}}]})";
    check(cve::import_page(cve_source,cve_json).changed==1,"test CVE import");
    copy_cve(cve_source,"CVE-2025-99999",dir/"cve.sqlite");
    const auto cves=cve::search((dir/"cve.sqlite").string(),"CVE-2025-99999"); check(cves.error.empty()&&cves.count==1&&cves.rows.size()==1,"independent CVE lookup");
    const auto stix=dir/"stix.json";
    std::ofstream out(stix); out<<R"({"type":"bundle","id":"bundle--demo","objects":[{"type":"x-mitre-collection","id":"x-mitre-collection--demo","spec_version":"2.1","modified":"2026-01-01T00:00:00.000Z","name":"Enterprise ATT&CK","x_mitre_version":"20.1","x_mitre_contents":[{"object_ref":"attack-pattern--demo","object_modified":"2026-01-01T00:00:00.000Z"}]},{"type":"attack-pattern","id":"attack-pattern--demo","spec_version":"2.1","modified":"2026-01-01T00:00:00.000Z","name":"Synthetic discovery context","external_references":[{"source_name":"mitre-attack","external_id":"T1046"}]}]})"; out.close(); check(out.good(),"test STIX write");
    const auto attack_path=(dir/"attack.sqlite").string(); check(attack::import_bundle(attack_path,stix.string(),"enterprise-attack",stop).error.empty(),"test STIX import");
    for(const auto& f:report->findings) if (*finding_attack(f.kind)) {
        const auto matches=attack::search(attack_path,"enterprise-attack",finding_attack(f.kind),"attack-pattern");
        check(matches.error.empty()&&matches.rows.size()==1&&matches.rows.front().external=="T1046","finding context research");
        check(!attack::detail(attack_path,"enterprise-attack",matches.rows.front().id,error).empty()&&error.empty(),"context source detail");
    }
    check(import(expanded_name)==ImportStatus::imported&&result.indexed==36&&result.skipped==0,"expanded import counts");
    report=analyze_findings(db,*scope,0,stop,error);
    check(report&&report->examined==96&&report->scoped==95&&report->total_findings==9&&report->correlations==1,"expanded report counts");
    const auto expanded_rows=query_packets(db,{},error); check(expanded_rows&&expanded_rows->size()==96,"expanded relational rows");
    unsigned expanded_kinds=0;
    for(const auto& f:report->findings) {
        if(f.kind==FindingKind::discovery_correlation) {
            check(f.source==lan(40)&&f.count==2&&f.correlated_ports==12&&f.correlated_peers==8&&f.related_example_id>0&&f.example_id!=f.related_example_id,"correlated finding");
            for(const auto id:{f.example_id,f.related_example_id}) {
                const auto p=std::find_if(expanded_rows->begin(),expanded_rows->end(),[&](const auto& row){return row.id==id;});
                check(p!=expanded_rows->end()&&p->segment==expanded_name&&p->source==f.source,"correlation supporting packet");
            }
            check(std::string_view(finding_attack(f.kind))=="T1046","correlation mapping"); ++expanded_kinds;
        } else if(f.kind==FindingKind::external_fanout) {
            check(f.source==lan(41)&&f.count==12&&!*finding_attack(f.kind),"outside diversity"); ++expanded_kinds;
        } else if(f.kind==FindingKind::recurring_external) {
            check(f.source==lan(41)&&f.destination==outside&&f.port==443&&f.count==5&&!*finding_attack(f.kind),"outside recurrence"); ++expanded_kinds;
        }
    }
    check(expanded_kinds==3&&import(expanded_name)==ImportStatus::already,"expanded kinds and duplicate refusal");
    check(prune_packets(db,static_cast<std::int64_t>(base+420)*1000000,error),"retention");
    const auto expired=analyze_findings(db,*scope,0,stop,error); check(expired&&!expired->has_data&&expired->findings.empty(),"expired findings absent");
    check(import(positive_name)==ImportStatus::already&&import(expanded_name)==ImportStatus::already&&query_packets(db,{},error).value().empty(),"retention cannot reintroduce expired rows");
    // Separate index: leave the established three-stage demonstration intact.
    write_rule_fixture(dir);
    const auto rule_db=(dir/"rules.sqlite").string();
    check(import_capture(dir/rule_fixture_name,rule_fixture_name,rule_db,0,stop,result,error)==ImportStatus::imported&&result.indexed==37u&&result.skipped==0u,"new rule fixture import");
    const auto rules=analyze_findings(rule_db,*scope,0,stop,error);
    check(rules&&rules->examined==37u&&rules->scoped==37u&&rules->total_findings==5u&&rules->correlations==0u,"new rule fixture findings");
    const auto rule_rows=query_packets(rule_db,{},error); check(rule_rows&&rule_rows->size()==37u,"new rule fixture rows");
    std::vector<events::Event> graph_rows;
    for(const auto& row:*rule_rows){auto projected=events::packet(row,rule_db,false);check(projected.has_value(),"graph packet projection");graph_rows.push_back(std::move(*projected));}
    const auto graph=communication::build(graph_rows,events::Source::saved_packet);
    check(graph.matched==37u&&graph.edges.size()==26u&&graph.omitted_edges==0u&&graph.edges.front().count.packets==12u&&graph.edges.front().count.bytes==336u,"exact graph counts and aggregation");
    const auto grouped=communication::build(graph_rows,events::Source::saved_packet,communication::prefix("10.77.0.0/24"));
    check(grouped.edges.size()==12u&&grouped.omitted_nodes==0u,"outside prefix graph grouping");
    std::cout<<"Communication graph: 37 indexed packets, 26 directed edges, 12 grouped edges: PASS\n";
    for (const auto& f:rules->findings) {
        const auto supporting=std::find_if(rule_rows->begin(),rule_rows->end(),[&](const auto& packet){return packet.id==f.example_id;});
        check(supporting!=rule_rows->end()&&supporting->source==f.source&&supporting->segment==rule_fixture_name&&supporting->time_us==f.last_us,"new rule evidence identity");
        check(supporting->protocol==(f.kind==FindingKind::inbound_admin_port?6u:17u),"new rule transport identity");
    }
    std::cout<<"Expanded transport demonstration: 37 indexed packets, five review findings, exact example IDs: PASS\n";
    std::cout<<"Offline demonstration: 61 records, 60 indexed, 1 skipped; negative control, four findings, supporting packets, independent intelligence, duplicate and retention checks: PASS\n";
    std::cout<<"Expanded demonstration: 96 indexed rows, 95 scoped, nine findings, two distinct correlation examples: PASS\n";
}
}
int main(int argc,char** argv) {
    try {
        if(argc==1){Temp tmp;qualify(tmp.dir);return 0;}
        if(argc==3&&std::string_view(argv[1])=="--write-rule-fixture") {
            const fs::path dir=argv[2]; check(fs::create_directory(dir),"Fixture destination must be a new directory");
            write_rule_fixture(dir); std::cout<<"Wrote offline expanded-rule fixture to "<<dir<<" (no network activity)\n"; return 0;
        }
        if((argc==3||argc==4)&&std::string_view(argv[1])=="--write-fixtures") {
            const fs::path dir=argv[2]; check(fs::create_directory(dir),"Fixture destination must be a new directory");
            write_fixtures(dir);
            if(argc==4) copy_cve(argv[3],"CVE-2024-3094",dir/"cve.sqlite");
            std::cout<<"Wrote deterministic offline fixtures to "<<dir<<" (no network activity)\n"; return 0;
        }
        throw std::runtime_error("Usage: ks_offline_demo_test [--write-fixtures NEW_DIRECTORY [SOURCE_CVE_DB] | --write-rule-fixture NEW_DIRECTORY]");
    }catch(const std::exception& e){std::cerr<<"Offline demo: "<<e.what()<<'\n';return 1;}
}
