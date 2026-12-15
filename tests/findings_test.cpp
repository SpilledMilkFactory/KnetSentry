// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "findings.hpp"
#include <sqlite3.h>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <memory>
namespace {
void check(bool value, const char* expression, int line) { if (!value) throw std::runtime_error(std::string("findings line ") + std::to_string(line) + ": " + expression); }
#define CHECK(x) check(static_cast<bool>(x), #x, __LINE__)
struct Temp {
    std::filesystem::path path;
    Temp() { path = std::filesystem::temp_directory_path() / ("ks-findings-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())); CHECK(std::filesystem::create_directory(path)); }
    ~Temp() { std::error_code ec; std::filesystem::remove_all(path, ec); }
};
using namespace ks;
Ip ip(const char* s) { return *parse_ipv4(s); }
void sql(sqlite3* db, const char* command) { CHECK(sqlite3_exec(db, command, nullptr, nullptr, nullptr) == SQLITE_OK); }
void run() {
    Temp tmp; const auto path = (tmp.path / "traffic.sqlite").string();
    sqlite3* raw = nullptr; CHECK(sqlite3_open(path.c_str(), &raw) == SQLITE_OK);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(raw, sqlite3_close);
    sql(raw, "CREATE TABLE packets(id INTEGER PRIMARY KEY, time_us INTEGER, source INTEGER, destination INTEGER, protocol INTEGER, destination_port INTEGER); CREATE INDEX packets_time ON packets(time_us)");
    const auto scope = *Scope::create(ip("192.168.1.35"), 24);
    std::atomic_bool stop{false}; std::string error;
    auto report = analyze_findings(path, scope, 0, stop, error);
    CHECK(report && !report->has_data && report->findings.empty());
    sqlite3_stmt* statement = nullptr;
    CHECK(sqlite3_prepare_v2(raw, "INSERT INTO packets(time_us,source,destination,protocol,destination_port) VALUES(?,?,?,?,?)", -1, &statement, nullptr) == SQLITE_OK);
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> insert(statement, sqlite3_finalize);
    const auto row = [&](std::int64_t us, Ip src, Ip dst, unsigned protocol, std::optional<unsigned> port) {
        CHECK(sqlite3_bind_int64(statement, 1, us) == SQLITE_OK); CHECK(sqlite3_bind_int64(statement, 2, src) == SQLITE_OK);
        CHECK(sqlite3_bind_int64(statement, 3, dst) == SQLITE_OK); CHECK(sqlite3_bind_int64(statement, 4, protocol) == SQLITE_OK);
        CHECK((port ? sqlite3_bind_int64(statement, 5, *port) : sqlite3_bind_null(statement, 5)) == SQLITE_OK);
        CHECK(sqlite3_step(statement) == SQLITE_DONE); CHECK(sqlite3_reset(statement) == SQLITE_OK);
    };
    const auto a = ip("192.168.1.2"), b = ip("192.168.1.10"), c = ip("192.168.1.3"), external = ip("203.0.113.5");
    constexpr std::int64_t now = 1000000000;
    sql(raw, "BEGIN");
    for (unsigned n = 0; n < 12; ++n) row(now, a, b, 6, 2000+n);
    for (unsigned n = 0; n < 50; ++n) row(now, a, b, 6, 2000); // repeats do not inflate distinct count
    for (unsigned n = 0; n < 8; ++n) row(now, c, ip("192.168.1.40")+n, 6, 80);
    row(now, a, b, 6, 23); row(now, a, external, 6, 445);
    row(now, a, b, 17, 23); row(now, a, b, 6, {}); row(now, external, ip("198.51.100.2"), 6, 445);
    row(now, a, scope.broadcast, 6, 23); row(now, a, ip("224.0.0.1"), 6, 23);
    for (unsigned n = 0; n < 20; ++n) { row(now, scope.local, b, 6, 3000+n); row(now, b, scope.local, 6, 3000+n); }
    // Separate minutes cannot be combined to manufacture a fan-out finding.
    for (unsigned n = 0; n < 6; ++n) { row(900000000, b, a, 6, 4000+n); row(960000000, b, a, 6, 4010+n); }
    row(1000000, a, b, 6, 21); // outside latest 15 minutes
    sql(raw, "COMMIT");
    report = analyze_findings(path, scope, 0, stop, error);
    CHECK(report && report->has_data && !report->row_limit && report->total_findings == 4 && report->findings.size() == 4);
    CHECK(report->start_us == now - 900000000 && report->end_us == now);
    for (const auto& f : report->findings) {
        CHECK(f.example_id > 0 && f.first_us == now && f.last_us == now);
        if (f.kind == FindingKind::port_fanout) CHECK(f.source == a && f.destination == b && f.count == 13);
        if (f.kind == FindingKind::peer_fanout) CHECK(f.source == c && f.port == 80 && f.count == 8);
        if (f.kind == FindingKind::legacy_port) CHECK(f.port == 23 && f.count == 1);
        if (f.kind == FindingKind::external_smb) CHECK(f.destination == external && f.count == 1);
    }
    RulePolicy custom;
    CHECK(custom.set(RuleId::tcp_ports,true,6));
    CHECK(custom.set(RuleId::legacy,false));
    CHECK(!custom.set(RuleId::tcp_ports,true,1));
    report=analyze_findings(path,scope,0,stop,error,{}, {},custom);
    CHECK(report && report->total_findings==5);
    CHECK(std::none_of(report->findings.begin(),report->findings.end(),[](const Finding& f){return f.kind==FindingKind::legacy_port;}));
    CHECK(std::count_if(report->findings.begin(),report->findings.end(),[](const Finding& f){return f.kind==FindingKind::port_fanout&&f.applied_threshold==6;})==3);
    report = analyze_findings(path, scope, now+1, stop, error); CHECK(report && !report->has_data);
    const auto other = *Scope::create(ip("10.1.1.2"), 24);
    report = analyze_findings(path, other, 0, stop, error); CHECK(report && report->scoped == 0 && report->findings.empty());
    auto forged = scope; forged.broadcast = 0; CHECK(!analyze_findings(path, forged, 0, stop, error));
    stop = true; CHECK(!analyze_findings(path, scope, 0, stop, error)); stop = false;
    sql(raw, "BEGIN");
    for (unsigned n = 0; n < 20001; ++n) row(now+1000000, a, b, 17, 53);
    sql(raw, "COMMIT");
    report = analyze_findings(path, scope, 0, stop, error); CHECK(report && report->row_limit && report->examined == findings_row_limit && report->findings.empty());
    // Expanded transport rules: separate UDP/TCP, exact thresholds, scope,
    // direction, duplicate exclusion, minute and VLAN separation.
    sql(raw,"DELETE FROM packets; BEGIN");
    const auto outside = ip("198.51.100.20"), quiet=ip("192.168.1.7");
    for (unsigned i=0;i<12u;++i) {
        row(now,a,b,17,12000u+i);
        row(now,a,b,17,12000u+i); // repeated packet does not inflate diversity
        row(now,c,outside+i,17,443);
        row(now,scope.local,b,17,12000u+i);
        if (i<11u) row(now,quiet,b,17,13000u+i);
    }
    row(now,quiet,b,6,13011); // cannot complete a UDP threshold
    row(now-60000000,quiet,b,17,13011); // different minute
    for (unsigned i=0;i<8u;++i) row(now,b,ip("192.168.1.50")+i,17,5000);
    for (unsigned i=0;i<4u;++i) row(now,a,outside+i,17,53);
    for (unsigned i=0;i<3u;++i) row(now,quiet,outside+i,17,53);
    row(now,quiet,outside+3u,6,53); // TCP is not a UDP DNS-port observation
    row(now,a,outside,17,53); row(now,outside,a,17,53); // duplicate / inbound
    row(now,outside,b,6,3389); row(now,outside,b,6,3389);
    row(now,b,outside,6,3389); row(now,a,b,6,3389); row(now,outside,b,17,3389);
    row(now,outside,b,6,{}); row(now,outside,ip("203.0.113.2"),6,3389);
    sql(raw,"COMMIT");
    report=analyze_findings(path,scope,0,stop,error);
    CHECK(report && report->total_findings==5 && report->correlations==0);
    unsigned new_rules=0;
    for (const auto& f:report->findings) {
        CHECK(f.example_id>0 && f.last_us==now && f.first_us==now && !*finding_attack(f.kind));
        switch (f.kind) {
        case FindingKind::udp_port_fanout: CHECK(f.source==a && f.destination==b && f.count==12 && std::string(finding_transport(f.kind))=="UDP"); break;
        case FindingKind::udp_peer_fanout: CHECK(f.source==b && f.port==5000 && f.count==8); break;
        case FindingKind::udp_external_fanout: CHECK(f.source==c && f.count==12 && finding_multiple_outside(f.kind)); break;
        case FindingKind::external_dns_ports: CHECK(f.source==a && f.port==53 && f.count==4 && finding_multiple_outside(f.kind)); break;
        case FindingKind::inbound_admin_port: CHECK(f.source==outside && f.destination==b && f.port==3389 && f.count==2 && std::string(finding_transport(f.kind))=="TCP"); break;
        default: CHECK(false);
        }
        ++new_rules;
    }
    CHECK(new_rules==5);
    std::cout << "Expanded UDP and inbound administration rules: exact thresholds, duplicate, direction and transport isolation: PASS\n";
    // Limit displayed results independently of scanned rows.
    sql(raw, "DELETE FROM packets; BEGIN");
    for (unsigned n = 0; n < 200; ++n) row(now, a, ip("192.168.1.40")+n, 6, 23);
    sql(raw, "COMMIT");
    report = analyze_findings(path, scope, 0, stop, error); CHECK(report && report->total_findings == 201 && report->findings.size() == findings_display_limit);
    // Expanded rules: exact boundaries, deduplication, monitor/inbound exclusion,
    // source separation, temporal separation, and two distinct example IDs.
    sql(raw, "DELETE FROM packets; BEGIN");
    constexpr std::int64_t m = 60000000, t = 1200000000;
    const auto d = ip("192.168.1.4"), e = ip("192.168.1.5"), h = ip("192.168.1.6");
    const auto x = ip("192.0.2.10");
    for (unsigned i=0;i<12;++i) {
        row(t,a,b,6,5000+i);
        row(t,e,b,6,6000+i);
        row(t,d,x+i,6,443);
        row(t,scope.local,x+i,6,443);
        row(t,x+i,d,6,443);
        if (i<11) row(t,h,x+i,6,443);
    }
    for (unsigned i=0;i<8;++i) {
        row(t+5*m,a,ip("192.168.1.40")+i,6,8443);
        row(t+6*m,e,ip("192.168.1.60")+i,6,8443);
        row(t+5*m,c,ip("192.168.1.80")+i,6,8443);
    }
    for (int i=0;i<5;++i) {
        row(t+i*m,d,x,6,443); row(t+i*m,d,x,6,443);
        row(t+i*m,scope.local,x,6,443);
        if (i<4) row(t+i*m,h,x,6,443);
    }
    sql(raw,"COMMIT");
    report=analyze_findings(path,scope,0,stop,error);
    CHECK(report && report->total_findings==8 && report->correlations==1);
    unsigned correlated=0, spread=0, recurring=0;
    for (const auto& f:report->findings) {
        if (f.kind==FindingKind::discovery_correlation) {
            ++correlated; CHECK(f.source==a && f.count==2 && f.correlated_ports==12 && f.correlated_peers==8 && f.last_us==t+5*m && f.related_example_id>0 && f.related_example_id!=f.example_id);
            CHECK(std::string(finding_attack(f.kind))=="T1046");
        } else if (f.kind==FindingKind::external_fanout) {
            ++spread; CHECK(f.source==d && f.count==12 && !*finding_attack(f.kind));
        } else if (f.kind==FindingKind::recurring_external) {
            ++recurring; CHECK(f.source==d && f.destination==x && f.count==5 && !*finding_attack(f.kind));
        }
    }
    CHECK(correlated==1 && spread==1 && recurring==1);
    // Two groups can share the newest packet: pick a different constituent example.
    sql(raw,"DELETE FROM packets; BEGIN");
    for(unsigned i=0;i<11;++i) row(t,a,b,6,5000+i);
    for(unsigned i=0;i<7;++i) row(t,a,ip("192.168.1.40")+i,6,8443);
    row(t+1,a,b,6,8443);
    sql(raw,"COMMIT");
    report=analyze_findings(path,scope,0,stop,error);
    CHECK(report && report->total_findings==3);
    for(const auto& f:report->findings) if(f.kind==FindingKind::discovery_correlation) CHECK(f.related_example_id>0 && f.related_example_id!=f.example_id);
    sql(raw,"DELETE FROM packets; BEGIN");
    const auto v6=[](std::string_view value){return *parse_ipv6(value);};
    const Scope6 s6{v6("fd77::2"),64}; const auto a6=v6("fd77::3"), b6=v6("fd77::4");
    const auto row6=[&](const Ip6& source,const Ip6& dest,unsigned port,std::int64_t when){
        const auto text="INSERT INTO packets(time_us,source,destination,protocol,destination_port) VALUES("+std::to_string(when)+",'"+ipv6(source)+"','"+ipv6(dest)+"',6,"+std::to_string(port)+")";
        sql(raw,text.c_str());
    };
    for(unsigned i=0;i<12;++i) row6(a6,b6,5000+i,t);
    for(unsigned i=0;i<8;++i) {auto d6=b6; d6[15]=static_cast<std::uint8_t>(40+i); row6(a6,d6,8443,t);}
    for(unsigned i=0;i<12;++i) {auto d6=v6("2001:db8::1"); d6[15]=static_cast<std::uint8_t>(20+i); row6(s6.local,d6,443,t);}
    sql(raw,"COMMIT");
    report=analyze_findings(path,scope,0,stop,error); CHECK(report && report->scoped==0 && report->findings.empty());
    report=analyze_findings(path,scope,0,stop,error,{s6}); CHECK(report && report->total_findings==3 && report->correlations==1);
    for(const auto& finding:report->findings) CHECK(finding.source==a6);
    std::cout << "IPv6 fan-out correlation, self exclusion and explicit scope: PASS\n";
    sql(raw,"DELETE FROM packets; ALTER TABLE packets ADD COLUMN vlan INTEGER NOT NULL DEFAULT 0; BEGIN");
    const auto tagged_row=[&](unsigned vid,Ip src,Ip dst,unsigned port){
        const auto text="INSERT INTO packets(time_us,source,destination,protocol,destination_port,vlan) VALUES("+std::to_string(t)+","+std::to_string(src)+","+std::to_string(dst)+",6,"+std::to_string(port)+","+std::to_string(vid)+")";
        sql(raw,text.c_str());
    };
    const auto extra=parse_monitor_prefixes("30@192.168.1.0/24;31@192.168.1.0/24;0@10.20.0.0/24"); CHECK(extra);
    for (unsigned i=0;i<12;++i) tagged_row(30,a,b,5000+i);
    for (unsigned i=0;i<8;++i) tagged_row(31,a,ip("192.168.1.40")+i,8443);
    tagged_row(32,a,b,23); tagged_row(0,ip("10.20.0.2"),x,23);
    sql(raw,"COMMIT");
    report=analyze_findings(path,scope,0,stop,error,{},*extra); CHECK(report && report->total_findings==3 && report->correlations==0);
    for (const auto& f:report->findings) CHECK(f.vlan!=32u);
    for (unsigned i=0;i<8;++i) tagged_row(30,a,ip("192.168.1.40")+i,8443);
    report=analyze_findings(path,scope,0,stop,error,{},*extra); CHECK(report && report->correlations==1 && report->total_findings==5);
    for (const auto& f:report->findings) if(f.kind==FindingKind::discovery_correlation) CHECK(f.vlan==30u);
    std::cout << "VLAN-isolated findings and correlations with overlapping addresses: PASS\n";
    // Same IPv6 addresses in different VLANs cannot combine DNS-port diversity.
    sql(raw,"DELETE FROM packets; BEGIN");
    const auto tagged6=[&](unsigned vid,const Ip6& src,const Ip6& dst,unsigned proto,unsigned port){
        const auto text="INSERT INTO packets(time_us,source,destination,protocol,destination_port,vlan) VALUES("+std::to_string(t)+",'"+ipv6(src)+"','"+ipv6(dst)+"',"+std::to_string(proto)+","+std::to_string(port)+","+std::to_string(vid)+")";
        sql(raw,text.c_str());
    };
    const auto extra6=parse_monitor_prefixes("30@fd77::/64;31@fd77::/64"); CHECK(extra6);
    for (unsigned i=0;i<4u;++i) {
        auto dest=v6("2001:db8::1"); dest[15]=static_cast<std::uint8_t>(20u+i);
        tagged6(i<2u?30u:31u,a6,dest,17,53);
        tagged6(32,a6,dest,17,53);
    }
    sql(raw,"COMMIT");
    report=analyze_findings(path,scope,0,stop,error,{},*extra6); CHECK(report && report->findings.empty());
    tagged6(30,a6,v6("2001:db8::16"),17,53); tagged6(30,a6,v6("2001:db8::17"),17,53);
    tagged6(30,v6("2001:db8::1"),a6,6,5986);
    report=analyze_findings(path,scope,0,stop,error,{},*extra6); CHECK(report && report->total_findings==2);
    for (const auto& f:report->findings) CHECK(f.vlan==30u && (f.kind==FindingKind::external_dns_ports || f.kind==FindingKind::inbound_admin_port));
    std::cout << "Expanded IPv6 and exact VLAN separation: PASS\n";
    sql(raw, "INSERT INTO packets(time_us,source,destination,protocol,destination_port) VALUES(1200000002,'bad',1,6,23)");
    CHECK(!analyze_findings(path, scope, 0, stop, error));
    CHECK(!analyze_findings((tmp.path / "absent.sqlite").string(), scope, 0, stop, error));
    CHECK(!std::filesystem::exists(tmp.path / "absent.sqlite"));
    std::cout << "Read-only defensive findings, distinct counts, minute boundaries, scope, retention, bounds and invalid-row refusal: PASS\n";
}
}
int main() { try { run(); } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; } }
