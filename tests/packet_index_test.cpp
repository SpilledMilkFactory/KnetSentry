// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "packet_index.hpp"
#include "live_traffic_index.hpp"
#include "findings.hpp"
#include <sqlite3.h>
#include <array>
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <stdexcept>
namespace {
void check(bool condition, const char* expr, int line) {
    if (!condition) throw std::runtime_error(std::string("packet_index line ") + std::to_string(line) + ": " + expr);
}
#define CHECK(x) check(static_cast<bool>(x), #x, __LINE__)
struct Temp {
    std::filesystem::path path;
    Temp() {
        const auto seed = std::chrono::steady_clock::now().time_since_epoch().count();
        path = std::filesystem::temp_directory_path() / ("ks-index-" + std::to_string(seed));
        CHECK(std::filesystem::create_directory(path));
    }
    ~Temp() { std::error_code ec; std::filesystem::remove_all(path, ec); }
};
std::string name(unsigned digit) { return "capture-00000000-0000-0000-0000-00000000000" + std::to_string(digit) + ".pcap"; }
void write_num(std::ofstream& f, std::uint32_t n, unsigned len = 4, bool little = true) {
    for (unsigned i = 0; i < len; ++i) f.put(static_cast<char>((n >> (8 * (little ? i : len-i-1))) & 255u));
}
void header(std::ofstream& f, bool little = true, bool nano = false, unsigned link = 1) {
    write_num(f, nano ? 0xa1b23c4du : 0xa1b2c3d4u, 4, little);
    write_num(f, 2, 2, little); write_num(f, 4, 2, little);
    write_num(f, 0, 4, little); write_num(f, 0, 4, little); write_num(f, 96, 4, little); write_num(f, link, 4, little);
}
std::array<std::uint8_t, 42> frame(unsigned protocol = 6, bool fragment = false) {
    std::array<std::uint8_t, 42> bytes{};
    bytes[12] = 8; bytes[14] = 0x45; bytes[17] = 40; // IP total length 40, truncated capture
    bytes[20] = 0; bytes[21] = fragment ? 1 : 0; bytes[23] = static_cast<std::uint8_t>(protocol);
    bytes[26] = 192; bytes[27] = 168; bytes[28] = 1; bytes[29] = 2;
    bytes[30] = 192; bytes[31] = 168; bytes[32] = 1; bytes[33] = 10;
    bytes[34] = 0xc0; bytes[35] = 0x01; bytes[36] = 0x01; bytes[37] = 0xbb;
    return bytes;
}
void packet(std::ofstream& f, const std::array<std::uint8_t, 42>& bytes, unsigned time = 100, bool little = true, bool nano = false, unsigned cap = 42) {
    write_num(f, time, 4, little); write_num(f, nano ? 123456000 : 123456, 4, little);
    write_num(f, cap, 4, little); write_num(f, 54, 4, little);
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(cap));
}
std::int64_t scalar(const std::string& path, const char* sql) {
    sqlite3* db = nullptr; CHECK(sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
    sqlite3_stmt* stmt = nullptr; CHECK(sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK);
    CHECK(sqlite3_step(stmt) == SQLITE_ROW); auto value = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt); sqlite3_close(db); return value;
}
}
int main() try {
    Temp temp; const auto db = (temp.path / "traffic.sqlite").string();
    std::atomic_bool stop{false}; std::string error; ks::ImportResult result;
    const auto import = [&](unsigned n, std::int64_t cutoff = 0) { return ks::import_capture(temp.path / name(n), name(n), db, cutoff, stop, result, error); };
    {
        std::ofstream f(temp.path / name(1), std::ios::binary); header(f);
        packet(f, frame()); packet(f, frame(17)); packet(f, frame(6, true)); packet(f, frame(1)); packet(f, frame(6), 100, true, false, 34);
        auto bad = frame(); bad[14] = 0x65; packet(f, bad);
    }
    // The live view sees the very same packet before any completed import.
    // Its sequence is intentionally not a durable packet or segment identity.
    ks::LiveTrafficIndex live; live.set_enabled(true); live.begin_session();
    const auto metadata=ks::ethernet_ipv4(frame(),54); CHECK(metadata);
    live.observe(*metadata,42u,54u,100,123456);
    const auto live_rows=live.snapshot(); CHECK(live_rows && live_rows->rows.size()==1u && !std::filesystem::exists(db));
    CHECK(import(1) == ks::ImportStatus::imported); CHECK(result.indexed == 5 && result.skipped == 1);
    CHECK(import(1) == ks::ImportStatus::already); CHECK(ks::segment_status(db, name(1), error) == ks::SegmentStatus::present);
    auto rows = ks::query_packets(db, {}, error); CHECK(rows && rows->size() == 5);
    CHECK(rows->back().source == *ks::parse_ipv4("192.168.1.2") && rows->back().destination == *ks::parse_ipv4("192.168.1.10"));
    CHECK(rows->back().time_us == 100123456 && rows->back().source_port == 49153 && rows->back().destination_port == 443);
    CHECK(rows->back().ip_bytes == 40 && rows->back().captured_bytes == 42 && rows->back().wire_bytes == 54);
    const auto& observed=live_rows->rows.front(); const auto& saved=rows->back();
    CHECK(observed.segment.empty() && !saved.segment.empty() && observed.time_us==saved.time_us && observed.source==saved.source && observed.destination==saved.destination);
    CHECK(observed.protocol==saved.protocol && observed.source_port==saved.source_port && observed.destination_port==saved.destination_port && observed.ip_bytes==saved.ip_bytes && observed.captured_bytes==saved.captured_bytes && observed.wire_bytes==saved.wire_bytes && observed.vlan==saved.vlan);
    live.end_session(); live.set_enabled(false); CHECK(live.snapshot()->rows.empty());
    CHECK(scalar(db,"SELECT count(*) FROM packets")==5);
    std::cout << "Live metadata parity, memory-only identity and completed-PCAP duplicate exclusion: PASS\n";

    CHECK(!rows->at(2).source_port && !rows->at(0).source_port && !rows->at(1).source_port);
    CHECK(scalar(db, "SELECT count(*) FROM packet_details WHERE source_ip='192.168.1.2' AND destination_ip='192.168.1.10'") == 5);
    ks::PacketQuery query; query.protocol = 17; query.address = *ks::parse_ipv4("192.168.1.10");
    rows = ks::query_packets(db, query, error); CHECK(rows && rows->size() == 1 && rows->front().protocol == 17);
    query.port = 443; rows = ks::query_packets(db, query, error); CHECK(rows && rows->size() == 1);
    query.port = 80; rows = ks::query_packets(db, query, error); CHECK(rows && rows->empty());
    query.port.reset(); query.address = *ks::parse_ipv4("192.168.1.11"); rows = ks::query_packets(db, query, error); CHECK(rows && rows->empty());
    // A malformed tail must roll back earlier valid rows in the same transaction.
    {
        std::ofstream f(temp.path / name(2), std::ios::binary); header(f); packet(f, frame()); f.put('x');
    }
    CHECK(import(2) == ks::ImportStatus::invalid); CHECK(scalar(db, "SELECT count(*) FROM packets") == 5);
    CHECK(ks::segment_status(db, name(2), error) == ks::SegmentStatus::absent);
    {
        std::ofstream f(temp.path / name(3), std::ios::binary); header(f, false, true); packet(f, frame(), 200, false, true);
    }
    CHECK(import(3) == ks::ImportStatus::imported); CHECK(result.indexed == 1);
    rows = ks::query_packets(db, {}, error); CHECK(rows && rows->front().time_us == 200123456);
    { std::ofstream f(temp.path / name(4), std::ios::binary); header(f); }
    CHECK(import(4) == ks::ImportStatus::imported && result.indexed == 0);
    { std::ofstream f(temp.path / name(5), std::ios::binary); header(f, true, false, 101); }
    CHECK(import(5) == ks::ImportStatus::invalid);
    { std::ofstream f(temp.path / name(6), std::ios::binary); header(f); for (unsigned i = 0; i < 240; ++i) packet(f, frame(17), 300+i); }
    stop.store(true); CHECK(import(6) == ks::ImportStatus::cancelled); stop.store(false);
    CHECK(ks::segment_status(db, name(6), error) == ks::SegmentStatus::absent);
    CHECK(import(6) == ks::ImportStatus::imported && result.indexed == 240);
    rows = ks::query_packets(db, {}, error); CHECK(rows && rows->size() == 200); query = {}; query.before = rows->back().id;
    rows = ks::query_packets(db, query, error); CHECK(rows && rows->size() == 46);
    CHECK(ks::prune_packets(db, 201000000, error)); CHECK(scalar(db, "SELECT count(*) FROM packets") == 240);
    CHECK(import(1) == ks::ImportStatus::already); CHECK(scalar(db, "SELECT count(*) FROM packets") == 240);
    { std::ofstream f(temp.path / name(7), std::ios::binary); header(f); packet(f, frame(), 100); }
    CHECK(import(7, 201000000) == ks::ImportStatus::imported && result.indexed == 0 && result.skipped == 1);
    CHECK(ks::import_capture(temp.path / name(1), name(1), (temp.path / "missing" / "traffic.sqlite").string(), 0, stop, result, error) == ks::ImportStatus::unavailable);
    const auto partial = temp.path / (name(1) + ".partial"); std::filesystem::copy_file(temp.path / name(1), partial);
    CHECK(ks::import_capture(partial, name(1), db, 0, stop, result, error) == ks::ImportStatus::invalid);
    { std::ofstream f(temp.path / name(8), std::ios::binary); header(f); for (unsigned i = 0; i < 4100; ++i) packet(f, frame(), 100); }
    CHECK(import(8) == ks::ImportStatus::imported && result.indexed == 4100);
    CHECK(ks::prune_packets(db, 201000000, error)); CHECK(scalar(db, "SELECT count(*) FROM packets") == 240);
    CHECK(scalar(db, "SELECT count(*) FROM pragma_foreign_key_check") == 0);
    CHECK(scalar(db, "SELECT count(*) FROM pragma_integrity_check WHERE integrity_check='ok'") == 1);
    // End-to-end native PCAP -> index -> rule match -> exact supporting packet.
    { std::ofstream f(temp.path / name(9), std::ios::binary); header(f); auto legacy = frame(); legacy[36] = 0; legacy[37] = 23; packet(f, legacy, 550); }
    CHECK(import(9) == ks::ImportStatus::imported && result.indexed == 1);
    const auto scope = *ks::Scope::create(*ks::parse_ipv4("192.168.1.35"), 24);
    auto findings = ks::analyze_findings(db, scope, 0, stop, error);
    CHECK(findings && findings->findings.size() == 1 && findings->findings.front().kind == ks::FindingKind::legacy_port);
    query = {}; query.before = findings->findings.front().example_id + 1; query.address = findings->findings.front().source;
    rows = ks::query_packets(db, query, error); CHECK(rows && !rows->empty() && rows->front().id == findings->findings.front().example_id && rows->front().destination_port == 23);
    CHECK(ks::prune_packets(db, 551000000, error)); findings = ks::analyze_findings(db, scope, 0, stop, error); CHECK(findings && !findings->has_data);
    // Migrate the legacy view without rewriting packet or segment tables.
    sqlite3* raw=nullptr; CHECK(sqlite3_open(db.c_str(),&raw)==SQLITE_OK);
    CHECK(sqlite3_exec(raw,"DROP VIEW packet_details; CREATE VIEW packet_details AS SELECT source AS source_ip FROM packets",nullptr,nullptr,nullptr)==SQLITE_OK); sqlite3_close(raw);
    const auto local6=*ks::parse_ipv6("fd77::2"), peer6=*ks::parse_ipv6("fd77::3"), remote6=*ks::parse_ipv6("2001:db8::1");
    const auto name6="capture-00000000-0000-0000-0000-000000000010.pcap";
    {
        std::ofstream f(temp.path / name6,std::ios::binary); header(f); packet(f,frame(),600);
        std::array<std::uint8_t,74> v6{}; v6[12]=0x86; v6[13]=0xdd; v6[14]=0x60; v6[19]=20; v6[20]=6;
        std::copy(peer6.begin(),peer6.end(),v6.begin()+22); std::copy(remote6.begin(),remote6.end(),v6.begin()+38);
        v6[54]=0xc0; v6[55]=1; v6[56]=1; v6[57]=0xbd; // TCP 445
        write_num(f,600); write_num(f,0); write_num(f,74); write_num(f,74);
        f.write(reinterpret_cast<const char*>(v6.data()),static_cast<std::streamsize>(v6.size()));
    }
    CHECK(ks::import_capture(temp.path/name6,name6,db,0,stop,result,error)==ks::ImportStatus::imported && result.indexed==2);
    CHECK(ks::import_capture(temp.path/name6,name6,db,0,stop,result,error)==ks::ImportStatus::already);
    CHECK(scalar(db,"SELECT count(*) FROM packet_details WHERE source_ip='fd77:0000:0000:0000:0000:0000:0000:0003'")==1);
    CHECK(scalar(db,"SELECT count(*) FROM packet_details WHERE source_ip='192.168.1.2'")==1);
    query={}; query.address=peer6; rows=ks::query_packets(db,query,error); CHECK(rows && rows->size()==1 && rows->front().destination==remote6 && rows->front().destination_port==445);
    findings=ks::analyze_findings(db,scope,0,stop,error); CHECK(findings && findings->findings.empty());
    findings=ks::analyze_findings(db,scope,0,stop,error,{{local6,64}}); CHECK(findings && findings->findings.size()==1 && findings->findings.front().kind==ks::FindingKind::external_smb && findings->findings.front().source==peer6);
    CHECK(findings->findings.front().example_id==rows->front().id);
    // Simulate a genuine pre-VLAN index (the old parser accepted only untagged frames).
    CHECK(sqlite3_open(db.c_str(),&raw)==SQLITE_OK);
    CHECK(sqlite3_exec(raw,"DROP VIEW packet_details; ALTER TABLE packets DROP COLUMN vlan; CREATE VIEW packet_details AS SELECT source AS source_ip FROM packets",nullptr,nullptr,nullptr)==SQLITE_OK); sqlite3_close(raw);
    query={}; query.vlan=0; rows=ks::query_packets(db,query,error); CHECK(rows && rows->size()==2);
    const auto old_id=rows->back().id; query.vlan=30; rows=ks::query_packets(db,query,error); CHECK(rows && rows->empty());
    const auto tag_name="capture-00000000-0000-0000-0000-000000000011.pcap";
    {
        std::ofstream f(temp.path/tag_name,std::ios::binary); header(f);
        auto v4=frame(); v4[36]=0; v4[37]=23;
        const auto write_tag=[&](const auto& original,unsigned vid,unsigned wire){
            std::vector<std::uint8_t> v(original.begin(),original.begin()+12);
            v.insert(v.end(),{0x81,0,static_cast<std::uint8_t>(vid>>8),static_cast<std::uint8_t>(vid)}); v.insert(v.end(),original.begin()+12,original.end());
            write_num(f,601); write_num(f,0); write_num(f,static_cast<unsigned>(v.size())); write_num(f,wire+4); f.write(reinterpret_cast<const char*>(v.data()),static_cast<std::streamsize>(v.size()));
        };
        write_tag(v4,30,54); write_tag(v4,31,54); write_tag(v4,0,54);
        std::array<std::uint8_t,74> v6{}; v6[12]=0x86; v6[13]=0xdd; v6[14]=0x60; v6[19]=20; v6[20]=6;
        std::copy(peer6.begin(),peer6.end(),v6.begin()+22); std::copy(remote6.begin(),remote6.end(),v6.begin()+38); v6[57]=23;
        write_tag(v6,30,74);
    }
    CHECK(ks::import_capture(temp.path/tag_name,tag_name,db,0,stop,result,error)==ks::ImportStatus::imported && result.indexed==3 && result.skipped==1);
    CHECK(ks::import_capture(temp.path/tag_name,tag_name,db,0,stop,result,error)==ks::ImportStatus::already);
    query={}; query.vlan=0; rows=ks::query_packets(db,query,error); CHECK(rows && rows->size()==2 && rows->back().id==old_id);
    query.vlan=30; rows=ks::query_packets(db,query,error); CHECK(rows && rows->size()==2 && rows->front().source==peer6 && rows->front().vlan==30u);
    query.vlan=31; rows=ks::query_packets(db,query,error); CHECK(rows && rows->size()==1 && rows->front().vlan==31u);
    CHECK(scalar(db,"SELECT count(*) FROM packet_details WHERE vlan=30")==2);
    CHECK(scalar(db,"SELECT count(*) FROM pragma_integrity_check WHERE integrity_check='ok'")==1);
    const auto extra=ks::parse_monitor_prefixes("30@192.168.1.0/24;30@fd77::/64"); CHECK(extra);
    findings=ks::analyze_findings(db,scope,0,stop,error,{},*extra); CHECK(findings && findings->findings.size()==2);
    for (const auto& found:findings->findings) CHECK(found.vlan==30u);
    std::cout << "Legacy VLAN column migration, tagged PCAP IPv4/IPv6, exact VLAN filter and finding scope: PASS\n";
    std::cout << "Mixed IPv4/IPv6 PCAP import, legacy view upgrade, exact filter, scope and evidence link: PASS\n";
    std::cout << "Actual PCAP import to defensive finding and supporting indexed packet: PASS\n";
    std::cout << "Classic PCAP relational indexing, rollback, duplicate refusal, filters, pagination and retention: PASS\n";
    return 0;
} catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
