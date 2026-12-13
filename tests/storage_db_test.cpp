// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage_db.hpp"
#include "software_history.hpp"
#include "alert_history.hpp"
#include <filesystem>
#include <iostream>
#include <cstdlib>
#include <chrono>
#include <sqlite3.h>
#include <string_view>
namespace {
void check(bool value) { if (!value) std::abort(); }
}
namespace {
std::vector<ks::HistoryEvent> history_fixture() {
    using namespace ks;
    ContinuousDetection detector;
    const auto scope=*Scope::create(*parse_ipv4("10.77.0.1"),24);
    const auto source=*parse_ipv4("10.77.0.20"), destination=*parse_ipv4("10.77.0.50");
    detector.configure_history("00000000-0000-4000-8000-000000000001",1767225600000LL);detector.begin_session(scope);
    for(unsigned idx=0;idx<12u;++idx)detector.observe(PacketMetadata{Packet{source,destination,40,17,0},49152u,22000u+idx,{}},1000);
    for(unsigned idx=0;idx<7u;++idx)detector.observe(PacketMetadata{Packet{source,*parse_ipv4("10.77.0.60")+idx,40,17,0},49152u,22000u,{}},2000);
    detector.end_session();return detector.history_batch();
}
}
int main(int argc,char** argv) {
    namespace fs = std::filesystem;
    if(argc==3 && std::string_view(argv[1])=="--write-history-fixture") {
        const fs::path target=argv[2];
        if(!fs::create_directory(target))return 1;
        std::string error;const auto fixture=history_fixture();
        if(fixture.size()!=3u||!ks::append_alert_history((target/"alert_history.sqlite").string(),fixture,error)){std::cerr<<error<<"\n";return 1;}
        std::cout<<"Wrote three synthetic history alerts; no network activity\n";return 0;
    }
    if(argc!=1)return 1;
    const auto path = fs::temp_directory_path() / ("ks-db-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    check(fs::create_directory(path));
    const auto db = (path / "inventory.sqlite").string();
    std::string error;
    check(ks::save_snapshot(db, "a", {100, "old"}, 0, error));
    check(ks::save_snapshot(db, "b", {200, "other"}, 0, error));
    check(ks::save_snapshot(db, "a", {300, "new"}, 0, error));
    check(ks::save_snapshot(db, "a", {150, "stale"}, 0, error));
    const auto latest = ks::load_snapshot(db, "a", error);
    check(latest && latest->data == "new" && latest->time == 300);
    check(ks::save_snapshot(db, "c", {400, "third"}, 250, error));
    check(!ks::load_snapshot(db, "b", error));
    check(ks::load_snapshot(db, "a", error).has_value());
    check(!ks::save_snapshot((path / "missing" / "db").string(), "a", {500,"x"}, 0, error));
    check(!ks::save_snapshot(db, "a", {500, std::string(2*1024*1024+1,'x')}, 0, error));
    check(ks::prune_snapshots(db, 350, error));
    check(!ks::load_snapshot(db, "a", error));
    check(ks::load_snapshot(db, "c", error).has_value());
    sqlite3* readonly = nullptr;
    check(sqlite3_open_v2(db.c_str(), &readonly, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
    sqlite3_stmt* integrity = nullptr;
    check(sqlite3_prepare_v2(readonly, "PRAGMA integrity_check", -1, &integrity, nullptr) == SQLITE_OK);
    check(sqlite3_step(integrity) == SQLITE_ROW);
    const auto* result = sqlite3_column_text(integrity, 0);
    check(result && std::string_view(reinterpret_cast<const char*>(result)) == "ok");
    check(sqlite3_step(integrity) == SQLITE_DONE);
    check(sqlite3_finalize(integrity) == SQLITE_OK);
    check(sqlite3_close(readonly) == SQLITE_OK);
    std::cout << "SQLite read-only integrity_check: ok\n";
    const auto history=(path / "software.sqlite").string();
    const ks::SoftwareRow first{100,"scan-a-22","10.77.0.2","TCP inspection",22,"Open","SSH","openbsd","openssh","9.2p1","Synthetic SSH banner"};
    auto newer=first;newer.at=200;newer.id="scan-b-22";newer.address="10.77.0.3";newer.version="9.3p1";
    check(ks::save_software(history,"scoped-mac-a",{first},error));
    check(ks::save_software(history,"scoped-mac-a",{newer},error));
    auto page=ks::load_software(history,"scoped-mac-a",{},0);
    check(page.error.empty()&&page.rows.size()==2&&page.rows.front().version=="9.3p1"&&page.rows.back().version=="9.2p1"&&page.rows.front().address=="10.77.0.3");
    check(ks::load_software(history,"scoped-mac-b",{},0).rows.empty());
    auto rollback=newer;rollback.id="new-before-conflict";
    check(!ks::save_software(history,"scoped-mac-a",{rollback,newer},error));
    check(ks::load_software(history,"scoped-mac-a",{},0).rows.size()==2);
    auto malformed=newer;malformed.id="malformed";malformed.evidence=std::string(256*1024+1,'x');
    check(!ks::save_software(history,"scoped-mac-a",{malformed},error));
    malformed=newer;malformed.outcome="Refused";check(!ks::save_software(history,"scoped-mac-a",{malformed},error));
    check(!ks::save_software((path/"missing"/"software.sqlite").string(),"scoped-mac-a",{first},error));
    const ks::SoftwareRow dns{300,"browse-a","10.77.0.3","DNS-SD",0,"Partial / unavailable","DNS-SD",{},{},{},"Synthetic printer advertisement"};
    check(ks::save_software(history,"scoped-mac-a",{dns},error));
    page=ks::load_software(history,"scoped-mac-a",{},0,{"openbsd","openssh"});check(page.error.empty()&&page.rows.size()==2);
    check(ks::load_software(history,"scoped-mac-a",{},0,{"openbsd",""}).error.size()>0);
    std::vector<ks::SoftwareRow> batch;
    for(int i=0;i<45;++i){auto entry=newer;entry.at=400;entry.id="scan-c-"+std::to_string(100+i);batch.push_back(entry);}
    check(ks::save_software(history,"scoped-mac-a",batch,error));
    page=ks::load_software(history,"scoped-mac-a",{},0);check(page.rows.size()==20&&page.more&&page.rows.front().id=="scan-c-144");
    const auto cursor=ks::SoftwareCursor{page.rows.back().at,page.rows.back().id};
    page=ks::load_software(history,"scoped-mac-a",cursor,0);check(page.rows.size()==20&&page.more&&page.rows.front().id=="scan-c-124");
    page=ks::load_software(history,"scoped-mac-a",{page.rows.back().at,page.rows.back().id},0);check(page.rows.size()==8&&!page.more);
    check(ks::load_software(history,"scoped-mac-a",{},350).rows.front().at==400);
    check(ks::prune_software(history,350,error));
    page=ks::load_software(history,"scoped-mac-a",{400,"scan-c-100"},0);check(page.rows.empty()&&page.error.empty());
    std::cout << "Historical software atomic batches, versions, address changes, isolation, exact product filter, pagination and retention: PASS\n";
    const auto ledger=(path/"capture_sessions.sqlite").string();
    check(ks::save_snapshot(ledger,"session:a",{100,"active"},0,error,true));
    check(ks::save_snapshot(ledger,"segment:capture-a.pcap",{110,"session:a"},0,error,true));
    // Wall clock rollback must not lose a session's final state.
    check(ks::save_snapshot(ledger,"session:a",{90,"stopped"},0,error,true));
    check(ks::save_snapshot(ledger,"session:b",{120,"active"},0,error,true));
    auto recent=ks::recent_capture_sessions(ledger,0,error);
    check(error.empty()&&recent.size()==2&&recent.front().data=="active"&&recent.back().data=="stopped");
    check(ks::load_snapshot(ledger,"segment:capture-a.pcap",error)->data=="session:a");
    check(ks::recent_capture_sessions(ledger,100,error).size()==1);
    for(int i=0;i<25;++i) check(ks::save_snapshot(ledger,"session:fixture-"+std::to_string(i),{200+i,"fixture"},0,error,true));
    check(ks::recent_capture_sessions(ledger,0,error).size()==20);
    check(ks::prune_snapshots(ledger,200,error)&&!ks::load_snapshot(ledger,"segment:capture-a.pcap",error));
    check(ks::recent_capture_sessions((path/"missing.sqlite").string(),0,error).empty()&&!error.empty());
    check(!fs::exists(path/"missing.sqlite"));
    std::cout << "Capture checkpoint replacement, segment linkage, bounded history and read-only refusal: PASS\n";
    using ks::IncidentState;
    const auto alerts=(path/"alert_history.sqlite").string();
    auto fixture=history_fixture();check(fixture.size()==3u);
    check(ks::append_alert_history(alerts,fixture,error));
    check(ks::append_alert_history(alerts,fixture,error));
    auto history_view=ks::read_alert_history(alerts);check(history_view.error.empty()&&history_view.rows.size()==3u);
    const auto correlated=history_view.rows.front();check(correlated.constituent_a&&correlated.constituent_b&&correlated.evidence.find("Accepted packet ordinal")!=std::string::npos);
    auto conflict=fixture;conflict.front().started_ms++;check(!ks::append_alert_history(alerts,conflict,error));
    auto forbidden=fixture;forbidden.back().alert.rule=ks::LiveRule::dns_rcode;check(!ks::append_alert_history(alerts,forbidden,error));
    check(!ks::append_alert_history(db,fixture,error));
    check(!ks::transition_incident(alerts,correlated.key,0,IncidentState::resolved,1000,error));
    check(ks::transition_incident(alerts,correlated.key,0,IncidentState::open,1000,error));
    check(!ks::transition_incident(alerts,correlated.key,0,IncidentState::investigating,1001,error));
    check(!ks::delete_history_row(alerts,correlated.key,1,error));
    check(ks::transition_incident(alerts,correlated.key,1,IncidentState::investigating,1001,error));
    check(ks::transition_incident(alerts,correlated.key,2,IncidentState::resolved,1002,error));
    check(ks::transition_incident(alerts,correlated.key,3,IncidentState::open,999,error));
    history_view=ks::read_alert_history(alerts);check(history_view.rows.front().state==IncidentState::open&&history_view.rows.front().version==4);
    auto events=ks::read_incident_events(alerts,correlated.key,error);check(error.empty()&&events.size()==4u&&events.front().sequence==4&&events.front().at==999);
    std::int64_t version=4;for(unsigned idx=0;idx<70u;++idx){check(ks::transition_incident(alerts,correlated.key,version,idx%2u?IncidentState::open:IncidentState::resolved,1003+idx,error));++version;}
    events=ks::read_incident_events(alerts,correlated.key,error);check(events.size()==ks::incident_event_limit&&events.front().sequence==version);
    std::size_t removed{};check(ks::prune_oldest_history(alerts,removed,error)&&removed==2u);
    check(ks::read_alert_history(alerts).rows.size()==1u);check(ks::transition_incident(alerts,correlated.key,version,IncidentState::resolved,2000,error));
    check(ks::delete_history_row(alerts,correlated.key,version+1,error));check(ks::read_incident_events(alerts,correlated.key,error).empty()&&error.empty());
    check(ks::append_alert_history(alerts,fixture,error));auto another=fixture.front();another.session="00000000-0000-4000-8000-000000000002";
    auto mismatched=fixture.front();mismatched.started_ms++;check(!ks::append_alert_history(alerts,{another,mismatched},error));check(ks::read_alert_history(alerts).rows.size()==3u);
    // A small metadata-only cap fixture, not disk-filling stress.
    for(std::size_t idx=3;idx<ks::history_row_limit;){std::vector<ks::HistoryEvent> history_batch;for(;idx<ks::history_row_limit&&history_batch.size()<ks::ContinuousDetection::history_batch_limit;++idx){auto item=fixture.front();item.alert.id=idx+1u;history_batch.push_back(item);}check(ks::append_alert_history(alerts,history_batch,error));}
    auto overflow=fixture.front();overflow.alert.id=ks::history_row_limit+1u;check(!ks::append_alert_history(alerts,{overflow},error));
    history_view=ks::read_alert_history(alerts);check(history_view.rows.size()==ks::history_page_limit&&history_view.more);
    auto older_history=ks::read_alert_history(alerts,history_view.rows.back().key);check(older_history.rows.size()==ks::history_page_limit&&older_history.rows.front().key<history_view.rows.back().key);
    check(ks::prune_oldest_history(alerts,removed,error)&&removed==100u&&ks::append_alert_history(alerts,{overflow},error));
    std::cout<<"Persistent alert identity, atomic retries, privacy refusal, incident transitions/reopen, active protection, retention and pagination: PASS\n";
    fs::remove_all(path);
    std::cout << "SQLite snapshot persistence, monotonic replacement, retention and write refusal: PASS\n";
}
