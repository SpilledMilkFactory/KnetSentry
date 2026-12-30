// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage_db.hpp"
#include "audit_regressions.hpp"
#include "asset_db_regressions.hpp"
#include "software_history.hpp"
#include "alert_history.hpp"
#include "playbook_registry.hpp"
#include "response_actions.hpp"
#include "incident_report.hpp"
#include "security_report.hpp"
#include <filesystem>
#include <algorithm>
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
ks::HistoryEvent case_event(const char* session,ks::LiveRule rule,std::uint64_t id) {
    ks::HistoryEvent event; event.session=session; event.started_ms=1767225600000LL;
    event.alert.id=id; event.alert.rule=rule; event.alert.count=1u; event.alert.rcode=0u;
    ks::LiveEvidence evidence{}; evidence.observation=id; evidence.elapsed_ms=1000;
    evidence.source=*ks::parse_ipv4("10.77.0.20"); evidence.destination=*ks::parse_ipv4("10.77.0.50");
    evidence.vlan=0u; evidence.transport=6u; evidence.port=443u; evidence.application=false;
    event.alert.first=evidence; event.alert.last=evidence;
    return event;
}
}
int main(int argc,char** argv) {
    namespace fs = std::filesystem;
    if(argc==3&&std::string_view(argv[1])=="--write-asset-fixture") {
        const fs::path target=argv[2];if(!fs::create_directory(target))return 1;
        const auto now=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        std::string error;const auto rows=asset_fixture(now-600000);
        if(!ks::assets::append((target/"asset_history.sqlite").string(),rows,now,error)){std::cerr<<error<<'\n';return 1;}
        std::cout<<"Wrote ten synthetic scoped observations; no network activity\n";return 0;
    }
    if(argc==3 && (std::string_view(argv[1])=="--write-history-fixture"||std::string_view(argv[1])=="--write-correlation-fixture"||std::string_view(argv[1])=="--write-timeline-fixture")) {
        const fs::path target=argv[2];
        if(!fs::create_directory(target))return 1;
        std::string error;const auto fixture=history_fixture();
        if(fixture.size()!=3u||!ks::append_alert_history((target/"alert_history.sqlite").string(),fixture,error)){std::cerr<<error<<"\n";return 1;}
        if(std::string_view(argv[1])!="--write-history-fixture") {
            const ks::SoftwareRow prior{1767225599000LL,"correlation-prior-22","10.77.0.20","TCP inspection",22,"Open","SSH","openbsd","openssh","9.2p1","Synthetic historical response"};
            auto later=prior;later.at=1767225605000LL;later.id="correlation-later-22";later.version="9.3p1";
            const std::string key="02:00:00:00:00:01|10.77.0.0/24|02:00:00:00:00:20";
            const auto db=(target/"software.sqlite").string();
            if(!ks::save_software(db,key,{prior},error)||!ks::save_software(db,key,{later},error)){std::cerr<<error<<"\n";return 1;}
            std::cout<<"Wrote synthetic prior and later software claims; no network activity\n";
        }
        if(std::string_view(argv[1])=="--write-timeline-fixture"){
            const auto db=(target/"alert_history.sqlite").string();const auto rows=ks::read_alert_history(db);
            const auto it=std::find_if(rows.rows.begin(),rows.rows.end(),[](const auto& row){return row.constituent_a&&row.constituent_b;});
            if(it==rows.rows.end()||!ks::transition_incident(db,it->key,0,ks::IncidentState::open,1767225603000LL,error)||!ks::transition_incident(db,it->key,1,ks::IncidentState::investigating,1767225602500LL,error)){std::cerr<<error<<'\n';return 1;}
            const auto ledger=(target/"capture_sessions.sqlite").string();
            if(!ks::save_snapshot(ledger,"session:00000000-0000-4000-8000-000000000001",{1767225604000LL,R"({"session_id":"00000000-0000-4000-8000-000000000001","checkpoint_utc":"2026-01-01T00:00:04.000Z","state":"stopped","provenance_gap":false})"},0,error,true)){std::cerr<<error<<'\n';return 1;}
        }
        std::cout<<"Wrote three synthetic history alerts; no network activity\n";return 0;
    }
    if(argc!=1)return 1;
    const auto path = fs::temp_directory_path() / ("ks-db-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    check(fs::create_directory(path));
    asset_db_regressions(path);
    std::cout << "Scoped asset history SQLite, duplicate/expiry/conflict, rollback, pagination, quotas and clear: PASS\n";
    audit_regressions(path);
    std::cout << "Operational journal, immutable baselines, quotas, protected retention and interrupted writes: PASS\n";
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
    // Provenance segment claims: bounded json_extract lookup, ambiguity and malformed rows.
    {
        const auto provenance=(path / "provenance.sqlite").string();
        const auto session="00000000-0000-4000-8000-000000000031";
        check(ks::save_snapshot(provenance,"segment:capture-00000000-0000-4000-8000-000000000041.pcap",{100,R"({"session_id":"00000000-0000-4000-8000-000000000031","completed_pcap":"capture-00000000-0000-4000-8000-000000000041.pcap","finalized_utc":"2026-01-01T00:00:01.000Z"})"},0,error));
        check(ks::save_snapshot(provenance,"session:00000000-0000-4000-8000-000000000031",{200,R"({"session_id":"00000000-0000-4000-8000-000000000031","state":"stopped"})"},0,error));
        check(ks::save_snapshot(provenance,"segment:capture-00000000-0000-4000-8000-000000000042.pcap",{300,"not json at all"},0,error));
        auto claims=ks::segment_scopes_for_session(provenance,session,error);
        check(error.empty()&&claims.size()==1u&&claims.front()=="segment:capture-00000000-0000-4000-8000-000000000041.pcap");
        check(ks::save_snapshot(provenance,"segment:capture-00000000-0000-4000-8000-000000000043.pcap",{400,R"({"session_id":"00000000-0000-4000-8000-000000000031","completed_pcap":"capture-00000000-0000-4000-8000-000000000043.pcap"})"},0,error));
        claims=ks::segment_scopes_for_session(provenance,session,error);
        check(error.empty()&&claims.size()==2u&&claims.front()=="segment:capture-00000000-0000-4000-8000-000000000043.pcap");
        claims=ks::segment_scopes_for_session(provenance,"00000000-0000-4000-8000-000000000099",error);
        check(error.empty()&&claims.empty());
        claims=ks::segment_scopes_for_session(provenance,"short",error);
        check(claims.empty()&&!error.empty());
        std::cout << "Provenance segment claims, ambiguity and malformed-row isolation: PASS\n";
    }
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
    const auto association_db=(path/"association.sqlite").string();
    const std::string association_key="02:00:00:00:00:01|10.77.0.0/24|02:00:00:00:00:02";
    const std::string other_key="02:00:00:00:00:03|10.77.0.0/24|02:00:00:00:00:04";
    const std::int64_t reference=ks::association_age_ms+5000;
    auto prior=first;prior.at=reference-1000;prior.id="prior";
    auto later=prior;later.at=reference+1;later.id="later";
    auto expired=prior;expired.at=reference-ks::association_age_ms-1;expired.id="expired";
    auto second_key=prior;second_key.id="other-key";
    auto wrong_ip=prior;wrong_ip.address="10.77.0.3";wrong_ip.id="different-address";
    auto invalid_key=prior;invalid_key.id="bad-key";
    check(ks::save_software(association_db,association_key,{prior},error));
    check(ks::save_software(association_db,association_key,{later},error));
    check(ks::save_software(association_db,association_key,{expired},error));
    check(ks::save_software(association_db,other_key,{second_key},error));
    check(ks::save_software(association_db,association_key,{wrong_ip},error));
    check(ks::save_software(association_db,"unscoped",{invalid_key},error));
    const ks::ObservationAnchor anchor{*ks::parse_address(prior.address),*ks::parse_address("192.0.2.10"),0,reference};
    auto association=ks::load_observation_candidates(association_db,anchor,0);
    check(association.error.empty()&&association.partial&&association.rows.size()==2u);
    check(association.rows[0].scoped_key!=association.rows[1].scoped_key&&association.rows[0].row.at==prior.at&&association.rows[1].row.at==prior.at);
    check(ks::load_observation_candidates(association_db,anchor,reference).rows.empty());
    auto tagged=anchor;tagged.vlan=30;check(!ks::load_observation_candidates(association_db,tagged,0).error.empty());
    auto ipv6_anchor=anchor;ipv6_anchor.source=*ks::parse_address("fd00::1");check(!ks::load_observation_candidates(association_db,ipv6_anchor,0).error.empty());
    auto unknown=anchor;unknown.at_ms=0;check(!ks::load_observation_candidates(association_db,unknown,0).error.empty());
    check(!ks::observation_time(0,1)&&!ks::observation_time(1,UINT64_MAX)&&ks::observation_time(100,20)==120);
    const auto missing_association=(path/"missing-association.sqlite").string();
    check(!ks::load_observation_candidates(missing_association,anchor,0).error.empty()&&!fs::exists(missing_association));
    std::vector<ks::SoftwareRow> many_associations;
    for(unsigned idx=0;idx<25u;++idx){auto item=prior;item.id="candidate-"+std::to_string(idx);many_associations.push_back(std::move(item));}
    check(ks::save_software(association_db,association_key,many_associations,error));
    association=ks::load_observation_candidates(association_db,anchor,0);
    check(association.error.empty()&&association.partial&&association.rows.size()<=ks::association_limit);
    std::cout<<"Historical address candidate time/scope/retention isolation, ambiguous keys and bounded read-only lookup: PASS\n";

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
    check(ks::audit::no_active_incidents(alerts,error));
    check(ks::transition_incident(alerts,correlated.key,0,IncidentState::open,1000,error));
    check(!ks::audit::no_active_incidents(alerts,error));
    check(!ks::transition_incident(alerts,correlated.key,0,IncidentState::investigating,1001,error));
    check(!ks::delete_history_row(alerts,correlated.key,1,error));
    check(ks::transition_incident(alerts,correlated.key,1,IncidentState::investigating,1001,error));
    check(ks::transition_incident(alerts,correlated.key,2,IncidentState::resolved,1002,error));
    check(ks::audit::no_active_incidents(alerts,error));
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

    // M11.1 incident case management: severity defaults, validated case-field updates, v1->v6 migration.
    {
        const auto cases=(path/"incident_cases.sqlite").string();
        const auto legacy_event=case_event("00000000-0000-4000-8000-000000000011",ks::LiveRule::legacy,1u);
        const auto ports_event=case_event("00000000-0000-4000-8000-000000000011",ks::LiveRule::tcp_ports,2u);
        check(ks::append_alert_history(cases,{legacy_event,ports_event},error));
        auto cases_view=ks::read_alert_history(cases);
        check(cases_view.error.empty()&&cases_view.rows.size()==2u);
        const ks::HistoryRow* legacy_row=nullptr;const ks::HistoryRow* ports_row=nullptr;
        for(const auto& row:cases_view.rows){if(row.alert_id==1u)legacy_row=&row;if(row.alert_id==2u)ports_row=&row;}
        check(legacy_row&&ports_row);
        check(legacy_row->severity==ks::IncidentSeverity::low);    // legacy rule level Information -> Low
        check(ports_row->severity==ks::IncidentSeverity::medium);  // tcp_ports level Review -> Medium
        check(legacy_row->owner.empty()&&legacy_row->description.empty()&&legacy_row->updated_ms==0);
        const auto key=ports_row->key;const auto version=ports_row->version;
        check(ks::update_incident_fields(cases,key,version,ks::IncidentSeverity::critical,"analyst-1","Confirmed port scan",1767225700000LL,error));
        cases_view=ks::read_alert_history(cases);
        const ks::HistoryRow* updated=nullptr;for(const auto& row:cases_view.rows)if(row.key==key)updated=&row;
        check(updated&&updated->severity==ks::IncidentSeverity::critical&&updated->owner=="analyst-1"&&updated->description=="Confirmed port scan"&&updated->updated_ms==1767225700000LL&&updated->version==version+1);
        check(!ks::update_incident_fields(cases,key,version,ks::IncidentSeverity::high,"analyst-2","stale",1767225701000LL,error));
        check(!ks::update_incident_fields(cases,key,version+1,ks::IncidentSeverity::high,std::string(65,'a'),"x",1767225701000LL,error));
        check(!ks::update_incident_fields(cases,key,version+1,ks::IncidentSeverity::high,"analyst","line\nbreak",1767225701000LL,error));
        check(!ks::update_incident_fields(cases,key,version+1,static_cast<ks::IncidentSeverity>(9),"analyst","x",1767225701000LL,error));
        check(!ks::update_incident_fields(cases,0,version+1,ks::IncidentSeverity::high,"analyst","x",1767225701000LL,error));
        check(std::string(ks::incident_severity_title(ks::IncidentSeverity::critical))=="Critical");
        check(!ks::transition_incident(cases,key,version+1,ks::IncidentState::resolved,1767225702000LL,error));
        check(ks::transition_incident(cases,key,version+1,ks::IncidentState::open,1767225702000LL,error));
        // v1 -> v6 migration: build a version-1 database with the original schema.
        const auto legacy_db=(path/"incident_v1.sqlite").string();
        {
            sqlite3* raw=nullptr;check(sqlite3_open(legacy_db.c_str(),&raw)==SQLITE_OK);
            const char* v1_schema="CREATE TABLE alert_history(id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL, alert_id INTEGER NOT NULL, started_ms INTEGER NOT NULL, "
                "rule TEXT NOT NULL, source TEXT NOT NULL, destination TEXT NOT NULL, vlan INTEGER NOT NULL, transport INTEGER NOT NULL, "
                "threshold_count INTEGER NOT NULL, elapsed_ms INTEGER NOT NULL, evidence TEXT NOT NULL, constituent_a INTEGER NOT NULL, constituent_b INTEGER NOT NULL, "
                "state INTEGER NOT NULL DEFAULT 0 CHECK(state BETWEEN 0 AND 3), version INTEGER NOT NULL DEFAULT 0, UNIQUE(session,alert_id));"
                "CREATE TABLE incident_events(alert_key INTEGER NOT NULL REFERENCES alert_history(id) ON DELETE CASCADE, "
                "sequence INTEGER NOT NULL, at_ms INTEGER NOT NULL, state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 3), PRIMARY KEY(alert_key,sequence));"
                "INSERT INTO alert_history(session,alert_id,started_ms,rule,source,destination,vlan,transport,threshold_count,elapsed_ms,evidence,constituent_a,constituent_b,state,version) "
                "VALUES('00000000-0000-4000-8000-000000000012',7,1767225600000,'Legacy service-port traffic','10.77.0.20','10.77.0.50',0,6,1,1000,"
                "'Accepted packet ordinal 1 at 1000 ms: 10.77.0.20 -> 10.77.0.50, destination port 23',0,0,0,0);"
                "PRAGMA application_id=1263741000; PRAGMA user_version=1;";
            char* err=nullptr;check(sqlite3_exec(raw,v1_schema,nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        auto v1_view=ks::read_alert_history(legacy_db); // read-only open must not migrate
        check(v1_view.error.empty()&&v1_view.rows.size()==1u);
        check(v1_view.rows.front().severity==ks::IncidentSeverity::medium&&v1_view.rows.front().owner.empty()&&v1_view.rows.front().description.empty()&&v1_view.rows.front().updated_ms==0);
        {
            sqlite3* raw=nullptr;check(sqlite3_open_v2(legacy_db.c_str(),&raw,SQLITE_OPEN_READONLY,nullptr)==SQLITE_OK);
            sqlite3_stmt* stmt=nullptr;check(sqlite3_prepare_v2(raw,"PRAGMA user_version",-1,&stmt,nullptr)==SQLITE_OK);
            check(sqlite3_step(stmt)==SQLITE_ROW&&sqlite3_column_int(stmt,0)==1);sqlite3_finalize(stmt);check(sqlite3_close(raw)==SQLITE_OK);
        }
        const auto v1_key=v1_view.rows.front().key;
        check(ks::update_incident_fields(legacy_db,v1_key,0,ks::IncidentSeverity::high,"analyst-7","Migrated case",1767225800000LL,error));
        auto v2_view=ks::read_alert_history(legacy_db);
        check(v2_view.error.empty()&&v2_view.rows.size()==1u);
        check(v2_view.rows.front().rule=="Legacy service-port traffic"&&v2_view.rows.front().source=="10.77.0.20"&&v2_view.rows.front().alert_id==7u);
        check(v2_view.rows.front().severity==ks::IncidentSeverity::high&&v2_view.rows.front().owner=="analyst-7"&&v2_view.rows.front().description=="Migrated case"&&v2_view.rows.front().updated_ms==1767225800000LL&&v2_view.rows.front().version==1);
        {
            sqlite3* raw=nullptr;check(sqlite3_open_v2(legacy_db.c_str(),&raw,SQLITE_OPEN_READONLY,nullptr)==SQLITE_OK);
            sqlite3_stmt* stmt=nullptr;check(sqlite3_prepare_v2(raw,"PRAGMA user_version",-1,&stmt,nullptr)==SQLITE_OK);
            check(sqlite3_step(stmt)==SQLITE_ROW&&sqlite3_column_int(stmt,0)==6);sqlite3_finalize(stmt);check(sqlite3_close(raw)==SQLITE_OK);
        }
        check(ks::transition_incident(legacy_db,v1_key,1,ks::IncidentState::open,1767225900000LL,error));
        check(!ks::audit::no_active_incidents(legacy_db,error)); // open incident holds automatic raw deletion
        std::cout<<"Incident case fields, severity defaults, validated updates and v1->v6 schema migration: PASS\n";
    }

    // M11.2 evidence association and preservation: provenance + integrity snapshots, custody holds, v2->v6 migration.
    {
        const auto evidence_db=(path/"incident_evidence.sqlite").string();
        const auto segment="capture-00000000-0000-4000-8000-000000000021.pcap";
        const auto segment_b="capture-00000000-0000-4000-8000-000000000022.pcap";
        check(ks::append_alert_history(evidence_db,{case_event("00000000-0000-4000-8000-000000000013",ks::LiveRule::tcp_ports,3u)},error));
        auto view=ks::read_alert_history(evidence_db);
        check(view.error.empty()&&view.rows.size()==1u);
        const auto key=view.rows.front().key;
        const auto digest=std::string(64,'a');
        check(ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,7,1767226000000LL,digest,1000,1,true,error));
        check(ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::segment_artifact,segment,0,1767226001000LL,"",0,0,false,error));
        auto rows=ks::read_incident_evidence(evidence_db,key,error);
        check(error.empty()&&rows.size()==2u);
        check(rows[0].kind==ks::EvidenceKind::packet_record&&rows[0].segment==segment&&rows[0].ordinal==7&&rows[0].added_ms==1767226000000LL&&rows[0].digest==digest&&rows[0].bytes==1000&&rows[0].check_state==1&&rows[0].pinned);
        check(rows[1].kind==ks::EvidenceKind::segment_artifact&&rows[1].ordinal==0&&rows[1].digest.empty()&&rows[1].bytes==0&&rows[1].check_state==0&&!rows[1].pinned);
        check(std::string(ks::incident_evidence_kind_title(ks::EvidenceKind::packet_record))=="Packet record");
        check(std::string(ks::incident_evidence_kind_title(ks::EvidenceKind::segment_artifact))=="Segment artifact");
        // duplicate and invalid associations are refused
        check(!ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,7,1767226002000LL,digest,1000,1,true,error));
        check(!ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,"capture-x.pcap",7,1767226002000LL,"",0,0,false,error));
        check(!ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,0,1767226002000LL,"",0,0,false,error));
        check(!ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::segment_artifact,segment,5,1767226002000LL,"",0,0,false,error));
        check(!ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,8,1767226002000LL,std::string(63,'a'),1000,1,false,error));
        check(!ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,8,1767226002000LL,std::string(64,'g'),1000,1,false,error));
        check(!ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,8,1767226002000LL,digest,10,1,false,error));
        check(!ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,8,1767226002000LL,digest,1000,5,false,error));
        check(!ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,8,1767226002000LL,"",0,0,true,error));
        check(!ks::associate_incident_evidence(evidence_db,0,ks::EvidenceKind::packet_record,segment,8,1767226002000LL,"",0,0,false,error));
        check(!ks::associate_incident_evidence(evidence_db,9999,ks::EvidenceKind::packet_record,segment,8,1767226002000LL,"",0,0,false,error));
        check(!ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,8,0,"",0,0,false,error));
        // per-incident bound: 64 associations maximum
        for(std::int64_t ord=8;ord<70;++ord)check(ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,ord,1767226003000LL+ord,"",0,0,false,error));
        rows=ks::read_incident_evidence(evidence_db,key,error);
        check(error.empty()&&rows.size()==ks::incident_evidence_limit);
        check(!ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,70,1767226004000LL,"",0,0,false,error));
        // removal is explicit; removing a missing association is refused
        check(ks::remove_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,7,error));
        check(!ks::remove_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment,7,error));
        rows=ks::read_incident_evidence(evidence_db,key,error);
        check(error.empty()&&rows.size()==ks::incident_evidence_limit-1u);
        auto bad_read=ks::read_incident_evidence(evidence_db,0,error);
        check(bad_read.empty()&&!error.empty());
        // custody hold: any association naming a segment holds it while the incident is active
        check(ks::associate_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment_b,3,1767226005000LL,"",0,0,false,error));
        check(!ks::audit::segment_incident_hold(evidence_db,segment,error)&&!ks::audit::segment_incident_hold(evidence_db,segment_b,error));
        check(ks::transition_incident(evidence_db,key,0,ks::IncidentState::open,1767226010000LL,error));
        check(ks::audit::segment_incident_hold(evidence_db,segment,error));
        check(ks::audit::segment_incident_hold(evidence_db,segment_b,error));
        check(ks::transition_incident(evidence_db,key,1,ks::IncidentState::resolved,1767226011000LL,error));
        check(!ks::audit::segment_incident_hold(evidence_db,segment,error)&&!ks::audit::segment_incident_hold(evidence_db,segment_b,error));
        check(ks::transition_incident(evidence_db,key,2,ks::IncidentState::open,1767226012000LL,error));
        check(ks::audit::segment_incident_hold(evidence_db,segment_b,error));
        check(ks::remove_incident_evidence(evidence_db,key,ks::EvidenceKind::packet_record,segment_b,3,error));
        check(!ks::audit::segment_incident_hold(evidence_db,segment_b,error));
        check(ks::audit::segment_incident_hold(evidence_db,"bad",error)&&!error.empty());
        check(ks::audit::segment_incident_hold((path/"missing-history.sqlite").string(),segment,error)&&!error.empty());
        // deleting the incident row cascades its associations
        check(ks::transition_incident(evidence_db,key,3,ks::IncidentState::resolved,1767226013000LL,error));
        check(ks::delete_history_row(evidence_db,key,4,error));
        rows=ks::read_incident_evidence(evidence_db,key,error);
        check(error.empty()&&rows.empty());
        check(!ks::audit::segment_incident_hold(evidence_db,segment,error));
        // v2 -> v6 migration: build a version-2 database with the case-field schema.
        const auto v2_db=(path/"incident_evidence_v2.sqlite").string();
        {
            sqlite3* raw=nullptr;check(sqlite3_open(v2_db.c_str(),&raw)==SQLITE_OK);
            const char* v2_schema="CREATE TABLE alert_history(id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL, alert_id INTEGER NOT NULL, started_ms INTEGER NOT NULL, "
                "rule TEXT NOT NULL, source TEXT NOT NULL, destination TEXT NOT NULL, vlan INTEGER NOT NULL, transport INTEGER NOT NULL, "
                "threshold_count INTEGER NOT NULL, elapsed_ms INTEGER NOT NULL, evidence TEXT NOT NULL, constituent_a INTEGER NOT NULL, constituent_b INTEGER NOT NULL, "
                "state INTEGER NOT NULL DEFAULT 0 CHECK(state BETWEEN 0 AND 3), version INTEGER NOT NULL DEFAULT 0, "
                "severity INTEGER NOT NULL DEFAULT 1 CHECK(severity BETWEEN 0 AND 3), owner TEXT NOT NULL DEFAULT '', "
                "description TEXT NOT NULL DEFAULT '', updated_ms INTEGER NOT NULL DEFAULT 0, UNIQUE(session,alert_id));"
                "CREATE TABLE incident_events(alert_key INTEGER NOT NULL REFERENCES alert_history(id) ON DELETE CASCADE, "
                "sequence INTEGER NOT NULL, at_ms INTEGER NOT NULL, state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 3), PRIMARY KEY(alert_key,sequence));"
                "INSERT INTO alert_history(session,alert_id,started_ms,rule,source,destination,vlan,transport,threshold_count,elapsed_ms,evidence,constituent_a,constituent_b,state,version,severity,owner,description,updated_ms) "
                "VALUES('00000000-0000-4000-8000-000000000014',9,1767225600000,'Many TCP destination ports','10.77.0.20','10.77.0.50',0,6,2,1000,"
                "'Accepted packet ordinal 1 at 1000 ms: 10.77.0.20 -> 10.77.0.50, destination port 443',0,0,0,0,2,'analyst-3','Prior case',1767225500000);"
                "PRAGMA application_id=1263741000; PRAGMA user_version=2;";
            char* err=nullptr;check(sqlite3_exec(raw,v2_schema,nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        auto v2_view=ks::read_alert_history(v2_db);
        check(v2_view.error.empty()&&v2_view.rows.size()==1u&&v2_view.rows.front().owner=="analyst-3");
        const auto v2_key=v2_view.rows.front().key;
        auto v2_rows=ks::read_incident_evidence(v2_db,v2_key,error);
        check(error.empty()&&v2_rows.empty()); // no association table before schema v3
        check(!ks::audit::segment_incident_hold(v2_db,segment,error));
        {
            sqlite3* raw=nullptr;check(sqlite3_open_v2(v2_db.c_str(),&raw,SQLITE_OPEN_READONLY,nullptr)==SQLITE_OK);
            sqlite3_stmt* stmt=nullptr;check(sqlite3_prepare_v2(raw,"PRAGMA user_version",-1,&stmt,nullptr)==SQLITE_OK);
            check(sqlite3_step(stmt)==SQLITE_ROW&&sqlite3_column_int(stmt,0)==2);sqlite3_finalize(stmt);check(sqlite3_close(raw)==SQLITE_OK);
        }
        check(ks::associate_incident_evidence(v2_db,v2_key,ks::EvidenceKind::segment_artifact,segment,0,1767226100000LL,"",0,0,false,error)); // write migrates
        {
            sqlite3* raw=nullptr;check(sqlite3_open_v2(v2_db.c_str(),&raw,SQLITE_OPEN_READONLY,nullptr)==SQLITE_OK);
            sqlite3_stmt* stmt=nullptr;check(sqlite3_prepare_v2(raw,"PRAGMA user_version",-1,&stmt,nullptr)==SQLITE_OK);
            check(sqlite3_step(stmt)==SQLITE_ROW&&sqlite3_column_int(stmt,0)==6);sqlite3_finalize(stmt);check(sqlite3_close(raw)==SQLITE_OK);
        }
        auto v3_view=ks::read_alert_history(v2_db);
        check(v3_view.error.empty()&&v3_view.rows.size()==1u&&v3_view.rows.front().rule=="Many TCP destination ports"&&v3_view.rows.front().owner=="analyst-3"&&v3_view.rows.front().description=="Prior case");
        auto v3_rows=ks::read_incident_evidence(v2_db,v2_key,error);
        check(error.empty()&&v3_rows.size()==1u&&v3_rows.front().kind==ks::EvidenceKind::segment_artifact&&v3_rows.front().segment==segment);
        std::cout<<"Incident evidence associations, integrity snapshots, custody holds and v2->v6 schema migration: PASS\n";
    }

    // M11.3 incident timelines and analyst notes: multi-line notes, attribution, case-edit history, unified timeline, v3->v6 migration.
    {
        const auto timeline_db=(path/"incident_timeline.sqlite").string();
        const auto segment="capture-00000000-0000-4000-8000-000000000051.pcap";
        check(ks::append_alert_history(timeline_db,{case_event("00000000-0000-4000-8000-000000000015",ks::LiveRule::tcp_ports,4u)},error));
        auto view=ks::read_alert_history(timeline_db);
        check(view.error.empty()&&view.rows.size()==1u);
        const auto key=view.rows.front().key;
        // notes: multi-line body, author claim, sequence allocation
        check(ks::add_incident_note(timeline_db,key,"analyst-1","First line\nSecond line",1767226200000LL,error));
        check(ks::add_incident_note(timeline_db,key,"","Unattributed note",1767226201000LL,error));
        auto notes=ks::read_incident_notes(timeline_db,key,error);
        check(error.empty()&&notes.size()==2u);
        check(notes[0].sequence==2&&notes[0].author.empty()&&notes[0].body=="Unattributed note"&&notes[0].at_ms==1767226201000LL);
        check(notes[1].sequence==1&&notes[1].author=="analyst-1"&&notes[1].body=="First line\nSecond line");
        // invalid notes are refused
        check(!ks::add_incident_note(timeline_db,key,"analyst-1","",1767226202000LL,error));
        check(!ks::add_incident_note(timeline_db,key,"analyst-1",std::string(2049,'x'),1767226202000LL,error));
        check(!ks::add_incident_note(timeline_db,key,"analyst-1","line\rbreak",1767226202000LL,error));
        check(!ks::add_incident_note(timeline_db,key,"analyst-1","tab\there",1767226202000LL,error));
        check(!ks::add_incident_note(timeline_db,key,std::string(65,'a'),"body",1767226202000LL,error));
        check(!ks::add_incident_note(timeline_db,key,"ane\nalyst","body",1767226202000LL,error));
        check(!ks::add_incident_note(timeline_db,0,"analyst-1","body",1767226202000LL,error));
        check(!ks::add_incident_note(timeline_db,9999,"analyst-1","body",1767226202000LL,error));
        check(!ks::add_incident_note(timeline_db,key,"analyst-1","body",0,error));
        // note bound: 128 per incident, no automatic pruning of analyst content
        for(int i=0;i<126;++i)check(ks::add_incident_note(timeline_db,key,"analyst-1","bound note",1767226203000LL+i,error));
        notes=ks::read_incident_notes(timeline_db,key,error);
        check(error.empty()&&notes.size()==ks::incident_note_limit);
        check(!ks::add_incident_note(timeline_db,key,"analyst-1","one too many",1767226204000LL,error));
        // deletion is explicit; deleting a missing note is refused
        check(ks::delete_incident_note(timeline_db,key,1,error));
        check(!ks::delete_incident_note(timeline_db,key,1,error));
        check(!ks::delete_incident_note(timeline_db,key,999,error));
        check(!ks::delete_incident_note(timeline_db,0,1,error));
        notes=ks::read_incident_notes(timeline_db,key,error);
        check(error.empty()&&notes.size()==ks::incident_note_limit-1u);
        // case-edit history: previous and new values recorded from v4 forward
        check(ks::update_incident_fields(timeline_db,key,0,ks::IncidentSeverity::critical,"analyst-1","Confirmed port scan",1767226210000LL,error));
        check(ks::update_incident_fields(timeline_db,key,1,ks::IncidentSeverity::critical,"analyst-2","Confirmed port scan",1767226211000LL,error));
        check(ks::update_incident_fields(timeline_db,key,2,ks::IncidentSeverity::critical,"analyst-2","Confirmed port scan",1767226212000LL,error));
        check(!ks::update_incident_fields(timeline_db,key,1,ks::IncidentSeverity::low,"x","y",1767226213000LL,error));
        auto timeline=ks::read_incident_timeline(timeline_db,key,error);
        check(error.empty());
        std::size_t activity_count=0;bool saw_severity=false,saw_owner=false,saw_noop=false;
        for(const auto& e:timeline)if(e.kind==ks::TimelineKind::case_fields_updated){++activity_count;
            if(e.summary.find("severity Medium->Critical")!=std::string::npos)saw_severity=true;
            if(e.summary.find("owner unassigned->analyst-1")!=std::string::npos)saw_owner=true;
            if(e.summary=="no field changes")saw_noop=true;}
        check(activity_count==3u&&saw_severity&&saw_owner&&saw_noop);
        // transition + association join the unified timeline
        check(ks::transition_incident(timeline_db,key,3,ks::IncidentState::open,1767226220000LL,error));
        check(ks::associate_incident_evidence(timeline_db,key,ks::EvidenceKind::segment_artifact,segment,0,1767226230000LL,"",0,0,false,error));
        timeline=ks::read_incident_timeline(timeline_db,key,error);
        check(error.empty()&&timeline.size()==132u);
        check(timeline.front().kind==ks::TimelineKind::evidence_association&&timeline.front().at_ms==1767226230000LL);
        check(timeline.back().kind==ks::TimelineKind::note&&timeline.back().at_ms==1767226201000LL);
        std::size_t transitions=0,note_entries=0,associations=0;
        for(const auto& e:timeline){
            if(e.kind==ks::TimelineKind::transition){++transitions;check(e.state==ks::IncidentState::open);}
            else if(e.kind==ks::TimelineKind::note)++note_entries;
            else if(e.kind==ks::TimelineKind::evidence_association){++associations;check(e.segment==segment&&e.evidence_kind==ks::EvidenceKind::segment_artifact);}
        }
        check(transitions==1u&&note_entries==127u&&associations==1u);
        for(std::size_t i=1;i<timeline.size();++i)check(timeline[i-1].at_ms>=timeline[i].at_ms);
        check(std::string(ks::incident_timeline_kind_title(ks::TimelineKind::note))=="Analyst note");
        check(std::string(ks::incident_timeline_kind_title(ks::TimelineKind::case_fields_updated))=="Case fields updated");
        // read-back validation fails closed on tampered rows
        {
            sqlite3* raw=nullptr;check(sqlite3_open(timeline_db.c_str(),&raw)==SQLITE_OK);
            std::string sql="UPDATE incident_notes SET body='' WHERE incident_key=";
            sql+=std::to_string(key);sql+=" AND sequence=2";
            char* err=nullptr;check(sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        auto tampered=ks::read_incident_notes(timeline_db,key,error);
        check(tampered.empty()&&!error.empty());
        {
            sqlite3* raw=nullptr;check(sqlite3_open(timeline_db.c_str(),&raw)==SQLITE_OK);
            std::string sql="UPDATE incident_notes SET body='Unattributed note' WHERE incident_key=";
            sql+=std::to_string(key);sql+=" AND sequence=2";
            char* err=nullptr;check(sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        notes=ks::read_incident_notes(timeline_db,key,error);
        check(error.empty()&&notes.size()==ks::incident_note_limit-1u);
        // simulate a v3 database: drop the v4+ tables and rewind the version
        {
            sqlite3* raw=nullptr;check(sqlite3_open(timeline_db.c_str(),&raw)==SQLITE_OK);
            char* err=nullptr;
            check(sqlite3_exec(raw,"DROP TABLE incident_notes; DROP TABLE incident_activity; DROP TABLE incident_playbooks; DROP TABLE incident_playbook_progress; DROP TABLE incident_response_log; PRAGMA user_version=3;",nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        notes=ks::read_incident_notes(timeline_db,key,error);
        check(error.empty()&&notes.empty());
        timeline=ks::read_incident_timeline(timeline_db,key,error);
        check(error.empty()&&timeline.size()==2u);
        check(timeline[0].kind==ks::TimelineKind::evidence_association&&timeline[1].kind==ks::TimelineKind::transition);
        // the next write migrates v3 -> v6 transactionally
        check(ks::add_incident_note(timeline_db,key,"analyst-9","post-migration note",1767226240000LL,error));
        notes=ks::read_incident_notes(timeline_db,key,error);
        check(error.empty()&&notes.size()==1u&&notes.front().body=="post-migration note");
        {
            sqlite3* raw=nullptr;check(sqlite3_open_v2(timeline_db.c_str(),&raw,SQLITE_OPEN_READONLY,nullptr)==SQLITE_OK);
            sqlite3_stmt* stmt=nullptr;check(sqlite3_prepare_v2(raw,"PRAGMA user_version",-1,&stmt,nullptr)==SQLITE_OK);
            check(sqlite3_step(stmt)==SQLITE_ROW&&sqlite3_column_int(stmt,0)==6);sqlite3_finalize(stmt);check(sqlite3_close(raw)==SQLITE_OK);
        }
        std::cout<<"Incident notes, case-edit history, unified timeline and v3->v6 schema migration: PASS\n";
    }

    // M11.4 response playbooks: registry integrity, trackable checklist instances, step progress, timeline integration, v4->v6 migration.
    {
        // registry integrity: keys, lookups, step bounds and phase titles
        check(ks::playbook_registry.size()==3u);
        for(const auto& definition:ks::playbook_registry){
            check(ks::valid_playbook_key(definition.key));
            check(ks::find_playbook(definition.key)==&definition);
            check(definition.step_count>0u&&definition.step_count<=ks::playbook_step_limit);
            for(std::size_t i=0;i<definition.step_count;++i){
                const auto& step=definition.steps[i];
                check(step.phase>=ks::PlaybookPhase::investigation&&step.phase<ks::PlaybookPhase::count);
                const std::string_view text(step.text);
                check(!text.empty()&&text.size()<=ks::playbook_step_text_limit);
            }
        }
        check(!ks::valid_playbook_key(""));
        check(!ks::valid_playbook_key("Invalid_Key"));
        check(!ks::valid_playbook_key(std::string(65,'a')));
        check(ks::find_playbook("no-such-playbook")==nullptr);
        check(std::string(ks::playbook_phase_title(ks::PlaybookPhase::containment_planning))=="Containment planning");
        check(std::string(ks::playbook_phase_title(ks::PlaybookPhase::lessons_learned))=="Lessons learned");
        const auto playbook_db=(path/"incident_playbooks.sqlite").string();
        check(ks::append_alert_history(playbook_db,{case_event("00000000-0000-4000-8000-000000000016",ks::LiveRule::tcp_ports,5u)},error));
        auto view=ks::read_alert_history(playbook_db);
        check(view.error.empty()&&view.rows.size()==1u);
        const auto key=view.rows.front().key;
        const auto* definition=ks::find_playbook("port-scan-triage");
        check(definition!=nullptr);
        // start + duplicate + invalid refusals
        check(ks::start_incident_playbook(playbook_db,key,"port-scan-triage",1767226300000LL,error));
        check(!ks::start_incident_playbook(playbook_db,key,"port-scan-triage",1767226301000LL,error));
        check(!ks::start_incident_playbook(playbook_db,key,"no-such-playbook",1767226301000LL,error));
        check(!ks::start_incident_playbook(playbook_db,key,"Invalid_Key",1767226301000LL,error));
        check(!ks::start_incident_playbook(playbook_db,0,"port-scan-triage",1767226301000LL,error));
        check(!ks::start_incident_playbook(playbook_db,9999,"port-scan-triage",1767226301000LL,error));
        check(!ks::start_incident_playbook(playbook_db,key,"port-scan-triage",0,error));
        auto instances=ks::read_incident_playbooks(playbook_db,key,error);
        check(error.empty()&&instances.size()==1u&&instances.front().playbook=="port-scan-triage"&&instances.front().started_ms==1767226300000LL);
        // step progress: check, duplicate, out-of-range and not-started refusals
        check(ks::set_incident_playbook_step(playbook_db,key,"port-scan-triage",0,true,1767226310000LL,error));
        check(ks::set_incident_playbook_step(playbook_db,key,"port-scan-triage",2,true,1767226311000LL,error));
        check(!ks::set_incident_playbook_step(playbook_db,key,"port-scan-triage",0,true,1767226312000LL,error));
        check(!ks::set_incident_playbook_step(playbook_db,key,"port-scan-triage",definition->step_count,true,1767226312000LL,error));
        check(!ks::set_incident_playbook_step(playbook_db,key,"port-scan-triage",999,true,1767226312000LL,error));
        check(!ks::set_incident_playbook_step(playbook_db,key,"no-such-playbook",0,true,1767226312000LL,error));
        check(!ks::set_incident_playbook_step(playbook_db,key,"legacy-service-exposure",0,true,1767226312000LL,error));
        check(!ks::set_incident_playbook_step(playbook_db,0,"port-scan-triage",0,true,1767226312000LL,error));
        auto progress=ks::read_incident_playbook_progress(playbook_db,key,"port-scan-triage",error);
        check(error.empty()&&progress.size()==2u&&progress[0].step==0u&&progress[0].done_ms==1767226310000LL&&progress[1].step==2u);
        // timeline integration: started + checked steps, newest first
        auto timeline=ks::read_incident_timeline(playbook_db,key,error);
        check(error.empty()&&timeline.size()==3u);
        check(timeline[0].kind==ks::TimelineKind::playbook_step&&timeline[0].step==2&&timeline[0].playbook=="port-scan-triage");
        check(timeline[1].kind==ks::TimelineKind::playbook_step&&timeline[1].step==0);
        check(timeline[2].kind==ks::TimelineKind::playbook_started&&timeline[2].at_ms==1767226300000LL);
        check(std::string(ks::incident_timeline_kind_title(ks::TimelineKind::playbook_started))=="Playbook started");
        check(std::string(ks::incident_timeline_kind_title(ks::TimelineKind::playbook_step))=="Playbook step checked");
        // unchecking removes the progress row; the timeline shrinks (no tombstone, journal only)
        check(ks::set_incident_playbook_step(playbook_db,key,"port-scan-triage",0,false,1767226313000LL,error));
        check(!ks::set_incident_playbook_step(playbook_db,key,"port-scan-triage",0,false,1767226313000LL,error));
        progress=ks::read_incident_playbook_progress(playbook_db,key,"port-scan-triage",error);
        check(error.empty()&&progress.size()==1u&&progress[0].step==2u);
        timeline=ks::read_incident_timeline(playbook_db,key,error);
        check(error.empty()&&timeline.size()==2u);
        // playbook bound: 8 per incident
        {
            sqlite3* raw=nullptr;check(sqlite3_open(playbook_db.c_str(),&raw)==SQLITE_OK);
            std::string sql="INSERT INTO incident_playbooks(incident_key,playbook,started_ms) VALUES";
            for(int i=0;i<7;++i){
                sql+="(";sql+=std::to_string(key);sql+=",'fake-";sql+=std::to_string(i);sql+="',1767226320000";
                sql+=(i==6?");":"),");
            }
            char* err=nullptr;check(sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        check(!ks::start_incident_playbook(playbook_db,key,"legacy-service-exposure",1767226330000LL,error));
        {
            sqlite3* raw=nullptr;check(sqlite3_open(playbook_db.c_str(),&raw)==SQLITE_OK);
            char* err=nullptr;
            check(sqlite3_exec(raw,"DELETE FROM incident_playbooks WHERE playbook LIKE 'fake-%'",nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        // removal deletes instance + progress; removing a missing playbook is refused
        check(ks::remove_incident_playbook(playbook_db,key,"port-scan-triage",error));
        check(!ks::remove_incident_playbook(playbook_db,key,"port-scan-triage",error));
        check(!ks::remove_incident_playbook(playbook_db,0,"port-scan-triage",error));
        instances=ks::read_incident_playbooks(playbook_db,key,error);
        check(error.empty()&&instances.empty());
        progress=ks::read_incident_playbook_progress(playbook_db,key,"port-scan-triage",error);
        check(error.empty()&&progress.empty());
        // cascade: deleting the incident row removes instances and progress
        check(ks::start_incident_playbook(playbook_db,key,"auth-failure-review",1767226340000LL,error));
        check(ks::set_incident_playbook_step(playbook_db,key,"auth-failure-review",1,true,1767226341000LL,error));
        check(ks::delete_history_row(playbook_db,key,0,error));
        instances=ks::read_incident_playbooks(playbook_db,key,error);
        check(error.empty()&&instances.empty());
        timeline=ks::read_incident_timeline(playbook_db,key,error);
        check(error.empty()&&timeline.empty());
        // simulate a v4 database: drop the v5+ tables and rewind the version
        check(ks::append_alert_history(playbook_db,{case_event("00000000-0000-4000-8000-000000000017",ks::LiveRule::legacy,6u)},error));
        auto view2=ks::read_alert_history(playbook_db);
        check(view2.error.empty()&&view2.rows.size()==1u);
        const auto key2=view2.rows.front().key;
        {
            sqlite3* raw=nullptr;check(sqlite3_open(playbook_db.c_str(),&raw)==SQLITE_OK);
            char* err=nullptr;
            check(sqlite3_exec(raw,"DROP TABLE incident_playbooks; DROP TABLE incident_playbook_progress; DROP TABLE incident_response_log; PRAGMA user_version=4;",nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        instances=ks::read_incident_playbooks(playbook_db,key2,error);
        check(error.empty()&&instances.empty());
        check(ks::start_incident_playbook(playbook_db,key2,"port-scan-triage",1767226350000LL,error));
        instances=ks::read_incident_playbooks(playbook_db,key2,error);
        check(error.empty()&&instances.size()==1u&&instances.front().playbook=="port-scan-triage");
        {
            sqlite3* raw=nullptr;check(sqlite3_open_v2(playbook_db.c_str(),&raw,SQLITE_OPEN_READONLY,nullptr)==SQLITE_OK);
            sqlite3_stmt* stmt=nullptr;check(sqlite3_prepare_v2(raw,"PRAGMA user_version",-1,&stmt,nullptr)==SQLITE_OK);
            check(sqlite3_step(stmt)==SQLITE_ROW&&sqlite3_column_int(stmt,0)==6);sqlite3_finalize(stmt);check(sqlite3_close(raw)==SQLITE_OK);
        }
        std::cout<<"Response playbooks, checklist progress, timeline integration and v4->v6 schema migration: PASS\n";
    }

    // M11.5 approval-gated response actions: registry, outcome logging for every request, timeline integration, failure behavior, v5->v6 migration.
    {
        check(ks::response_action_registry.size()==2u);
        for(const auto& definition:ks::response_action_registry){
            check(ks::valid_response_key(definition.key));
            check(ks::find_response_action(definition.key)==&definition);
            check(!std::string_view(definition.effect).empty());
            check(!std::string_view(definition.title).empty());
        }
        check(!ks::valid_response_key(""));
        check(!ks::valid_response_key("Protect_Segment"));
        check(ks::find_response_action("no-such-action")==nullptr);
        check(std::string(ks::response_outcome_title(ks::ResponseOutcome::refused_disabled))=="Refused: framework disabled");
        check(std::string(ks::response_outcome_title(ks::ResponseOutcome::refused_unauthorized))=="Refused: target not associated with incident");
        check(std::string(ks::response_outcome_title(ks::ResponseOutcome::deferred))=="Deferred to evidence pipeline");
        const auto response_db=(path/"incident_response.sqlite").string();
        const auto segment="capture-00000000-0000-4000-8000-000000000061.pcap";
        check(ks::append_alert_history(response_db,{case_event("00000000-0000-4000-8000-000000000018",ks::LiveRule::tcp_ports,7u)},error));
        auto view=ks::read_alert_history(response_db);
        check(view.error.empty()&&view.rows.size()==1u);
        const auto key=view.rows.front().key;
        // every request outcome is logged with action, target and honest detail
        check(ks::log_response_action(response_db,key,"protect-segment",segment,ks::ResponseOutcome::completed,"Protection enabled.",1767226400000LL,error));
        check(ks::log_response_action(response_db,key,"protect-segment",segment,ks::ResponseOutcome::failed,"Protection budget reached",1767226401000LL,error));
        check(ks::log_response_action(response_db,key,"verify-segment",segment,ks::ResponseOutcome::deferred,"Queued for recheck.",1767226402000LL,error));
        check(ks::log_response_action(response_db,key,"protect-segment","",ks::ResponseOutcome::refused_disabled,"Framework disabled.",1767226403000LL,error));
        check(ks::log_response_action(response_db,key,"protect-segment",segment,ks::ResponseOutcome::refused_cancelled,"Operator cancelled.",1767226404000LL,error));
        check(ks::log_response_action(response_db,key,"protect-segment",segment,ks::ResponseOutcome::refused_unauthorized,"Not associated.",1767226405000LL,error));
        check(ks::log_response_action(response_db,key,"protect-segment","",ks::ResponseOutcome::refused_invalid,"Invalid target.",1767226406000LL,error));
        auto log=ks::read_response_log(response_db,key,error);
        check(error.empty()&&log.size()==7u);
        check(log.front().sequence==7&&log.front().outcome==ks::ResponseOutcome::refused_invalid&&log.front().at_ms==1767226406000LL);
        check(log.back().sequence==1&&log.back().outcome==ks::ResponseOutcome::completed&&log.back().target==segment&&log.back().detail=="Protection enabled.");
        // invalid log entries are refused
        check(!ks::log_response_action(response_db,key,"no-such-action",segment,ks::ResponseOutcome::completed,"x",1767226407000LL,error));
        check(!ks::log_response_action(response_db,key,"protect-segment","bad-target",ks::ResponseOutcome::completed,"x",1767226407000LL,error));
        check(!ks::log_response_action(response_db,key,"protect-segment",segment,static_cast<ks::ResponseOutcome>(99),"x",1767226407000LL,error));
        check(!ks::log_response_action(response_db,key,"protect-segment",segment,ks::ResponseOutcome::completed,"bad\ndetail",1767226407000LL,error));
        check(!ks::log_response_action(response_db,key,"protect-segment",segment,ks::ResponseOutcome::completed,std::string(257,'x'),1767226407000LL,error));
        check(!ks::log_response_action(response_db,0,"protect-segment",segment,ks::ResponseOutcome::completed,"x",1767226407000LL,error));
        check(!ks::log_response_action(response_db,9999,"protect-segment",segment,ks::ResponseOutcome::completed,"x",1767226407000LL,error));
        check(!ks::log_response_action(response_db,key,"protect-segment",segment,ks::ResponseOutcome::completed,"x",0,error));
        // timeline integration: response entries newest first
        auto timeline=ks::read_incident_timeline(response_db,key,error);
        check(error.empty()&&timeline.size()==7u);
        check(timeline.front().kind==ks::TimelineKind::response_action&&timeline.front().outcome==ks::ResponseOutcome::refused_invalid);
        check(timeline.back().kind==ks::TimelineKind::response_action&&timeline.back().outcome==ks::ResponseOutcome::completed);
        check(std::string(ks::incident_timeline_kind_title(ks::TimelineKind::response_action))=="Response action");
        // read-back validation fails closed on tampered rows
        {
            sqlite3* raw=nullptr;check(sqlite3_open(response_db.c_str(),&raw)==SQLITE_OK);
            std::string sql="UPDATE incident_response_log SET at_ms=0 WHERE incident_key=";
            sql+=std::to_string(key);sql+=" AND sequence=1";
            char* err=nullptr;check(sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        auto tampered=ks::read_response_log(response_db,key,error);
        check(tampered.empty()&&!error.empty());
        {
            sqlite3* raw=nullptr;check(sqlite3_open(response_db.c_str(),&raw)==SQLITE_OK);
            std::string sql="UPDATE incident_response_log SET at_ms=1767226400000 WHERE incident_key=";
            sql+=std::to_string(key);sql+=" AND sequence=1";
            char* err=nullptr;check(sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        // bound: oldest entries prune beyond the limit (bulk raw insert, then one API write triggers prune)
        {
            sqlite3* raw=nullptr;check(sqlite3_open(response_db.c_str(),&raw)==SQLITE_OK);
            std::string sql="INSERT INTO incident_response_log(incident_key,sequence,at_ms,action,target,outcome,detail) VALUES";
            for(int i=8;i<=1030;++i){
                sql+="(";sql+=std::to_string(key);sql+=",";sql+=std::to_string(i);
                sql+=",1767226500000,'verify-segment','',7,'bulk')";
                sql+=(i==1030?"":",");
            }
            char* err=nullptr;check(sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        check(ks::log_response_action(response_db,key,"verify-segment",segment,ks::ResponseOutcome::deferred,"bulk",1767226600000LL,error));
        log=ks::read_response_log(response_db,key,error);
        check(error.empty()&&log.size()==ks::incident_response_limit);
        check(log.front().sequence==1031&&log.back().sequence==8);
        // simulate a v5 database: drop the v6 table and rewind the version
        {
            sqlite3* raw=nullptr;check(sqlite3_open(response_db.c_str(),&raw)==SQLITE_OK);
            char* err=nullptr;
            check(sqlite3_exec(raw,"DROP TABLE incident_response_log; PRAGMA user_version=5;",nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        log=ks::read_response_log(response_db,key,error);
        check(error.empty()&&log.empty());
        timeline=ks::read_incident_timeline(response_db,key,error);
        check(error.empty()&&timeline.empty());
        check(ks::log_response_action(response_db,key,"protect-segment",segment,ks::ResponseOutcome::completed,"post-migration",1767226700000LL,error));
        log=ks::read_response_log(response_db,key,error);
        check(error.empty()&&log.size()==1u&&log.front().detail=="post-migration");
        {
            sqlite3* raw=nullptr;check(sqlite3_open_v2(response_db.c_str(),&raw,SQLITE_OPEN_READONLY,nullptr)==SQLITE_OK);
            sqlite3_stmt* stmt=nullptr;check(sqlite3_prepare_v2(raw,"PRAGMA user_version",-1,&stmt,nullptr)==SQLITE_OK);
            check(sqlite3_step(stmt)==SQLITE_ROW&&sqlite3_column_int(stmt,0)==6);sqlite3_finalize(stmt);check(sqlite3_close(raw)==SQLITE_OK);
        }
        // cascade: deleting the incident row removes its response log
        check(ks::delete_history_row(response_db,key,0,error));
        log=ks::read_response_log(response_db,key,error);
        check(error.empty()&&log.empty());
        std::cout<<"Response action logging, outcome audit, timeline integration and v5->v6 schema migration: PASS\n";
    }
    // M11.6 incident reporting and export: single-row read parity, fail-closed gather,
    // deterministic JSON + Markdown rendering, escaping, chronological ordering, honest
    // degradation labels, coverage limits and the export journal kind.
    {
        const auto report_db=(path/"incident_report.sqlite").string();
        const auto segment="capture-00000000-0000-4000-8000-000000000071.pcap";
        const std::string digest(64,'a');
        check(ks::append_alert_history(report_db,{case_event("00000000-0000-4000-8000-000000000019",ks::LiveRule::tcp_ports,8u)},error));
        auto view=ks::read_alert_history(report_db);
        check(view.error.empty()&&view.rows.size()==1u);
        const auto key=view.rows.front().key;
        // single-row read: parity with the page read, schema version, refusal cases
        ks::HistoryRow single;unsigned schema_version=0;
        check(ks::read_history_row(report_db,key,single,schema_version,error));
        check(error.empty()&&schema_version==6u);
        const auto& paged=view.rows.front();
        check(single.key==paged.key&&single.session==paged.session&&single.alert_id==paged.alert_id&&single.started_ms==paged.started_ms);
        check(single.rule==paged.rule&&single.source==paged.source&&single.destination==paged.destination&&single.vlan==paged.vlan);
        check(single.transport==paged.transport&&single.count==paged.count&&single.elapsed_ms==paged.elapsed_ms&&single.evidence==paged.evidence);
        check(single.constituent_a==paged.constituent_a&&single.constituent_b==paged.constituent_b&&single.state==paged.state);
        check(single.severity==paged.severity&&single.owner==paged.owner&&single.description==paged.description);
        check(single.version==paged.version&&single.updated_ms==paged.updated_ms);
        check(!ks::read_history_row(report_db,9999,single,schema_version,error)&&!error.empty());
        check(!ks::read_history_row(report_db,0,single,schema_version,error)&&!error.empty());
        // build a fully populated incident
        check(ks::transition_incident(report_db,key,0,ks::IncidentState::open,1767226000000LL,error));
        check(ks::transition_incident(report_db,key,1,ks::IncidentState::investigating,1767226100000LL,error));
        check(ks::update_incident_fields(report_db,key,2,ks::IncidentSeverity::high,"analyst-1","Confirmed scan \"wave\" — triage",1767226200000LL,error));
        check(ks::associate_incident_evidence(report_db,key,ks::EvidenceKind::packet_record,segment,7,1767226300000LL,digest,2048,1,true,error));
        check(ks::associate_incident_evidence(report_db,key,ks::EvidenceKind::segment_artifact,segment,0,1767226400000LL,"",0,0,false,error));
        check(ks::add_incident_note(report_db,key,"analyst-1","First line\nSecond \"quoted\" line — UTF-8 ✓",1767226500000LL,error));
        check(ks::add_incident_note(report_db,key,"","Unattributed follow-up",1767226600000LL,error));
        check(ks::start_incident_playbook(report_db,key,"port-scan-triage",1767226700000LL,error));
        check(ks::set_incident_playbook_step(report_db,key,"port-scan-triage",0,true,1767226800000LL,error));
        check(ks::set_incident_playbook_step(report_db,key,"port-scan-triage",2,true,1767226900000LL,error));
        check(ks::log_response_action(report_db,key,"protect-segment",segment,ks::ResponseOutcome::completed,"Protection enabled.",1767227000000LL,error));
        check(ks::log_response_action(report_db,key,"verify-segment",segment,ks::ResponseOutcome::refused_cancelled,"Operator cancelled.",1767227100000LL,error));
        // gather: every section populated, fail closed on unknown incident
        ks::report::Input input;
        check(ks::report::gather(report_db,key,input,error));
        check(error.empty()&&input.row.key==key&&input.schema_version==6u);
        check(input.transitions.size()==2u&&input.evidence.size()==2u&&input.notes.size()==2u);
        check(input.playbooks.size()==1u&&input.playbooks.front().progress.size()==2u);
        check(input.responses.size()==2u);
        check(input.timeline.size()==2u+2u+2u+1u+1u+2u+2u); // transitions+evidence+notes+case-edit+playbook+steps+responses
        ks::report::Input missing;
        check(!ks::report::gather(report_db,9999,missing,error)&&!error.empty()&&missing.row.key==0);
        check(!ks::report::gather(report_db,0,missing,error)&&!error.empty());
        check(!ks::report::gather("",key,missing,error)&&!error.empty());
        // deterministic rendering with a fixed generation clock
        input.generated_ms=1767227200000LL;
        const auto json_once=ks::report::json(input);
        const auto json_twice=ks::report::json(input);
        check(json_once==json_twice&&!json_once.empty());
        const auto md_once=ks::report::markdown(input);
        const auto md_twice=ks::report::markdown(input);
        check(md_once==md_twice&&!md_once.empty());
        // UTC rendering: epoch, time-of-day and leap-day handling
        check(ks::report::json(input).find("2026-01-01T00:00:00.000Z")!=std::string::npos);
        {
            ks::report::Input clock;clock.row.key=1;clock.generated_ms=1767225600000LL;
            check(ks::report::json(clock).find("\"generated_at_utc\":\"2026-01-01T00:00:00.000Z\"")!=std::string::npos);
            clock.generated_ms=1767225600000LL+3661001LL;
            check(ks::report::json(clock).find("\"generated_at_utc\":\"2026-01-01T01:01:01.001Z\"")!=std::string::npos);
            clock.generated_ms=1835395200000LL; // 2028-02-29T00:00:00Z (leap day)
            check(ks::report::json(clock).find("\"generated_at_utc\":\"2028-02-29T00:00:00.000Z\"")!=std::string::npos);
            clock.generated_ms=1835481600000LL; // 2028-03-01T00:00:00Z
            check(ks::report::json(clock).find("\"generated_at_utc\":\"2028-03-01T00:00:00.000Z\"")!=std::string::npos);
        }
        // JSON content: format, case fields, escaping, honest labels, ordering
        check(json_once.find("\"format\":\"knetsentry-incident-report\"")!=std::string::npos);
        check(json_once.find("\"format_version\":1")!=std::string::npos);
        check(json_once.find("\"schema_version\":6")!=std::string::npos);
        check(json_once.find("\"owner\":\"analyst-1\"")!=std::string::npos);
        check(json_once.find("\"severity\":\"High\"")!=std::string::npos);
        check(json_once.find("\"state\":\"Investigating\"")!=std::string::npos);
        // note body escaping: newline -> \u000a, quotes -> \", UTF-8 passes through
        check(json_once.find("First line\\u000aSecond \\\"quoted\\\" line")!=std::string::npos);
        check(json_once.find("UTF-8 ✓")!=std::string::npos);
        // evidence: digest snapshot present; empty digest honestly labeled
        check(json_once.find("\"sha256\":\""+digest+"\"")!=std::string::npos);
        check(json_once.find("\"integrity\":\"no_baseline_retained_at_association\"")!=std::string::npos);
        check(json_once.find("\"integrity\":\"snapshot_at_association\"")!=std::string::npos);
        // playbook rendering with registry titles and checked steps
        check(json_once.find("\"title\":\"Port scan triage\"")!=std::string::npos);
        check(json_once.find("\"definition_current\":true")!=std::string::npos);
        check(json_once.find("\"checked\":true")!=std::string::npos);
        check(json_once.find("\"checked\":false")!=std::string::npos);
        // response history with outcome titles
        check(json_once.find("\"outcome\":\"Completed\"")!=std::string::npos);
        check(json_once.find("\"outcome\":\"Refused: operator cancelled\"")!=std::string::npos);
        // chronological ordering: transition sequence 1 appears before sequence 2
        const auto first=json_once.find("\"sequence\":1");
        const auto second=json_once.find("\"sequence\":2");
        check(first!=std::string::npos&&second!=std::string::npos&&first<second);
        // coverage section with retained counts and limits
        check(json_once.find("\"coverage\":")!=std::string::npos);
        check(json_once.find("\"transitions\":{\"retained\":2,\"limit\":64}")!=std::string::npos);
        check(json_once.find("\"response_log\":{\"retained\":2,\"limit\":1024}")!=std::string::npos);
        // Markdown content mirrors the same data
        check(md_once.find("# KnetSentry incident report")!=std::string::npos);
        check(md_once.find("## Case")!=std::string::npos);
        check(md_once.find("## Analyst notes")!=std::string::npos);
        check(md_once.find("## Response playbooks")!=std::string::npos);
        check(md_once.find("## Response action history")!=std::string::npos);
        check(md_once.find("## Unified timeline")!=std::string::npos);
        check(md_once.find("## Coverage")!=std::string::npos);
        check(md_once.find("Port scan triage")!=std::string::npos);
        check(md_once.find("No baseline retained at association")!=std::string::npos);
        check(md_once.find("2026-01-01T00:00:00.000Z")!=std::string::npos);
        // honest degradation: playbook key outside the current registry
        {
            ks::report::Input degraded=input;
            degraded.playbooks.front().instance.playbook="retired-playbook";
            const auto degraded_json=ks::report::json(degraded);
            check(degraded_json.find("\"definition_current\":false")!=std::string::npos);
            check(degraded_json.find("Not in current registry")!=std::string::npos);
            check(ks::report::markdown(degraded).find("definition not in current registry")!=std::string::npos);
        }
        // empty sections render honestly
        {
            ks::report::Input empty;
            check(ks::read_history_row(report_db,key,empty.row,empty.schema_version,error));
            empty.generated_ms=1767227200000LL;
            const auto empty_json=ks::report::json(empty);
            check(empty_json.find("\"transitions\":[]")!=std::string::npos);
            check(empty_json.find("\"notes\":[]")!=std::string::npos);
            check(ks::report::markdown(empty).find("None retained.")!=std::string::npos);
        }
        // gather fails closed on a tampered section and produces no partial report
        {
            sqlite3* raw=nullptr;check(sqlite3_open(report_db.c_str(),&raw)==SQLITE_OK);
            std::string sql="UPDATE incident_notes SET at_ms=0 WHERE incident_key=";
            sql+=std::to_string(key);sql+=" AND sequence=1";
            char* err=nullptr;check(sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        ks::report::Input tampered;
        check(!ks::report::gather(report_db,key,tampered,error)&&!error.empty()&&tampered.row.key==0);
        {
            sqlite3* raw=nullptr;check(sqlite3_open(report_db.c_str(),&raw)==SQLITE_OK);
            std::string sql="UPDATE incident_notes SET at_ms=1767226500000 WHERE incident_key=";
            sql+=std::to_string(key);sql+=" AND sequence=1";
            char* err=nullptr;check(sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        // single-row read fails closed on a tampered case row
        {
            sqlite3* raw=nullptr;check(sqlite3_open(report_db.c_str(),&raw)==SQLITE_OK);
            std::string sql="UPDATE alert_history SET updated_ms=-1 WHERE id=";
            sql+=std::to_string(key);
            char* err=nullptr;check(sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        check(!ks::read_history_row(report_db,key,single,schema_version,error)&&!error.empty());
        check(!ks::report::gather(report_db,key,tampered,error)&&!error.empty());
        // export journal kind: append, read back, title
        const auto audit_db=(path/"incident_report_audit.sqlite").string();
        check(ks::audit::append(audit_db,ks::audit::Kind::incident_report_exported,1767227300000LL,key,error));
        const auto entries=ks::audit::journal(audit_db,0,error);
        check(error.empty()&&entries.size()==1u);
        check(entries.front().kind==ks::audit::Kind::incident_report_exported&&entries.front().detail==key);
        check(std::string(ks::audit::title(ks::audit::Kind::incident_report_exported))=="Incident report exported");
        std::cout<<"Incident report gathering, deterministic JSON/Markdown rendering, fail-closed reads and export journaling: PASS\n";
    }
    // M11.7 operational security reporting: cross-source gather with honest per-source
    // availability labels, registry firing counts, day-bucket trends, event volumes,
    // cross-incident activity aggregates, deterministic renderings and fail-soft behavior.
    {
        const auto sec_db=(path/"security_report.sqlite").string();
        const auto segment="capture-00000000-0000-4000-8000-000000000081.pcap";
        const std::string digest(64,'b');
        auto first=case_event("00000000-0000-4000-8000-000000000021",ks::LiveRule::tcp_ports,11u);
        auto second=case_event("00000000-0000-4000-8000-000000000022",ks::LiveRule::admin,12u);
        second.started_ms+=86400000LL; // second row on the next UTC day
        check(ks::append_alert_history(sec_db,{first},error));
        check(ks::append_alert_history(sec_db,{second},error));
        auto view=ks::read_alert_history(sec_db);
        check(view.error.empty()&&view.rows.size()==2u);
        const auto key_admin=view.rows[0].key,key_ports=view.rows[1].key; // newest first
        check(ks::transition_incident(sec_db,key_ports,0,ks::IncidentState::open,1767226000000LL,error));
        check(ks::update_incident_fields(sec_db,key_ports,1,ks::IncidentSeverity::high,"analyst-1","doc",1767226100000LL,error));
        check(ks::add_incident_note(sec_db,key_ports,"analyst-1","note body",1767226200000LL,error));
        check(ks::associate_incident_evidence(sec_db,key_ports,ks::EvidenceKind::packet_record,segment,7,1767226300000LL,digest,2048,1,true,error));
        check(ks::start_incident_playbook(sec_db,key_ports,"port-scan-triage",1767226400000LL,error));
        check(ks::set_incident_playbook_step(sec_db,key_ports,"port-scan-triage",0,true,1767226500000LL,error));
        check(ks::log_response_action(sec_db,key_ports,"protect-segment",segment,ks::ResponseOutcome::completed,"ok",1767226600000LL,error));
        check(ks::log_response_action(sec_db,key_ports,"verify-segment",segment,ks::ResponseOutcome::refused_cancelled,"cancelled",1767226700000LL,error));
        // scoped asset observations from the shared synthetic fixture
        const auto asset_db=(path/"security_report_assets.sqlite").string();
        const auto asset_rows=asset_fixture(1767225600000LL);
        check(!asset_rows.empty());
        check(ks::assets::append(asset_db,asset_rows,1767226200000LL,error));
        ks::secreport::Paths paths;
        paths.alert_history=sec_db;
        paths.asset=asset_db;
        ks::secreport::Report report;
        check(ks::secreport::gather(paths,1767227200000LL,report,error));
        check(error.empty()&&report.generated_ms==1767227200000LL);
        // detection coverage: registry inventory with retained firing counts
        check(report.history_available&&report.history_examined==2u&&!report.history_partial);
        check(report.rules.size()==ks::rule_registry.size());
        std::uint64_t ports_fired=0,admin_fired=0,fired_total=0;
        for(const auto& rule:report.rules){fired_total+=rule.fired;if(rule.key=="net.tcp.ports")ports_fired=rule.fired;if(rule.key=="net.tcp.admin")admin_fired=rule.fired;}
        check(ports_fired==1u&&admin_fired==1u&&fired_total==2u&&report.history_unmatched==0u);
        check(report.catalogs.size()==6u);
        for(const auto& row:report.catalogs)check(!row.available&&!row.limitation.empty());
        // trends: one retained alert per UTC day
        check(report.alert_days.size()==2u);
        check(report.alert_days[0].first=="2026-01-01"&&report.alert_days[0].second==1u);
        check(report.alert_days[1].first=="2026-01-02"&&report.alert_days[1].second==1u);
        // incident activity: cross-incident aggregates over the examined page
        check(report.incidents_by_state[0]==1u&&report.incidents_by_state[1]==1u&&report.incidents_by_state[2]==0u&&report.incidents_by_state[3]==0u);
        check(report.incidents_by_severity[1]==1u&&report.incidents_by_severity[2]==1u);
        check(report.transitions==1u&&report.notes==1u&&report.evidence_associations==1u&&report.case_edits==1u);
        check(report.playbooks_started==1u&&report.playbook_steps==1u&&report.responses==2u);
        check(report.timelines_examined==2u&&report.timelines_unreadable==0u);
        // monitored assets: scoped observations with kind breakdown
        check(report.asset_available&&report.asset_examined==asset_rows.size()&&!report.asset_partial);
        check(report.asset_distinct>0u&&report.asset_distinct<=report.asset_examined);
        std::uint64_t kind_sum=0;for(const auto count:report.asset_kinds)kind_sum+=count;
        check(kind_sum==report.asset_examined);
        // unavailable sources are labeled, never rendered as zero-available
        check(!report.packet_available&&!report.packet_limitation.empty());
        check(!report.log_available&&!report.log_limitation.empty());
        check(!report.software_available&&!report.software_limitation.empty());
        // deterministic renderings with honest labels
        const auto json_once=ks::secreport::json(report);
        check(json_once==ks::secreport::json(report));
        check(json_once.find("\"format\":\"knetsentry-security-report\"")!=std::string::npos);
        check(json_once.find("\"fired_retained\":1")!=std::string::npos);
        check(json_once.find("\"day_utc\":\"2026-01-02\"")!=std::string::npos);
        check(json_once.find("\"open\":1")!=std::string::npos);
        check(json_once.find("\"unreadable\":0")!=std::string::npos);
        check(json_once.find("\"available\":false")!=std::string::npos);
        check(json_once.find("not lifetime totals")!=std::string::npos);
        const auto md_once=ks::secreport::markdown(report);
        check(md_once==ks::secreport::markdown(report));
        check(md_once.find("# KnetSentry operational security report")!=std::string::npos);
        check(md_once.find("## Detection coverage")!=std::string::npos);
        check(md_once.find("## Monitored assets")!=std::string::npos);
        check(md_once.find("## Security trends")!=std::string::npos);
        check(md_once.find("## Event volumes")!=std::string::npos);
        check(md_once.find("## Incident activity")!=std::string::npos);
        check(md_once.find("2026-01-02")!=std::string::npos);
        // invalid clock refused
        ks::secreport::Report invalid;
        check(!ks::secreport::gather(paths,0,invalid,error)&&!error.empty());
        // fail-soft: a tampered incident timeline excludes that incident's activity but
        // the report still renders with an honest unreadable count
        {
            sqlite3* raw=nullptr;check(sqlite3_open(sec_db.c_str(),&raw)==SQLITE_OK);
            std::string sql="UPDATE incident_notes SET at_ms=0 WHERE incident_key=";
            sql+=std::to_string(key_ports);
            char* err=nullptr;check(sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        ks::secreport::Report degraded;
        check(ks::secreport::gather(paths,1767227200000LL,degraded,error));
        check(error.empty()&&degraded.history_available&&degraded.history_examined==2u);
        check(degraded.timelines_unreadable==1u&&degraded.timelines_examined==1u);
        check(degraded.notes==0u&&degraded.transitions==0u&&degraded.responses==0u);
        check(degraded.incidents_by_state[1]==1u); // history row still counted
        check(ks::secreport::json(degraded).find("\"unreadable\":1")!=std::string::npos);
        // fail-soft: an unreadable alert history labels the source unavailable while
        // the remaining sources still render
        {
            sqlite3* raw=nullptr;check(sqlite3_open(sec_db.c_str(),&raw)==SQLITE_OK);
            std::string sql="UPDATE alert_history SET updated_ms=-1 WHERE id=";
            sql+=std::to_string(key_admin);
            char* err=nullptr;check(sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        ks::secreport::Report broken;
        check(ks::secreport::gather(paths,1767227200000LL,broken,error));
        check(error.empty()&&!broken.history_available&&broken.history_examined==0u);
        check(broken.history_limitation.find("Unavailable")!=std::string::npos);
        check(broken.asset_available); // unrelated sources still render
        check(ks::secreport::json(broken).find("\"available\":false")!=std::string::npos);
        // empty paths: everything honestly unavailable, rendering still succeeds
        ks::secreport::Report empty_report;
        check(ks::secreport::gather(ks::secreport::Paths{},1767227200000LL,empty_report,error));
        check(error.empty()&&!empty_report.history_available&&!empty_report.asset_available&&empty_report.catalogs.size()==6u);
        check(!ks::secreport::json(empty_report).empty()&&!ks::secreport::markdown(empty_report).empty());
        std::cout<<"Operational security report gather, honest labels, trends, activity aggregates and fail-soft rendering: PASS\n";
    }
    fs::remove_all(path);
    std::cout << "SQLite snapshot persistence, monotonic replacement, retention and write refusal: PASS\n";
}
