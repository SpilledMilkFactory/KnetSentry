// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
// M11.8 incident and evidence integrity test suite (security gate).
// Defined integrity and recovery cases for evidence associations, incident state,
// report accuracy, authorization, audit history and interrupted operations.
// All cases are core-level and Qt-free; GUI-level audit-history verification
// lives in map_test.cpp. A --crash-writer mode simulates power loss mid-transaction
// (hot journal left behind) so the parent process can verify recovery, and a
// --emit-golden mode prints the current golden renderings for format review.
#include "alert_history.hpp"
#include "operational_audit.hpp"
#include "playbook_registry.hpp"
#include "response_actions.hpp"
#include "incident_report.hpp"
#include "security_report.hpp"
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>
#include <sqlite3.h>
namespace {
void check(bool value) { if(!value) std::abort(); }
ks::HistoryEvent case_event(const char* session,ks::LiveRule rule,std::uint64_t id,std::int64_t started_ms=1767225600000LL) {
    ks::HistoryEvent event; event.session=session; event.started_ms=started_ms;
    event.alert.id=id; event.alert.rule=rule; event.alert.count=1u; event.alert.rcode=0u;
    ks::LiveEvidence evidence{}; evidence.observation=id; evidence.elapsed_ms=1000;
    evidence.source=*ks::parse_ipv4("10.77.0.20"); evidence.destination=*ks::parse_ipv4("10.77.0.50");
    evidence.vlan=0u; evidence.transport=6u; evidence.port=443u; evidence.application=false;
    event.alert.first=evidence; event.alert.last=evidence;
    return event;
}
constexpr const char* segment="capture-00000000-0000-4000-8000-000000000091.pcap";
const std::string digest(64,'a');
// Simulate power loss mid-transaction: begin, apply a partial write, then _Exit
// without COMMIT or a clean close, leaving a hot journal for the parent to recover.
int crash_writer(const char* db,int mode) {
    const char* sql=nullptr;
    switch(mode) {
    case 1: sql="UPDATE alert_history SET state=2,version=version+1 WHERE id=1;"; break;
    case 2: sql="UPDATE alert_history SET severity=3,owner='intruder',version=version+1 WHERE id=1;"; break;
    case 3: sql="INSERT INTO incident_evidence(incident_key,kind,segment,ordinal,added_ms,digest,bytes,check_state,pinned) "
               "VALUES(1,1,'capture-00000000-0000-4000-8000-000000000091.pcap',7,1767226300000,"
               "'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',2048,1,1);"; break;
    case 4: sql="INSERT INTO incident_notes(incident_key,sequence,at_ms,author,body) VALUES(1,1,1767226500000,'intruder','partial');"; break;
    case 5: sql="INSERT INTO incident_response_log(incident_key,sequence,at_ms,action,target,outcome,detail) "
               "VALUES(1,1,1767226600000,'protect-segment','',1,'partial');"; break;
    default: return 2;
    }
    sqlite3* raw=nullptr;
    if(sqlite3_open(db,&raw)!=SQLITE_OK) return 3;
    std::string work="BEGIN IMMEDIATE;";
    work+=sql;
    char* err=nullptr;
    if(sqlite3_exec(raw,work.c_str(),nullptr,nullptr,&err)!=SQLITE_OK){ sqlite3_free(err); sqlite3_close(raw); return 4; }
    std::fflush(nullptr);
    std::_Exit(0); // no COMMIT, no clean close: hot journal remains
}
std::string quoted(const std::string& s) { std::string out="\""; out+=s; out+='\"'; return out; }
int raw_int(const std::string& db,const std::string& sql) {
    sqlite3* raw=nullptr;check(sqlite3_open_v2(db.c_str(),&raw,SQLITE_OPEN_READONLY,nullptr)==SQLITE_OK);
    sqlite3_stmt* stmt=nullptr;check(sqlite3_prepare_v2(raw,sql.c_str(),-1,&stmt,nullptr)==SQLITE_OK);
    check(sqlite3_step(stmt)==SQLITE_ROW);
    const int value=sqlite3_column_int(stmt,0);
    sqlite3_finalize(stmt);check(sqlite3_close(raw)==SQLITE_OK);
    return value;
}
int user_version(const std::string& db) { return raw_int(db,"PRAGMA user_version"); }
int table_count(const std::string& db) { return raw_int(db,"SELECT count(*) FROM sqlite_schema WHERE type='table'"); }
void raw_exec(const std::string& db,const std::string& sql) {
    sqlite3* raw=nullptr;check(sqlite3_open(db.c_str(),&raw)==SQLITE_OK);
    char* err=nullptr;
    const int rc=sqlite3_exec(raw,sql.c_str(),nullptr,nullptr,&err);
    sqlite3_free(err);
    check(rc==SQLITE_OK);
    check(sqlite3_close(raw)==SQLITE_OK);
}
// Build a v6 database with data in every incident table (key 1).
void build_full_db(const std::string& db) {
    std::string error;
    check(ks::append_alert_history(db,{case_event("00000000-0000-4000-8000-000000000031",ks::LiveRule::tcp_ports,21u)},error));
    check(ks::transition_incident(db,1,0,ks::IncidentState::open,1767226000000LL,error));
    check(ks::update_incident_fields(db,1,1,ks::IncidentSeverity::high,"analyst-1","doc",1767226100000LL,error));
    check(ks::add_incident_note(db,1,"analyst-1","note body",1767226200000LL,error));
    check(ks::associate_incident_evidence(db,1,ks::EvidenceKind::packet_record,segment,7,1767226300000LL,digest,2048,1,true,error));
    check(ks::start_incident_playbook(db,1,"port-scan-triage",1767226400000LL,error));
    check(ks::set_incident_playbook_step(db,1,"port-scan-triage",0,true,1767226500000LL,error));
    check(ks::log_response_action(db,1,"protect-segment",segment,ks::ResponseOutcome::completed,"ok",1767226600000LL,error));
}
// Minimal hand-built inputs for golden rendering tests.
ks::report::Input golden_incident_input() {
    ks::report::Input input;
    input.row.key=1; input.row.alert_id=7u; input.row.started_ms=1767225600000LL;
    input.row.session="00000000-0000-4000-8000-000000000001";
    input.row.rule="net.tcp.admin"; input.row.source="10.77.0.20"; input.row.destination="10.77.0.50";
    input.row.vlan=0u; input.row.transport=6u; input.row.count=1u; input.row.elapsed_ms=1000u;
    input.row.evidence="Accepted packet ordinal 1"; input.row.constituent_a=0u; input.row.constituent_b=0u;
    input.row.state=ks::IncidentState::open; input.row.severity=ks::IncidentSeverity::high;
    input.row.owner="analyst-1"; input.row.description="doc"; input.row.version=2u; input.row.updated_ms=1767226100000LL;
    input.schema_version=6u; input.generated_ms=1767227200000LL;
    return input;
}
ks::secreport::Report golden_security_report() {
    ks::secreport::Report report;
    report.generated_ms=1767227200000LL;
    report.history_limitation="No available retained alert store";
    report.packet_limitation="No available selected packet index";
    report.log_limitation="No available imported-log store";
    report.asset_limitation="No available scoped asset history";
    report.software_limitation="No available software inventory store";
    report.rules.push_back(ks::secreport::RuleRow{"net.tcp.admin","Inbound remote-administration-port traffic","","Review",1u,0u});
    report.catalogs.push_back(ks::secreport::CatalogRow{"CVE (NVD local cache)",false,0,"",0,0,"No available intelligence store"});
    return report;
}
}
int main(int argc,char** argv) {
    namespace fs=std::filesystem;
    if(argc==4&&std::string_view(argv[1])=="--crash-writer")
        return crash_writer(argv[2],std::atoi(argv[3]));
    if(argc==2&&std::string_view(argv[1])=="--emit-golden"){
        std::cout<<"INCIDENT_JSON_BEGIN\n"<<ks::report::json(golden_incident_input())<<"\nINCIDENT_JSON_END\n";
        std::cout<<"INCIDENT_MD_BEGIN\n"<<ks::report::markdown(golden_incident_input())<<"\nINCIDENT_MD_END\n";
        std::cout<<"SEC_JSON_BEGIN\n"<<ks::secreport::json(golden_security_report())<<"\nSEC_JSON_END\n";
        std::cout<<"SEC_MD_BEGIN\n"<<ks::secreport::markdown(golden_security_report())<<"\nSEC_MD_END\n";
        return 0;
    }
    std::string dirname="ks-integrity-test-";
    dirname+=std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    const auto path=fs::temp_directory_path()/dirname;
    fs::create_directories(path);
    std::string error;
    const std::string self=argc>0?argv[0]:"ks_incident_integrity_test";

    // A. Incident state machine: full lifecycle legality matrix, stale-version
    // refusals, version monotonicity and protected deletion.
    {
        const bool allowed[4][4]={
            {false,true, false,false}, // unassigned -> open only
            {false,false,true, true }, // open -> investigating, resolved
            {false,true, false,true }, // investigating -> open, resolved
            {false,true, false,false}  // resolved -> open only
        };
        for(int from=0;from<4;++from)for(int to=0;to<4;++to){
            std::string name="state_";
            name+=std::to_string(from);
            name+="_";
            name+=std::to_string(to);
            name+=".sqlite";
            const auto db=(path/name).string();
            check(ks::append_alert_history(db,{case_event("00000000-0000-4000-8000-000000000041",ks::LiveRule::tcp_ports,31u)},error));
            int version=0,events=0;
            if(from>=1){check(ks::transition_incident(db,1,0,ks::IncidentState::open,1767226000000LL,error));version=1;events=1;}
            if(from==2){check(ks::transition_incident(db,1,1,ks::IncidentState::investigating,1767226100000LL,error));version=2;events=2;}
            if(from==3){check(ks::transition_incident(db,1,1,ks::IncidentState::resolved,1767226100000LL,error));version=2;events=2;}
            const auto next=static_cast<ks::IncidentState>(to);
            const bool ok=ks::transition_incident(db,1,version,next,1767226200000LL,error);
            const std::string transition_error=error; // capture before read APIs clear it
            check(ok==allowed[from][to]);
            const auto page=ks::read_alert_history(db);
            check(page.error.empty()&&page.rows.size()==1u);
            const auto& row=page.rows.front();
            const auto transitions=ks::read_incident_events(db,1,error);
            check(error.empty());
            if(allowed[from][to]){
                check(row.state==next&&row.version==version+1);
                check(transitions.size()==static_cast<std::size_t>(events+1));
                check(transitions.front().state==next);
            }else{
                check(!transition_error.empty());
                check(row.state==static_cast<ks::IncidentState>(from)&&row.version==version);
                check(transitions.size()==static_cast<std::size_t>(events));
            }
        }
        // stale-version refusals and protected deletion on one database
        const auto db=(path/"state_stale.sqlite").string();
        check(ks::append_alert_history(db,{case_event("00000000-0000-4000-8000-000000000042",ks::LiveRule::tcp_ports,32u)},error));
        check(ks::transition_incident(db,1,0,ks::IncidentState::open,1767226000000LL,error));
        check(!ks::transition_incident(db,1,0,ks::IncidentState::investigating,1767226100000LL,error)&&!error.empty());
        check(!ks::transition_incident(db,1,5,ks::IncidentState::investigating,1767226100000LL,error)&&!error.empty());
        check(!ks::update_incident_fields(db,1,0,ks::IncidentSeverity::high,"a","d",1767226200000LL,error)&&!error.empty());
        check(!ks::delete_history_row(db,1,0,error)&&!error.empty()); // stale or active protected
        check(!ks::delete_history_row(db,1,9,error)&&!error.empty()); // stale selection
        check(!ks::transition_incident(db,1,1,static_cast<ks::IncidentState>(0),1767226300000LL,error)&&!error.empty());
        check(!ks::transition_incident(db,1,1,static_cast<ks::IncidentState>(4),1767226300000LL,error)&&!error.empty());
        check(!ks::transition_incident(db,0,1,ks::IncidentState::open,1767226300000LL,error)&&!error.empty());
        check(!ks::transition_incident(db,1,1,ks::IncidentState::resolved,0,error)&&!error.empty());
        check(ks::transition_incident(db,1,1,ks::IncidentState::resolved,1767226400000LL,error));
        check(ks::delete_history_row(db,1,2,error)); // resolved with correct version deletes
        check(ks::read_alert_history(db).rows.empty());
        std::cout<<"A. Incident state machine legality matrix, stale refusals and protected deletion: PASS\n";
    }

    // B. Evidence associations: validation refusal matrix, limits, hold lifecycle
    // and fail-closed reads.
    {
        const auto db=(path/"evidence.sqlite").string();
        check(ks::append_alert_history(db,{case_event("00000000-0000-4000-8000-000000000043",ks::LiveRule::tcp_ports,33u)},error));
        check(ks::transition_incident(db,1,0,ks::IncidentState::open,1767226000000LL,error));
        const auto bad=[&](ks::EvidenceKind kind,const std::string& seg,std::int64_t ordinal,const std::string& dig,std::int64_t bytes,int check_state,bool pinned){
            return !ks::associate_incident_evidence(db,1,kind,seg,ordinal,1767226300000LL,dig,bytes,check_state,pinned,error)&&!error.empty();
        };
        check(bad(static_cast<ks::EvidenceKind>(0),segment,1,digest,2048,1,true));
        check(bad(static_cast<ks::EvidenceKind>(3),segment,1,digest,2048,1,true));
        check(bad(ks::EvidenceKind::packet_record,"",1,digest,2048,1,true));
        check(bad(ks::EvidenceKind::packet_record,"bad",1,digest,2048,1,true));
        check(bad(ks::EvidenceKind::packet_record,segment,-1,digest,2048,1,true));
        check(bad(ks::EvidenceKind::packet_record,segment,static_cast<std::int64_t>(std::numeric_limits<int>::max())+1,digest,2048,1,true));
        check(bad(ks::EvidenceKind::packet_record,segment,1,std::string(63,'a'),2048,1,true));
        check(bad(ks::EvidenceKind::packet_record,segment,1,std::string(65,'a'),2048,1,true));
        check(bad(ks::EvidenceKind::packet_record,segment,1,std::string(64,'g'),2048,1,true));
        check(bad(ks::EvidenceKind::packet_record,segment,1,digest,0,1,true));
        check(bad(ks::EvidenceKind::packet_record,segment,1,digest,16LL*1024*1024+1,1,true));
        check(bad(ks::EvidenceKind::packet_record,segment,1,digest,2048,-1,true));
        check(bad(ks::EvidenceKind::packet_record,segment,1,digest,2048,5,true));
        check(bad(ks::EvidenceKind::packet_record,segment,1,"",1,0,false));
        check(bad(ks::EvidenceKind::packet_record,segment,1,"",0,0,true));
        check(!ks::associate_incident_evidence(db,0,ks::EvidenceKind::packet_record,segment,1,1767226300000LL,digest,2048,1,true,error)&&!error.empty());
        check(!ks::associate_incident_evidence(db,9999,ks::EvidenceKind::packet_record,segment,1,1767226300000LL,digest,2048,1,true,error)&&!error.empty());
        check(!ks::associate_incident_evidence(db,1,ks::EvidenceKind::packet_record,segment,1,0,digest,2048,1,true,error)&&!error.empty());
        // valid associations and duplicate refusal
        check(ks::associate_incident_evidence(db,1,ks::EvidenceKind::packet_record,segment,7,1767226300000LL,digest,2048,1,true,error));
        check(ks::associate_incident_evidence(db,1,ks::EvidenceKind::segment_artifact,segment,0,1767226400000LL,"",0,0,false,error));
        check(!ks::associate_incident_evidence(db,1,ks::EvidenceKind::packet_record,segment,7,1767226500000LL,digest,2048,1,true,error)&&!error.empty());
        auto rows=ks::read_incident_evidence(db,1,error);
        check(error.empty()&&rows.size()==2u);
        // hold lifecycle: held while open, released on resolve, re-held on reopen,
        // held while any association names the segment, released when the last
        // association is removed
        check(ks::audit::segment_incident_hold(db,segment,error)&&error.empty());
        check(ks::transition_incident(db,1,1,ks::IncidentState::resolved,1767226600000LL,error));
        check(!ks::audit::segment_incident_hold(db,segment,error)&&error.empty());
        check(ks::transition_incident(db,1,2,ks::IncidentState::open,1767226700000LL,error));
        check(ks::audit::segment_incident_hold(db,segment,error)&&error.empty());
        check(!ks::remove_incident_evidence(db,1,ks::EvidenceKind::packet_record,segment,99,error)&&!error.empty());
        check(ks::remove_incident_evidence(db,1,ks::EvidenceKind::packet_record,segment,7,error));
        check(ks::audit::segment_incident_hold(db,segment,error)&&error.empty()); // artifact association still names the segment
        check(ks::remove_incident_evidence(db,1,ks::EvidenceKind::segment_artifact,segment,0,error));
        check(!ks::audit::segment_incident_hold(db,segment,error)&&error.empty());
        std::cout<<"B1. Evidence validation matrix, duplicates and hold lifecycle: PASS\n";
    }
    {
        // association limit, cascade on row deletion and fail-closed reads
        const auto db=(path/"evidence_limit.sqlite").string();
        check(ks::append_alert_history(db,{case_event("00000000-0000-4000-8000-000000000044",ks::LiveRule::tcp_ports,34u)},error));
        check(ks::transition_incident(db,1,0,ks::IncidentState::open,1767226000000LL,error));
        for(std::int64_t ordinal=1;ordinal<=64;++ordinal)
            check(ks::associate_incident_evidence(db,1,ks::EvidenceKind::packet_record,segment,ordinal,1767226300000LL+ordinal,"",0,0,false,error));
        check(!ks::associate_incident_evidence(db,1,ks::EvidenceKind::packet_record,segment,65,1767226400000LL,"",0,0,false,error)&&!error.empty());
        check(ks::read_incident_evidence(db,1,error).size()==64u);
        check(ks::audit::segment_incident_hold(db,segment,error)&&error.empty());
        check(ks::transition_incident(db,1,1,ks::IncidentState::resolved,1767226500000LL,error));
        check(ks::delete_history_row(db,1,2,error));
        check(!ks::audit::segment_incident_hold(db,segment,error)&&error.empty());
        check(ks::read_incident_evidence(db,1,error).empty()); // cascade removed associations
        const auto db2=(path/"evidence_tamper.sqlite").string();
        check(ks::append_alert_history(db2,{case_event("00000000-0000-4000-8000-000000000045",ks::LiveRule::tcp_ports,35u)},error));
        check(ks::associate_incident_evidence(db2,1,ks::EvidenceKind::packet_record,segment,7,1767226300000LL,digest,2048,1,true,error));
        raw_exec(db2,"UPDATE incident_evidence SET digest='zzzz' WHERE incident_key=1;");
        auto tampered=ks::read_incident_evidence(db2,1,error);
        check(tampered.empty()&&!error.empty());
        check(ks::audit::segment_incident_hold((path/"missing.sqlite").string(),segment,error)&&!error.empty());
        std::cout<<"B2. Evidence limit, cascade, fail-closed reads and missing-store hold: PASS\n";
    }

    // C. Interrupted operations: hot-journal crash simulation per write path,
    // recovery on next write with pre-crash state intact, and locked-DB refusal.
    for(int mode=1;mode<=5;++mode){
        std::string name="crash_";
        name+=std::to_string(mode);
        name+=".sqlite";
        const auto db=(path/name).string();
        check(ks::append_alert_history(db,{case_event("00000000-0000-4000-8000-000000000046",ks::LiveRule::tcp_ports,36u)},error));
        std::string command=quoted(self);
        command+=" --crash-writer ";
        command+=quoted(db);
        command+=" ";
        command+=std::to_string(mode);
        check(std::system(command.c_str())==0);
        // the next write opens readwrite, recovers the hot journal and rolls back
        check(ks::transition_incident(db,1,0,ks::IncidentState::open,1767226000000LL,error));
        const auto page=ks::read_alert_history(db);
        check(page.error.empty()&&page.rows.size()==1u);
        const auto& row=page.rows.front();
        check(row.state==ks::IncidentState::open&&row.version==1); // crashed version+1 rolled back
        check(row.owner.empty()&&row.severity!=ks::IncidentSeverity::critical); // mode 2 partial write gone
        check(ks::read_incident_events(db,1,error).size()==1u); // only the legitimate transition
        check(ks::read_incident_evidence(db,1,error).empty()); // mode 3 partial insert gone
        check(ks::read_incident_notes(db,1,error).empty()); // mode 4 partial insert gone
        check(ks::read_response_log(db,1,error).empty()); // mode 5 partial insert gone
        check(!fs::exists(db+"-journal")); // recovery removed the hot journal
    }
    std::cout<<"C1. Mid-transaction crash simulation and recovery on five write paths: PASS\n";
    {
        const auto db=(path/"locked.sqlite").string();
        check(ks::append_alert_history(db,{case_event("00000000-0000-4000-8000-000000000047",ks::LiveRule::tcp_ports,37u)},error));
        sqlite3* raw=nullptr;check(sqlite3_open(db.c_str(),&raw)==SQLITE_OK);
        char* err=nullptr;
        check(sqlite3_exec(raw,"BEGIN EXCLUSIVE;",nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
        check(!ks::transition_incident(db,1,0,ks::IncidentState::open,1767226000000LL,error)&&!error.empty());
        check(sqlite3_exec(raw,"ROLLBACK;",nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
        check(sqlite3_close(raw)==SQLITE_OK);
        check(ks::transition_incident(db,1,0,ks::IncidentState::open,1767226100000LL,error));
        const auto page=ks::read_alert_history(db);
        check(page.error.empty()&&page.rows.front().state==ks::IncidentState::open&&page.rows.front().version==1);
        std::cout<<"C2. Locked-database refusal and post-release integrity: PASS\n";
    }

    // D. Migration integrity: every schema entry point (v1..v5) migrates to v6 in
    // one write with pre-existing data preserved and all tables present.
    {
        const auto v1=(path/"migrate_v1.sqlite").string();
        raw_exec(v1,
            "CREATE TABLE alert_history(id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL, alert_id INTEGER NOT NULL, started_ms INTEGER NOT NULL, "
            "rule TEXT NOT NULL, source TEXT NOT NULL, destination TEXT NOT NULL, vlan INTEGER NOT NULL, transport INTEGER NOT NULL, "
            "threshold_count INTEGER NOT NULL, elapsed_ms INTEGER NOT NULL, evidence TEXT NOT NULL, constituent_a INTEGER NOT NULL, constituent_b INTEGER NOT NULL, "
            "state INTEGER NOT NULL DEFAULT 0 CHECK(state BETWEEN 0 AND 3), version INTEGER NOT NULL DEFAULT 0, UNIQUE(session,alert_id));"
            "CREATE TABLE incident_events(alert_key INTEGER NOT NULL REFERENCES alert_history(id) ON DELETE CASCADE, "
            "sequence INTEGER NOT NULL, at_ms INTEGER NOT NULL, state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 3), PRIMARY KEY(alert_key,sequence));"
            "INSERT INTO alert_history(session,alert_id,started_ms,rule,source,destination,vlan,transport,threshold_count,elapsed_ms,evidence,constituent_a,constituent_b,state,version) "
            "VALUES('00000000-0000-4000-8000-000000000048',41,1767225600000,'Legacy service-port traffic','10.77.0.20','10.77.0.50',0,6,1,1000,"
            "'Accepted packet ordinal 1',0,0,0,0);"
            "PRAGMA application_id=1263741000; PRAGMA user_version=1;");
        check(user_version(v1)==1);
        const auto v1_view=ks::read_alert_history(v1); // read-only open must not migrate
        check(v1_view.error.empty()&&v1_view.rows.size()==1u&&user_version(v1)==1);
        check(ks::add_incident_note(v1,1,"analyst-1","post-migration",1767226000000LL,error)); // write migrates
        check(user_version(v1)==6&&table_count(v1)==9); // 8 application tables + sqlite_sequence
        const auto migrated=ks::read_alert_history(v1);
        check(migrated.error.empty()&&migrated.rows.size()==1u);
        check(migrated.rows.front().rule=="Legacy service-port traffic"&&migrated.rows.front().alert_id==41u&&migrated.rows.front().source=="10.77.0.20");
        check(ks::read_incident_notes(v1,1,error).size()==1u);
        // v2..v5: build a full v6 database, drop tables newer than the entry
        // version and rewind user_version (established simulation pattern)
        const char* drops[4]={
            "DROP TABLE incident_evidence;DROP TABLE incident_notes;DROP TABLE incident_activity;DROP TABLE incident_playbooks;DROP TABLE incident_playbook_progress;DROP TABLE incident_response_log;PRAGMA user_version=2;",
            "DROP TABLE incident_notes;DROP TABLE incident_activity;DROP TABLE incident_playbooks;DROP TABLE incident_playbook_progress;DROP TABLE incident_response_log;PRAGMA user_version=3;",
            "DROP TABLE incident_playbooks;DROP TABLE incident_playbook_progress;DROP TABLE incident_response_log;PRAGMA user_version=4;",
            "DROP TABLE incident_response_log;PRAGMA user_version=5;"
        };
        for(int entry=2;entry<=5;++entry){
            std::string name="migrate_v";
            name+=std::to_string(entry);
            name+=".sqlite";
            const auto db=(path/name).string();
            build_full_db(db);
            raw_exec(db,drops[entry-2]);
            check(user_version(db)==entry);
            const auto before=ks::read_alert_history(db); // read-only open must not migrate
            check(before.error.empty()&&before.rows.size()==1u&&user_version(db)==entry);
            check(ks::read_incident_events(db,1,error).size()==1u);
            check(ks::add_incident_note(db,1,"analyst-1","post-migration",1767226000000LL,error)); // write migrates
            check(user_version(db)==6&&table_count(db)==9);
            const auto after=ks::read_alert_history(db);
            check(after.error.empty()&&after.rows.size()==1u);
            check(after.rows.front().rule==before.rows.front().rule&&after.rows.front().owner=="analyst-1"&&after.rows.front().severity==ks::IncidentSeverity::high);
            check(ks::read_incident_events(db,1,error).size()==1u); // transitions preserved
            const auto notes=ks::read_incident_notes(db,1,error);
            check(error.empty()&&notes.size()==(entry>=4?2u:1u)); // pre-existing note preserved when the table existed
            if(entry>=3)check(ks::read_incident_evidence(db,1,error).size()==1u); // evidence preserved
            // The drop-and-rewind simulation necessarily destroys rows of dropped
            // tables (real entry-version databases never had them); assert the
            // recreated table is honestly empty and usable post-migration.
            check(ks::read_response_log(db,1,error).empty());
            check(ks::log_response_action(db,1,"protect-segment",segment,ks::ResponseOutcome::completed,"post-migration",1767226700000LL,error));
            check(ks::read_response_log(db,1,error).size()==1u);
        }
        std::cout<<"D. Migration integrity from every schema entry point (v1-v5) with data preservation: PASS\n";
    }

    // E. Audit history: kind title coverage and uniqueness, round-trip of every
    // kind including both export kinds, validation refusals, bound and age pruning.
    {
        const auto db=(path/"audit.sqlite").string();
        std::set<std::string> titles;
        int count=0;
        for(int kind=1;kind<=static_cast<int>(ks::audit::Kind::last);++kind){
            const auto k=static_cast<ks::audit::Kind>(kind);
            const std::string title=ks::audit::title(k);
            check(!title.empty()&&title!="Unknown operational event");
            check(titles.insert(title).second); // titles are unique across kinds
            check(ks::audit::append(db,k,1767225600000LL+kind,kind,error));
            ++count;
        }
        check(std::string(ks::audit::title(ks::audit::Kind::incident_report_exported))=="Incident report exported");
        check(std::string(ks::audit::title(ks::audit::Kind::security_report_exported))=="Security report exported");
        const auto entries=ks::audit::journal(db,0,error);
        check(error.empty()&&entries.size()==static_cast<std::size_t>(count));
        for(std::size_t i=0;i<entries.size();++i){
            const int expected=count-static_cast<int>(i); // newest first
            check(entries[i].kind==static_cast<ks::audit::Kind>(expected)&&entries[i].detail==expected);
        }
        check(!ks::audit::append(db,static_cast<ks::audit::Kind>(0),1767226000000LL,0,error)&&!error.empty());
        check(!ks::audit::append(db,static_cast<ks::audit::Kind>(static_cast<int>(ks::audit::Kind::last)+1),1767226000000LL,0,error)&&!error.empty());
        check(!ks::audit::append(db,ks::audit::Kind::incident_open,0,0,error)&&!error.empty());
        check(!ks::audit::append(db,ks::audit::Kind::incident_open,1767226000000LL,-1,error)&&!error.empty());
        // export kinds round-trip with the incident key as detail
        check(ks::audit::append(db,ks::audit::Kind::incident_report_exported,1767226100000LL,77,error));
        check(ks::audit::append(db,ks::audit::Kind::security_report_exported,1767226200000LL,77,error));
        const auto tail=ks::audit::journal(db,0,error);
        check(tail.size()>=2u&&tail[0].kind==ks::audit::Kind::security_report_exported&&tail[0].detail==77);
        check(tail[1].kind==ks::audit::Kind::incident_report_exported&&tail[1].detail==77);
        // bound pruning: newest 4096 retained (journal() pages at 200, so count raw)
        const auto bound_db=(path/"audit_bound.sqlite").string();
        raw_exec(bound_db,
            "CREATE TABLE journal(id INTEGER PRIMARY KEY AUTOINCREMENT,at_ms INTEGER NOT NULL,kind INTEGER NOT NULL,detail INTEGER NOT NULL);"
            "CREATE TABLE fingerprints(segment TEXT PRIMARY KEY,digest TEXT NOT NULL,bytes INTEGER NOT NULL,at_ms INTEGER NOT NULL,checked_ms INTEGER NOT NULL,legacy INTEGER NOT NULL,pinned INTEGER NOT NULL,check_state INTEGER NOT NULL);"
            "CREATE TABLE imports(id INTEGER PRIMARY KEY AUTOINCREMENT,at_ms INTEGER NOT NULL,catalog INTEGER NOT NULL,bytes INTEGER NOT NULL,digest TEXT NOT NULL);"
            "PRAGMA application_id=1263741269; PRAGMA user_version=1;");
        {
            sqlite3* raw=nullptr;check(sqlite3_open(bound_db.c_str(),&raw)==SQLITE_OK);
            std::string bulk="BEGIN;";
            for(int i=1;i<=4100;++i){ bulk+="INSERT INTO journal(at_ms,kind,detail) VALUES("; bulk+=std::to_string(1767225600000LL+i); bulk+=",1,0);"; }
            bulk+="COMMIT;";
            char* err=nullptr;
            check(sqlite3_exec(raw,bulk.c_str(),nullptr,nullptr,&err)==SQLITE_OK);sqlite3_free(err);
            check(sqlite3_close(raw)==SQLITE_OK);
        }
        check(ks::audit::append(bound_db,ks::audit::Kind::incident_open,1767230000000LL,1,error));
        check(raw_int(bound_db,"SELECT count(*) FROM journal")==4096);
        // age pruning: entries older than 30 days relative to the new entry are removed
        const auto age_db=(path/"audit_age.sqlite").string();
        check(ks::audit::append(age_db,ks::audit::Kind::launch,1767225600000LL,0,error));
        check(ks::audit::append(age_db,ks::audit::Kind::shutdown,1767225600000LL+31LL*86400000LL,0,error));
        const auto aged=ks::audit::journal(age_db,0,error);
        check(aged.size()==1u&&aged.front().kind==ks::audit::Kind::shutdown);
        std::cout<<"E. Audit history kind coverage, uniqueness, round-trips, refusals and pruning: PASS\n";
    }

    // F. Report accuracy: golden renderings, gather field-by-field parity with
    // direct reads, and security-report aggregates vs independent calculation.
    {
        const std::string golden_json=R"GOLDEN({"format":"knetsentry-incident-report","format_version":1,"generated_at_ms":1767227200000,"generated_at_utc":"2026-01-01T00:26:40.000Z","source":{"store":"alert_history","schema_version":6},"notices":["Operator case decisions, analyst claims and retained records; not proof of compromise or verified identity.","Retained entries only; older entries may have been pruned at the per-section limits recorded under coverage.","Evidence integrity values are snapshots taken at association time, not live rechecks.","Timestamps are the recorded clocks of each entry; no causation is inferred."],"incident":{"key":1,"alert_id":7,"state":"Open","state_id":1,"severity":"High","severity_id":2,"owner":"analyst-1","description":"doc","case_revision":2,"case_updated_ms":1767226100000,"case_updated_utc":"2026-01-01T00:08:20.000Z","rule":"net.tcp.admin","source_ip":"10.77.0.20","destination_ip":"10.77.0.50","vlan":0,"transport":6,"threshold_count":1,"started_ms":1767225600000,"started_utc":"2026-01-01T00:00:00.000Z","elapsed_ms":1000,"session":"00000000-0000-4000-8000-000000000001","evidence_reference":"Accepted packet ordinal 1","constituent_a":0,"constituent_b":0},"transitions":[],"evidence":[],"notes":[],"playbooks":[],"response_log":[],"timeline":[],"coverage":{"transitions":{"retained":0,"limit":64},"evidence":{"retained":0,"limit":64},"notes":{"retained":0,"limit":128},"case_activity":{"retained":0,"limit":256},"playbooks":{"retained":0,"limit":8},"playbook_progress":{"retained":0,"limit":512},"response_log":{"retained":0,"limit":1024},"timeline":{"retained":0,"limit":2056}}})GOLDEN";
        const std::string golden_md=R"GOLDEN(# KnetSentry incident report — incident #1

- Format: knetsentry-incident-report v1
- Generated: 2026-01-01T00:26:40.000Z (1767227200000 ms)
- Source: alert_history store, schema v6
- Content: operator case decisions, analyst claims and retained records; not proof of compromise or verified identity.
- Retained entries only; older entries may have been pruned at the per-section limits listed under Coverage.
- Evidence integrity values are snapshots taken at association time, not live rechecks; timestamps are recorded clocks and imply no causation.

## Case

| Field | Value |
| --- | --- |
| State | Open |
| Severity | High |
| Owner | analyst-1 |
| Description | doc |
| Case revision | 2 |
| Case fields updated | 2026-01-01T00:08:20.000Z |
| Rule | net.tcp.admin |
| Source IP | 10.77.0.20 |
| Destination IP | 10.77.0.50 |
| VLAN | untagged |
| Transport | TCP |
| Threshold count | 1 |
| Session started | 2026-01-01T00:00:00.000Z |
| Elapsed ms | 1000 |
| Session | 00000000-0000-4000-8000-000000000001 |
| Alert ID | 7 |
| Evidence reference | Accepted packet ordinal 1 |
| Constituent alert IDs | 0 / 0 |

## Lifecycle transitions (chronological)

None retained.

## Evidence associations (chronological)

None retained.

## Analyst notes (chronological)

None retained.

## Response playbooks

None started.

## Response action history (chronological)

None retained.

## Unified timeline (chronological)

None retained.

## Coverage

- Lifecycle transitions: 0 retained (limit 64)
- Evidence associations: 0 retained (limit 64)
- Analyst notes: 0 retained (limit 128)
- Case-field activity: 0 retained (limit 256)
- Playbooks: 0 retained (limit 8)
- Playbook step progress: 0 retained (limit 512)
- Response log: 0 retained (limit 1024)
- Unified timeline: 0 retained (limit 2056)
)GOLDEN";
        check(ks::report::json(golden_incident_input())==golden_json);
        check(ks::report::markdown(golden_incident_input())==golden_md);
        const std::string golden_sec_json=R"GOLDEN({"format":"knetsentry-security-report","format_version":1,"generated_at_ms":1767227200000,"generated_at_utc":"2026-01-01T00:26:40.000Z","notices":["Metrics are derived from retained stored data only; session-local state (live capture, discovery, custom Sigma or authored rules) is never persisted and is excluded.","Missing or unreadable sources are labeled unavailable; absent data is never rendered as zero.","Counts are bounded samples with the stated limits, not lifetime totals; no causation, coverage or identity guarantee is implied."],"detection_coverage":{"alert_history":{"available":false,"examined_rows":0,"partial":false,"unmatched_rule_rows":0,"limitation":"No available retained alert store"},"rules":[{"key":"net.tcp.admin","title":"Inbound remote-administration-port traffic","technique":"","level":"Review","threshold":1,"fired_retained":0}],"catalogs":[{"name":"CVE (NVD local cache)","available":false,"limitation":"No available intelligence store"}]},"monitored_assets":{"observations":{"available":false,"limitation":"No available scoped asset history"},"software_inventory":{"available":false,"limitation":"No available software inventory store"}},"security_trends":{"alert_days":[],"limitation":"Retained alert rows bucketed by session-start UTC day; bounded by the examined history page, not lifetime trends"},"event_volumes":{"alert_history":{"available":false,"limitation":"No available retained alert store"},"packet_index":{"available":false,"limitation":"No available selected packet index"},"imported_logs":{"available":false,"limitation":"No available imported-log store"}},"incident_activity":{"by_state":{"alert_only":0,"open":0,"investigating":0,"resolved":0},"by_severity":{"low":0,"medium":0,"high":0,"critical":0},"activity_counts":{"transitions":0,"notes":0,"evidence_associations":0,"case_edits":0,"playbooks_started":0,"playbook_steps":0,"response_actions":0},"timelines":{"examined":0,"unreadable":0},"limitation":"Aggregated over the examined history page (newest 200 retained rows); per-incident retention limits apply"}})GOLDEN";
        const std::string golden_sec_md=R"GOLDEN(# KnetSentry operational security report

- Generated: 2026-01-01T00:26:40.000Z
- Format: knetsentry-security-report v1
- Metrics are derived from retained stored data only; session-local state (live capture, discovery, custom Sigma or authored rules) is never persisted and is excluded.
- Missing or unreadable sources are labeled unavailable; absent data is never rendered as zero.
- Counts are bounded samples with the stated limits, not lifetime totals; no causation, coverage or identity guarantee is implied.

## Detection coverage

- Alert history: unavailable, 0 examined rows
No available retained alert store

| Rule | Title | Technique | Level | Threshold | Firings (retained) |
| --- | --- | --- | --- | --- | --- |
| net.tcp.admin | Inbound remote-administration-port traffic | — | Review | 1 | 0 |

| Catalog | Status | Retained count | Version | Last import UTC | Limitation |
| --- | --- | --- | --- | --- | --- |
| CVE (NVD local cache) | unavailable | — | — | — | No available intelligence store |

## Monitored assets

- Scoped observations: unavailable
No available scoped asset history
- Software inventory: unavailable
No available software inventory store

## Security trends

No retained alert rows to bucket.
Retained alert rows bucketed by session-start UTC day; bounded by the examined history page, not lifetime trends.

## Event volumes

| Source | Status | Examined rows | Detail | Limitation |
| --- | --- | --- | --- | --- |
| Alert history | unavailable | — | — | No available retained alert store |
| Packet index | unavailable | — | — | No available selected packet index |
| Imported logs | unavailable | — | — | No available imported-log store |

## Incident activity

| Metric | Count |
| --- | --- |
| Alert-only rows | 0 |
| Open incidents | 0 |
| Investigating incidents | 0 |
| Resolved incidents | 0 |
| Severity low | 0 |
| Severity medium | 0 |
| Severity high | 0 |
| Severity critical | 0 |
| Lifecycle transitions | 0 |
| Analyst notes | 0 |
| Evidence associations | 0 |
| Case-field edits | 0 |
| Playbooks started | 0 |
| Playbook steps checked | 0 |
| Response actions | 0 |

Aggregated over the examined history page (newest 200 retained rows); per-incident retention limits apply. Timelines examined: 0, unreadable: 0 (unreadable timelines are excluded from activity counts).
)GOLDEN";
        check(ks::secreport::json(golden_security_report())==golden_sec_json);
        check(ks::secreport::markdown(golden_security_report())==golden_sec_md);
        // gather parity: report content matches direct reads field-by-field
        const auto db=(path/"accuracy.sqlite").string();
        build_full_db(db);
        ks::report::Input gathered;
        check(ks::report::gather(db,1,gathered,error));
        check(error.empty()&&gathered.row.key==1&&gathered.schema_version==6u);
        ks::HistoryRow direct_row;unsigned direct_version=0;
        check(ks::read_history_row(db,1,direct_row,direct_version,error));
        check(gathered.row.key==direct_row.key&&gathered.row.session==direct_row.session&&gathered.row.alert_id==direct_row.alert_id);
        check(gathered.row.rule==direct_row.rule&&gathered.row.source==direct_row.source&&gathered.row.destination==direct_row.destination);
        check(gathered.row.state==direct_row.state&&gathered.row.severity==direct_row.severity&&gathered.row.owner==direct_row.owner);
        check(gathered.row.description==direct_row.description&&gathered.row.version==direct_row.version&&gathered.row.updated_ms==direct_row.updated_ms);
        const auto direct_transitions=ks::read_incident_events(db,1,error);
        check(gathered.transitions.size()==direct_transitions.size());
        for(std::size_t i=0;i<direct_transitions.size();++i)
            check(gathered.transitions[i].sequence==direct_transitions[i].sequence&&gathered.transitions[i].at==direct_transitions[i].at&&gathered.transitions[i].state==direct_transitions[i].state);
        const auto direct_evidence=ks::read_incident_evidence(db,1,error);
        check(gathered.evidence.size()==direct_evidence.size());
        for(std::size_t i=0;i<direct_evidence.size();++i)
            check(gathered.evidence[i].segment==direct_evidence[i].segment&&gathered.evidence[i].digest==direct_evidence[i].digest&&gathered.evidence[i].bytes==direct_evidence[i].bytes&&gathered.evidence[i].pinned==direct_evidence[i].pinned);
        const auto direct_notes=ks::read_incident_notes(db,1,error);
        check(gathered.notes.size()==direct_notes.size()&&gathered.notes.front().body==direct_notes.front().body&&gathered.notes.front().author==direct_notes.front().author);
        const auto direct_playbooks=ks::read_incident_playbooks(db,1,error);
        check(gathered.playbooks.size()==direct_playbooks.size()&&gathered.playbooks.front().instance.playbook==direct_playbooks.front().playbook);
        const auto direct_progress=ks::read_incident_playbook_progress(db,1,"port-scan-triage",error);
        check(gathered.playbooks.front().progress.size()==direct_progress.size()&&gathered.playbooks.front().progress.front().step==direct_progress.front().step);
        const auto direct_responses=ks::read_response_log(db,1,error);
        check(gathered.responses.size()==direct_responses.size()&&gathered.responses.front().outcome==direct_responses.front().outcome&&gathered.responses.front().detail==direct_responses.front().detail);
        const auto direct_timeline=ks::read_incident_timeline(db,1,error);
        check(gathered.timeline.size()==direct_timeline.size());
        // security report aggregates vs independent calculation
        const auto sec_db=(path/"accuracy_sec.sqlite").string();
        auto first=case_event("00000000-0000-4000-8000-000000000051",ks::LiveRule::tcp_ports,51u);
        auto second=case_event("00000000-0000-4000-8000-000000000052",ks::LiveRule::admin,52u,1767225600000LL+86400000LL);
        check(ks::append_alert_history(sec_db,{first},error));
        check(ks::append_alert_history(sec_db,{second},error));
        check(ks::transition_incident(sec_db,1,0,ks::IncidentState::open,1767226000000LL,error));
        check(ks::add_incident_note(sec_db,1,"analyst-1","note",1767226100000LL,error));
        ks::secreport::Paths paths; paths.alert_history=sec_db;
        ks::secreport::Report report;
        check(ks::secreport::gather(paths,1767227200000LL,report,error));
        check(error.empty()&&report.history_available&&report.history_examined==2u);
        // independent calculation from direct reads
        const auto page=ks::read_alert_history(sec_db);
        std::map<std::string,std::uint64_t> expected_days;
        std::array<std::uint64_t,4> expected_states{};
        std::uint64_t expected_fired=0,expected_notes=0,expected_transitions=0;
        for(const auto& row:page.rows){
            ++expected_states[static_cast<std::size_t>(row.state)];
            ++expected_days[ks::report::utc_text(row.started_ms).substr(0,10)];
            for(const auto& definition:ks::rule_registry)if(row.rule==definition.key||row.rule==definition.title){++expected_fired;break;}
            const auto timeline=ks::read_incident_timeline(sec_db,row.key,error);
            check(error.empty());
            for(const auto& entry:timeline){
                if(entry.kind==ks::TimelineKind::note)++expected_notes;
                if(entry.kind==ks::TimelineKind::transition)++expected_transitions;
            }
        }
        check(report.incidents_by_state==expected_states);
        check(report.alert_days.size()==expected_days.size());
        for(const auto& [day,count]:expected_days){
            bool found=false;
            for(const auto& bucket:report.alert_days)if(bucket.first==day&&bucket.second==count){found=true;break;}
            check(found);
        }
        std::uint64_t fired_total=0;for(const auto& rule:report.rules)fired_total+=rule.fired;
        check(fired_total==expected_fired&&report.history_unmatched==0u);
        check(report.notes==expected_notes&&report.transitions==expected_transitions);
        check(report.timelines_examined==2u&&report.timelines_unreadable==0u);
        std::cout<<"F. Report accuracy: golden renderings, gather parity and independent aggregate verification: PASS\n";
    }

    // G. Authorization and validation refusal matrices (core level).
    {
        const auto db=(path/"authorization.sqlite").string();
        check(ks::append_alert_history(db,{case_event("00000000-0000-4000-8000-000000000061",ks::LiveRule::tcp_ports,61u)},error));
        check(ks::transition_incident(db,1,0,ks::IncidentState::open,1767226000000LL,error));
        // response log matrix
        const auto bad_response=[&](const std::string& action,const std::string& target,ks::ResponseOutcome outcome,const std::string& detail){
            return !ks::log_response_action(db,1,action,target,outcome,detail,1767226600000LL,error)&&!error.empty();
        };
        check(bad_response("",segment,ks::ResponseOutcome::completed,"x"));
        check(bad_response("Protect-Segment",segment,ks::ResponseOutcome::completed,"x"));
        check(bad_response("bad_key",segment,ks::ResponseOutcome::completed,"x"));
        check(bad_response(std::string(65,'a'),segment,ks::ResponseOutcome::completed,"x"));
        check(bad_response("protect-segment","bad",ks::ResponseOutcome::completed,"x"));
        check(bad_response("protect-segment",segment,static_cast<ks::ResponseOutcome>(0),"x"));
        check(bad_response("protect-segment",segment,static_cast<ks::ResponseOutcome>(8),"x"));
        check(bad_response("protect-segment",segment,ks::ResponseOutcome::completed,std::string(257,'x')));
        check(bad_response("protect-segment",segment,ks::ResponseOutcome::completed,"bad\ndetail"));
        check(!ks::log_response_action(db,0,"protect-segment",segment,ks::ResponseOutcome::completed,"x",1767226600000LL,error)&&!error.empty());
        check(!ks::log_response_action(db,9999,"protect-segment",segment,ks::ResponseOutcome::completed,"x",1767226600000LL,error)&&!error.empty());
        check(!ks::log_response_action(db,1,"protect-segment",segment,ks::ResponseOutcome::completed,"x",0,error)&&!error.empty());
        check(ks::log_response_action(db,1,"protect-segment","",ks::ResponseOutcome::refused_disabled,std::string(256,'x'),1767226600000LL,error)); // empty target and limit-length detail accepted
        check(ks::read_response_log(db,1,error).size()==1u);
        // note matrix
        check(!ks::add_incident_note(db,1,std::string(65,'a'),"body",1767226700000LL,error)&&!error.empty());
        check(!ks::add_incident_note(db,1,"bad\nauthor","body",1767226700000LL,error)&&!error.empty());
        check(!ks::add_incident_note(db,1,"author",std::string(2049,'x'),1767226700000LL,error)&&!error.empty());
        check(!ks::add_incident_note(db,1,"author","bad\rbody",1767226700000LL,error)&&!error.empty());
        check(!ks::add_incident_note(db,1,"author","",1767226700000LL,error)&&!error.empty());
        check(!ks::add_incident_note(db,9999,"author","body",1767226700000LL,error)&&!error.empty());
        check(ks::add_incident_note(db,1,std::string(64,'a'),std::string(2048,'x'),1767226700000LL,error));
        check(ks::add_incident_note(db,1,"author","line one\nline two",1767226800000LL,error)); // multi-line accepted
        check(ks::read_incident_notes(db,1,error).size()==2u);
        // case-field matrix
        check(!ks::update_incident_fields(db,1,1,ks::IncidentSeverity::high,std::string(65,'a'),"d",1767226900000LL,error)&&!error.empty());
        check(!ks::update_incident_fields(db,1,1,ks::IncidentSeverity::high,"o",std::string(201,'x'),1767226900000LL,error)&&!error.empty());
        check(!ks::update_incident_fields(db,1,1,ks::IncidentSeverity::high,"bad\nowner","d",1767226900000LL,error)&&!error.empty());
        check(!ks::update_incident_fields(db,1,1,static_cast<ks::IncidentSeverity>(4),"o","d",1767226900000LL,error)&&!error.empty());
        check(ks::update_incident_fields(db,1,1,ks::IncidentSeverity::critical,std::string(64,'a'),std::string(200,'x'),1767226900000LL,error));
        // note deletion is explicit and validated
        check(!ks::delete_incident_note(db,1,99,error)&&!error.empty());
        check(ks::delete_incident_note(db,1,1,error));
        check(ks::read_incident_notes(db,1,error).size()==1u);
        std::cout<<"G. Authorization and validation refusal matrices: PASS\n";
    }

    fs::remove_all(path);
    std::cout<<"M11.8 incident and evidence integrity suite: ALL CASES PASS\n";
    return 0;
}
