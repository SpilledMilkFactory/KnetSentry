// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "alert_history.hpp"
#include "operational_audit.hpp"
#include "playbook_registry.hpp"
#include "sigma_model.hpp"
#include <sqlite3.h>
#include <memory>
#include <limits>
#include <algorithm>
namespace ks {
namespace {
using Db=std::unique_ptr<sqlite3,decltype(&sqlite3_close)>;
using Stmt=std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)>;
// Shared table column definitions so fresh creation and migrations stay identical.
constexpr auto evidence_columns="incident_key INTEGER NOT NULL REFERENCES alert_history(id) ON DELETE CASCADE, "
 "kind INTEGER NOT NULL CHECK(kind BETWEEN 1 AND 2), segment TEXT NOT NULL, ordinal INTEGER NOT NULL DEFAULT 0, "
 "added_ms INTEGER NOT NULL, digest TEXT NOT NULL DEFAULT '', bytes INTEGER NOT NULL DEFAULT 0, "
 "check_state INTEGER NOT NULL DEFAULT 0, pinned INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(incident_key,kind,segment,ordinal)";
constexpr auto notes_columns="incident_key INTEGER NOT NULL REFERENCES alert_history(id) ON DELETE CASCADE, "
 "sequence INTEGER NOT NULL, at_ms INTEGER NOT NULL, author TEXT NOT NULL DEFAULT '', body TEXT NOT NULL, "
 "PRIMARY KEY(incident_key,sequence)";
constexpr auto activity_columns="incident_key INTEGER NOT NULL REFERENCES alert_history(id) ON DELETE CASCADE, "
 "sequence INTEGER NOT NULL, at_ms INTEGER NOT NULL, kind INTEGER NOT NULL CHECK(kind BETWEEN 1 AND 1), "
 "summary TEXT NOT NULL, PRIMARY KEY(incident_key,sequence)";
constexpr auto playbooks_columns="incident_key INTEGER NOT NULL REFERENCES alert_history(id) ON DELETE CASCADE, "
 "playbook TEXT NOT NULL, started_ms INTEGER NOT NULL, PRIMARY KEY(incident_key,playbook)";
constexpr auto playbook_progress_columns="incident_key INTEGER NOT NULL REFERENCES alert_history(id) ON DELETE CASCADE, "
 "playbook TEXT NOT NULL, step INTEGER NOT NULL, done_ms INTEGER NOT NULL, PRIMARY KEY(incident_key,playbook,step)";
constexpr auto responselog_columns="incident_key INTEGER NOT NULL REFERENCES alert_history(id) ON DELETE CASCADE, "
 "sequence INTEGER NOT NULL, at_ms INTEGER NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, "
 "outcome INTEGER NOT NULL CHECK(outcome BETWEEN 1 AND 7), detail TEXT NOT NULL DEFAULT '', PRIMARY KEY(incident_key,sequence)";
// Composed with member appends only: GCC 12 -O3 emits a -Wrestrict false positive on
// free operator+ string concatenation chains.
const std::string schema=[]{
    std::string s=
        "CREATE TABLE IF NOT EXISTS alert_history("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL, alert_id INTEGER NOT NULL, started_ms INTEGER NOT NULL, "
        "rule TEXT NOT NULL, source TEXT NOT NULL, destination TEXT NOT NULL, vlan INTEGER NOT NULL, transport INTEGER NOT NULL, "
        "threshold_count INTEGER NOT NULL, elapsed_ms INTEGER NOT NULL, evidence TEXT NOT NULL, constituent_a INTEGER NOT NULL, constituent_b INTEGER NOT NULL, "
        "state INTEGER NOT NULL DEFAULT 0 CHECK(state BETWEEN 0 AND 3), version INTEGER NOT NULL DEFAULT 0, "
        "severity INTEGER NOT NULL DEFAULT 1 CHECK(severity BETWEEN 0 AND 3), owner TEXT NOT NULL DEFAULT '', "
        "description TEXT NOT NULL DEFAULT '', updated_ms INTEGER NOT NULL DEFAULT 0, UNIQUE(session,alert_id));"
        "CREATE TABLE IF NOT EXISTS incident_events(alert_key INTEGER NOT NULL REFERENCES alert_history(id) ON DELETE CASCADE, "
        "sequence INTEGER NOT NULL, at_ms INTEGER NOT NULL, state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 3), PRIMARY KEY(alert_key,sequence));";
    s+="CREATE TABLE IF NOT EXISTS incident_evidence(";s+=evidence_columns;s+=");";
    s+="CREATE TABLE IF NOT EXISTS incident_notes(";s+=notes_columns;s+=");";
    s+="CREATE TABLE IF NOT EXISTS incident_activity(";s+=activity_columns;s+=");";
    s+="CREATE TABLE IF NOT EXISTS incident_playbooks(";s+=playbooks_columns;s+=");";
    s+="CREATE TABLE IF NOT EXISTS incident_playbook_progress(";s+=playbook_progress_columns;s+=");";
    s+="CREATE TABLE IF NOT EXISTS incident_response_log(";s+=responselog_columns;s+=");";
    return s;
}();
// Transactional migrations to v6. The trailing COMMIT closes the BEGIN IMMEDIATE issued by open_db.
const std::string migrate_v1=[]{
    std::string s=
        "ALTER TABLE alert_history ADD COLUMN severity INTEGER NOT NULL DEFAULT 1 CHECK(severity BETWEEN 0 AND 3);"
        "ALTER TABLE alert_history ADD COLUMN owner TEXT NOT NULL DEFAULT '';"
        "ALTER TABLE alert_history ADD COLUMN description TEXT NOT NULL DEFAULT '';"
        "ALTER TABLE alert_history ADD COLUMN updated_ms INTEGER NOT NULL DEFAULT 0;";
    s+="CREATE TABLE incident_evidence(";s+=evidence_columns;s+=");";
    s+="CREATE TABLE incident_notes(";s+=notes_columns;s+=");";
    s+="CREATE TABLE incident_activity(";s+=activity_columns;s+=");";
    s+="CREATE TABLE incident_playbooks(";s+=playbooks_columns;s+=");";
    s+="CREATE TABLE incident_playbook_progress(";s+=playbook_progress_columns;s+=");";
    s+="CREATE TABLE incident_response_log(";s+=responselog_columns;s+=");";
    s+="PRAGMA user_version=6; COMMIT";
    return s;
}();
const std::string migrate_v2=[]{
    std::string s;
    s+="CREATE TABLE incident_evidence(";s+=evidence_columns;s+=");";
    s+="CREATE TABLE incident_notes(";s+=notes_columns;s+=");";
    s+="CREATE TABLE incident_activity(";s+=activity_columns;s+=");";
    s+="CREATE TABLE incident_playbooks(";s+=playbooks_columns;s+=");";
    s+="CREATE TABLE incident_playbook_progress(";s+=playbook_progress_columns;s+=");";
    s+="CREATE TABLE incident_response_log(";s+=responselog_columns;s+=");";
    s+="PRAGMA user_version=6; COMMIT";
    return s;
}();
const std::string migrate_v3=[]{
    std::string s;
    s+="CREATE TABLE incident_notes(";s+=notes_columns;s+=");";
    s+="CREATE TABLE incident_activity(";s+=activity_columns;s+=");";
    s+="CREATE TABLE incident_playbooks(";s+=playbooks_columns;s+=");";
    s+="CREATE TABLE incident_playbook_progress(";s+=playbook_progress_columns;s+=");";
    s+="CREATE TABLE incident_response_log(";s+=responselog_columns;s+=");";
    s+="PRAGMA user_version=6; COMMIT";
    return s;
}();
const std::string migrate_v4=[]{
    std::string s;
    s+="CREATE TABLE incident_playbooks(";s+=playbooks_columns;s+=");";
    s+="CREATE TABLE incident_playbook_progress(";s+=playbook_progress_columns;s+=");";
    s+="CREATE TABLE incident_response_log(";s+=responselog_columns;s+=");";
    s+="PRAGMA user_version=6; COMMIT";
    return s;
}();
const std::string migrate_v5=[]{
    std::string s;
    s+="CREATE TABLE incident_response_log(";s+=responselog_columns;s+=");";
    s+="PRAGMA user_version=6; COMMIT";
    return s;
}();
bool exec(sqlite3* db,const char* sql,std::string& error) {
    if (sqlite3_exec(db,sql,nullptr,nullptr,nullptr)==SQLITE_OK) return true;
    error=sqlite3_errmsg(db); return false;
}
Db open_db(const std::string& path,bool write,std::string& error,int* version_out=nullptr) {
    sqlite3* raw=nullptr;
    if (path.empty()) {error="History storage unavailable"; return {nullptr,sqlite3_close};}
    const int rc=sqlite3_open_v2(path.c_str(),&raw,(write?SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE:SQLITE_OPEN_READONLY)|SQLITE_OPEN_NOFOLLOW,nullptr);
    Db db(raw,sqlite3_close);
    if (rc!=SQLITE_OK) {error=raw?sqlite3_errmsg(raw):"Cannot open history"; return {nullptr,sqlite3_close};}
    sqlite3_busy_timeout(raw,0); sqlite3_limit(raw,SQLITE_LIMIT_LENGTH,65536);
    if (!exec(raw,"PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;",error)) return {nullptr,sqlite3_close};
    // Do not accept arbitrary pre-existing databases or an unknown schema version.
    sqlite3_stmt* version_raw=nullptr;
    if (sqlite3_prepare_v2(raw,"PRAGMA user_version",-1,&version_raw,nullptr)!=SQLITE_OK) {error=sqlite3_errmsg(raw); return {nullptr,sqlite3_close};}
    Stmt version(version_raw,sqlite3_finalize);
    if (sqlite3_step(version.get())!=SQLITE_ROW) {error=sqlite3_errmsg(raw); return {nullptr,sqlite3_close};}
    int v=sqlite3_column_int(version.get(),0); version.reset();
    sqlite3_stmt* app_raw=nullptr;
    if (sqlite3_prepare_v2(raw,"PRAGMA application_id",-1,&app_raw,nullptr)!=SQLITE_OK) {error=sqlite3_errmsg(raw); return {nullptr,sqlite3_close};}
    Stmt app(app_raw,sqlite3_finalize);
    if (sqlite3_step(app.get())!=SQLITE_ROW) {error=sqlite3_errmsg(raw); return {nullptr,sqlite3_close};}
    const int application=sqlite3_column_int(app.get(),0); app.reset();
    if (application!=0 && application!=1263741000) {error="Unsupported alert history schema"; return {nullptr,sqlite3_close};}
    if (write && v==0 && application==0) {
        if (!exec(raw,"BEGIN IMMEDIATE",error)) return {nullptr,sqlite3_close};
        sqlite3_stmt* objects_raw=nullptr;
        if(sqlite3_prepare_v2(raw,"SELECT count(*) FROM sqlite_schema",-1,&objects_raw,nullptr)!=SQLITE_OK) {error=sqlite3_errmsg(raw);return {nullptr,sqlite3_close};}
        Stmt objects(objects_raw,sqlite3_finalize);
        if(sqlite3_step(objects.get())!=SQLITE_ROW || sqlite3_column_int64(objects.get(),0)!=0) {error="Refusing nonempty unrelated database";return {nullptr,sqlite3_close};}
        objects.reset();
        if (!exec(raw,schema.c_str(),error) || !exec(raw,"PRAGMA application_id=1263741000; PRAGMA user_version=6; COMMIT",error)) return {nullptr,sqlite3_close};
        v=6;
    } else if (application==1263741000 && v==1 && write) {
        if (!exec(raw,"BEGIN IMMEDIATE",error) || !exec(raw,migrate_v1.c_str(),error)) return {nullptr,sqlite3_close};
        v=6;
    } else if (application==1263741000 && v==2 && write) {
        if (!exec(raw,"BEGIN IMMEDIATE",error) || !exec(raw,migrate_v2.c_str(),error)) return {nullptr,sqlite3_close};
        v=6;
    } else if (application==1263741000 && v==3 && write) {
        if (!exec(raw,"BEGIN IMMEDIATE",error) || !exec(raw,migrate_v3.c_str(),error)) return {nullptr,sqlite3_close};
        v=6;
    } else if (application==1263741000 && v==4 && write) {
        if (!exec(raw,"BEGIN IMMEDIATE",error) || !exec(raw,migrate_v4.c_str(),error)) return {nullptr,sqlite3_close};
        v=6;
    } else if (application==1263741000 && v==5 && write) {
        if (!exec(raw,"BEGIN IMMEDIATE",error) || !exec(raw,migrate_v5.c_str(),error)) return {nullptr,sqlite3_close};
        v=6;
    } else if (!(application==1263741000 && (v==1 || v==2 || v==3 || v==4 || v==5 || v==6))) {error="Unsupported alert history schema"; return {nullptr,sqlite3_close};}
    if (version_out) *version_out=v;
    if (write && !exec(raw,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA max_page_count=32768;",error)) return {nullptr,sqlite3_close};
    return db;
}
Stmt prepare(sqlite3* db,const char* sql,std::string& error) {
    sqlite3_stmt* raw=nullptr; if (sqlite3_prepare_v2(db,sql,-1,&raw,nullptr)!=SQLITE_OK) error=sqlite3_errmsg(db);
    return Stmt(raw,sqlite3_finalize);
}
bool txt(sqlite3_stmt* stmt,int idx,const std::string& value) {return sqlite3_bind_text(stmt,idx,value.data(),static_cast<int>(value.size()),SQLITE_TRANSIENT)==SQLITE_OK;}
bool num(sqlite3_stmt* stmt,int idx,std::int64_t value) {return sqlite3_bind_int64(stmt,idx,value)==SQLITE_OK;}
bool good_uint(std::uint64_t n) {return n<=static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());}
std::string text_col(sqlite3_stmt* stmt,int idx) {
    const auto* str=sqlite3_column_text(stmt,idx); const auto len=sqlite3_column_bytes(stmt,idx);
    return str && len>=0 && len<=4096 ? std::string(reinterpret_cast<const char*>(str),static_cast<std::size_t>(len)) : std::string{};
}
bool valid_session(const std::string& id) {
    if(id.size()!=36u) return false;
    for(std::size_t i=0;i<id.size();++i) {const char ch=id[i]; if(i==8u||i==13u||i==18u||i==23u) {if(ch!='-') return false;} else if(!((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f'))) return false;}
    return true;
}
bool valid_evidence(const LiveEvidence& e) {
    return !e.application && e.observation>0u && good_uint(e.observation) && good_uint(e.elapsed_ms) && e.vlan<=4094u && (e.transport==6u||e.transport==17u) && e.port>0u && e.port<=65535u && e.source.value.index()==e.destination.value.index();
}
bool valid_event(const HistoryEvent& entry) {
    const auto& a=entry.alert; const auto rule=static_cast<int>(a.rule);
    const bool correlated=a.rule==LiveRule::tcp_correlation||a.rule==LiveRule::udp_correlation;
    return valid_session(entry.session) && entry.started_ms>0 && a.id>0u && good_uint(a.id) && rule>=0 && rule<static_cast<int>(LiveRule::dns_rcode) && a.rcode==0u && a.count>0u && a.count<=12u && valid_evidence(a.first)&&valid_evidence(a.last)&&a.first.vlan==a.last.vlan&&a.first.transport==a.last.transport&&a.first.source==a.last.source&&a.first.elapsed_ms<=a.last.elapsed_ms && (correlated?(a.constituent_a>0u&&a.constituent_b>0u&&a.constituent_a<a.id&&a.constituent_b<a.id&&a.constituent_a!=a.constituent_b&&a.first.observation!=a.last.observation):(!a.constituent_a&&!a.constituent_b));
}
std::string evidence_text(const LiveEvidence& e) {return "Accepted packet ordinal "+std::to_string(e.observation)+" at "+std::to_string(e.elapsed_ms)+" ms: "+address_text(e.source)+" -> "+address_text(e.destination)+", destination port "+std::to_string(e.port);}
// Triage severity defaults from the originating rule's registry level.
IncidentSeverity default_severity(LiveRule rule) {
    const auto& def=definition(rule_id(rule));
    return std::string_view(def.level)=="Information"?IncidentSeverity::low:IncidentSeverity::medium;
}
bool hex_lower(char ch) {return (ch>='0'&&ch<='9')||(ch>='a'&&ch<='f');}
// Integrity snapshot taken at association time; an empty digest honestly records that no
// baseline was retained then, and cannot claim bytes, a check state or protection.
bool valid_snapshot(const std::string& digest,std::int64_t bytes,int check_state,bool pinned) {
    if(digest.empty()) return bytes==0&&check_state==0&&!pinned;
    if(digest.size()!=64u||bytes<24||bytes>audit::artifact_bytes_limit||check_state<0||check_state>4) return false;
    for(const char ch:digest) if(!hex_lower(ch)) return false;
    return true;
}
bool valid_association(EvidenceKind kind,const std::string& segment,std::int64_t ordinal) {
    const int k=static_cast<int>(kind);
    if(k<1||k>2||!audit::valid_segment(segment)||ordinal<0||ordinal>std::numeric_limits<int>::max()) return false;
    return kind==EvidenceKind::packet_record?ordinal>=1:ordinal==0;
}
bool done(sqlite3* db,sqlite3_stmt* stmt,std::string& error) {if(sqlite3_step(stmt)==SQLITE_DONE) return true; error=sqlite3_errmsg(db); return false;}
}
const char* incident_state_title(IncidentState state) {
    switch(state) {case IncidentState::unassigned:return "Alert only";case IncidentState::open:return "Open";case IncidentState::investigating:return "Investigating";case IncidentState::resolved:return "Resolved";}
    return "Unknown";
}
const char* incident_severity_title(IncidentSeverity severity) {
    switch(severity) {case IncidentSeverity::low:return "Low";case IncidentSeverity::medium:return "Medium";case IncidentSeverity::high:return "High";case IncidentSeverity::critical:return "Critical";}
    return "Unknown";
}
const char* incident_evidence_kind_title(EvidenceKind kind) {
    switch(kind) {case EvidenceKind::packet_record:return "Packet record";case EvidenceKind::segment_artifact:return "Segment artifact";}
    return "Unknown";
}
const char* incident_timeline_kind_title(TimelineKind kind) {
    switch(kind) {
    case TimelineKind::transition:return "Lifecycle transition";
    case TimelineKind::note:return "Analyst note";
    case TimelineKind::evidence_association:return "Evidence association";
    case TimelineKind::case_fields_updated:return "Case fields updated";
    case TimelineKind::playbook_started:return "Playbook started";
    case TimelineKind::playbook_step:return "Playbook step checked";
    case TimelineKind::response_action:return "Response action";
    }
    return "Unknown";
}
bool append_alert_history(const std::string& path,const std::vector<HistoryEvent>& batch,std::string& error) {
    error.clear(); if(batch.empty()) return true;
    if(batch.size()>ContinuousDetection::history_batch_limit) {error="History batch exceeds limit"; return false;}
    for(const auto& entry:batch) if(!valid_event(entry)) {error="Invalid or nonpersistable alert evidence"; return false;}
    auto db=open_db(path,true,error); if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error)) return false;
    auto insert=prepare(db.get(),"INSERT INTO alert_history(session,alert_id,started_ms,rule,source,destination,vlan,transport,threshold_count,elapsed_ms,evidence,constituent_a,constituent_b,severity) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(session,alert_id) DO NOTHING",error);
    auto duplicate=prepare(db.get(),"SELECT 1 FROM alert_history WHERE session=? AND alert_id=? AND started_ms=? AND rule=? AND source=? AND destination=? AND vlan=? AND transport=? AND threshold_count=? AND elapsed_ms=? AND evidence=? AND constituent_a=? AND constituent_b=? AND severity=?",error);
    auto size=prepare(db.get(),"SELECT count(*) FROM alert_history",error);
    if(!insert||!duplicate||!size||sqlite3_step(size.get())!=SQLITE_ROW) {if(error.empty())error=sqlite3_errmsg(db.get()); return false;}
    auto total=sqlite3_column_int64(size.get(),0); size.reset();
    for(const auto& entry:batch) {
        const auto& a=entry.alert; const auto& e=a.last; const auto evidence=evidence_text(a.first)+"\n"+evidence_text(e);
        const auto bind=[&](sqlite3_stmt* stmt) {return txt(stmt,1,entry.session)&&num(stmt,2,static_cast<std::int64_t>(a.id))&&num(stmt,3,entry.started_ms)&&txt(stmt,4,live_rule_title(a.rule))&&txt(stmt,5,address_text(e.source))&&txt(stmt,6,address_text(e.destination))&&num(stmt,7,e.vlan)&&num(stmt,8,e.transport)&&num(stmt,9,a.count)&&num(stmt,10,static_cast<std::int64_t>(e.elapsed_ms))&&txt(stmt,11,evidence)&&num(stmt,12,static_cast<std::int64_t>(a.constituent_a))&&num(stmt,13,static_cast<std::int64_t>(a.constituent_b))&&num(stmt,14,static_cast<std::int64_t>(default_severity(a.rule)));};
        if(!bind(insert.get())||!done(db.get(),insert.get(),error)) {if(error.empty())error=sqlite3_errmsg(db.get()); return false;}
        const int inserted=sqlite3_changes(db.get());
        if(!inserted) {
            if(!bind(duplicate.get())||sqlite3_step(duplicate.get())!=SQLITE_ROW) {error="Conflicting immutable alert identity";return false;}
            sqlite3_reset(duplicate.get());sqlite3_clear_bindings(duplicate.get());
        }
        total+=inserted;
        if(total>static_cast<std::int64_t>(history_row_limit)) {error="History capacity reached; explicitly remove alert-only or resolved rows"; return false;}
        sqlite3_reset(insert.get()); sqlite3_clear_bindings(insert.get());
    }
    insert.reset(); duplicate.reset(); return exec(db.get(),"COMMIT",error);
}
HistoryPage read_alert_history(const std::string& path,std::int64_t before) {
    HistoryPage result; int version=0; auto db=open_db(path,false,result.error,&version); if(!db) return result;
    // Version 1 databases read with case-field defaults until a write migrates them.
    const char* columns=version==1
        ?"SELECT id,session,alert_id,started_ms,rule,source,destination,vlan,transport,threshold_count,elapsed_ms,evidence,constituent_a,constituent_b,state,version,1 AS severity,'' AS owner,'' AS description,0 AS updated_ms FROM alert_history WHERE (?=0 OR id<?) ORDER BY id DESC LIMIT 201"
        :"SELECT id,session,alert_id,started_ms,rule,source,destination,vlan,transport,threshold_count,elapsed_ms,evidence,constituent_a,constituent_b,state,version,severity,owner,description,updated_ms FROM alert_history WHERE (?=0 OR id<?) ORDER BY id DESC LIMIT 201";
    auto stmt=prepare(db.get(),columns,result.error);
    if(!stmt||!num(stmt.get(),1,before)||!num(stmt.get(),2,before)) {if(result.error.empty())result.error=sqlite3_errmsg(db.get());return result;}
    int rc; while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW) {
        if(result.rows.size()==history_page_limit) {result.more=true; return result;}
        HistoryRow row; row.key=sqlite3_column_int64(stmt.get(),0); row.session=text_col(stmt.get(),1); row.alert_id=static_cast<std::uint64_t>(sqlite3_column_int64(stmt.get(),2)); row.started_ms=sqlite3_column_int64(stmt.get(),3); row.rule=text_col(stmt.get(),4); row.source=text_col(stmt.get(),5); row.destination=text_col(stmt.get(),6); row.vlan=static_cast<unsigned>(sqlite3_column_int(stmt.get(),7)); row.transport=static_cast<unsigned>(sqlite3_column_int(stmt.get(),8)); row.count=static_cast<unsigned>(sqlite3_column_int(stmt.get(),9)); row.elapsed_ms=static_cast<std::uint64_t>(sqlite3_column_int64(stmt.get(),10)); row.evidence=text_col(stmt.get(),11); row.constituent_a=static_cast<std::uint64_t>(sqlite3_column_int64(stmt.get(),12)); row.constituent_b=static_cast<std::uint64_t>(sqlite3_column_int64(stmt.get(),13)); const int state=sqlite3_column_int(stmt.get(),14); row.version=sqlite3_column_int64(stmt.get(),15);
        const int severity=sqlite3_column_int(stmt.get(),16); row.severity=static_cast<IncidentSeverity>(severity);
        row.owner=text_col(stmt.get(),17); row.description=text_col(stmt.get(),18); row.updated_ms=sqlite3_column_int64(stmt.get(),19);
        const int owner_bytes=sqlite3_column_bytes(stmt.get(),17), description_bytes=sqlite3_column_bytes(stmt.get(),18);
        if(row.key<=0||row.started_ms<=0||!valid_session(row.session)||row.alert_id==0u||!good_uint(row.alert_id)||row.rule.empty()||!parse_address(row.source)||!parse_address(row.destination)||row.evidence.empty()||row.vlan>4094u||(row.transport!=6u&&row.transport!=17u)||row.count==0u||row.count>12u||!good_uint(row.elapsed_ms)||!good_uint(row.constituent_a)||!good_uint(row.constituent_b)||state<0||state>3||row.version<0||severity<0||severity>3||row.updated_ms<0||owner_bytes>static_cast<int>(incident_owner_limit)||description_bytes>static_cast<int>(incident_description_limit)||!sigma::valid_text(row.owner,incident_owner_limit,true)||!sigma::valid_text(row.description,incident_description_limit,true)) {result.error="Invalid persisted alert row"; result.rows.clear();return result;}
        row.state=static_cast<IncidentState>(state); result.rows.push_back(std::move(row));
    }
    if(rc!=SQLITE_DONE) {result.error=sqlite3_errmsg(db.get());result.rows.clear();} return result;
}
bool read_history_row(const std::string& path,std::int64_t key,HistoryRow& row,unsigned& schema_version,std::string& error) {
    error.clear();row=HistoryRow{};schema_version=0;
    if(key<=0){error="Invalid history row query";return false;}
    int version=0;auto db=open_db(path,false,error,&version);if(!db)return false;
    const char* columns=version==1
        ?"SELECT id,session,alert_id,started_ms,rule,source,destination,vlan,transport,threshold_count,elapsed_ms,evidence,constituent_a,constituent_b,state,version,1 AS severity,'' AS owner,'' AS description,0 AS updated_ms FROM alert_history WHERE id=?"
        :"SELECT id,session,alert_id,started_ms,rule,source,destination,vlan,transport,threshold_count,elapsed_ms,evidence,constituent_a,constituent_b,state,version,severity,owner,description,updated_ms FROM alert_history WHERE id=?";
    auto stmt=prepare(db.get(),columns,error);
    if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    if(sqlite3_step(stmt.get())!=SQLITE_ROW){error="Incident not found";return false;}
    row.key=sqlite3_column_int64(stmt.get(),0); row.session=text_col(stmt.get(),1); row.alert_id=static_cast<std::uint64_t>(sqlite3_column_int64(stmt.get(),2)); row.started_ms=sqlite3_column_int64(stmt.get(),3); row.rule=text_col(stmt.get(),4); row.source=text_col(stmt.get(),5); row.destination=text_col(stmt.get(),6); row.vlan=static_cast<unsigned>(sqlite3_column_int(stmt.get(),7)); row.transport=static_cast<unsigned>(sqlite3_column_int(stmt.get(),8)); row.count=static_cast<unsigned>(sqlite3_column_int(stmt.get(),9)); row.elapsed_ms=static_cast<std::uint64_t>(sqlite3_column_int64(stmt.get(),10)); row.evidence=text_col(stmt.get(),11); row.constituent_a=static_cast<std::uint64_t>(sqlite3_column_int64(stmt.get(),12)); row.constituent_b=static_cast<std::uint64_t>(sqlite3_column_int64(stmt.get(),13)); const int state=sqlite3_column_int(stmt.get(),14); row.version=sqlite3_column_int64(stmt.get(),15);
    const int severity=sqlite3_column_int(stmt.get(),16); row.severity=static_cast<IncidentSeverity>(severity);
    row.owner=text_col(stmt.get(),17); row.description=text_col(stmt.get(),18); row.updated_ms=sqlite3_column_int64(stmt.get(),19);
    const int owner_bytes=sqlite3_column_bytes(stmt.get(),17), description_bytes=sqlite3_column_bytes(stmt.get(),18);
    if(row.key!=key||row.started_ms<=0||!valid_session(row.session)||row.alert_id==0u||!good_uint(row.alert_id)||row.rule.empty()||!parse_address(row.source)||!parse_address(row.destination)||row.evidence.empty()||row.vlan>4094u||(row.transport!=6u&&row.transport!=17u)||row.count==0u||row.count>12u||!good_uint(row.elapsed_ms)||!good_uint(row.constituent_a)||!good_uint(row.constituent_b)||state<0||state>3||row.version<0||severity<0||severity>3||row.updated_ms<0||owner_bytes>static_cast<int>(incident_owner_limit)||description_bytes>static_cast<int>(incident_description_limit)||!sigma::valid_text(row.owner,incident_owner_limit,true)||!sigma::valid_text(row.description,incident_description_limit,true)){error="Invalid persisted alert row";row=HistoryRow{};return false;}
    row.state=static_cast<IncidentState>(state);
    if(sqlite3_step(stmt.get())==SQLITE_ROW){error="Invalid persisted alert row";row=HistoryRow{};return false;}
    schema_version=static_cast<unsigned>(version);
    return true;
}
std::vector<IncidentEvent> read_incident_events(const std::string& path,std::int64_t key,std::string& error) {
    error.clear(); std::vector<IncidentEvent> rows; auto db=open_db(path,false,error);if(!db)return rows;
    auto stmt=prepare(db.get(),"SELECT sequence,at_ms,state FROM incident_events WHERE alert_key=? ORDER BY sequence DESC LIMIT 64",error); if(!stmt||!num(stmt.get(),1,key))return rows;
    int rc;while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW) {const int state=sqlite3_column_int(stmt.get(),2);if(state<1||state>3){error="Invalid incident transition";return {};} rows.push_back({sqlite3_column_int64(stmt.get(),0),sqlite3_column_int64(stmt.get(),1),static_cast<IncidentState>(state)});}
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}return rows;
}
bool transition_incident(const std::string& path,std::int64_t key,std::int64_t expected_version,IncidentState next,std::int64_t now,std::string& error) {
    error.clear();const int state=static_cast<int>(next);if(key<=0||expected_version<0||expected_version==std::numeric_limits<std::int64_t>::max()||now<=0||state<1||state>3){error="Invalid incident transition";return false;}
    auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto update=prepare(db.get(),"UPDATE alert_history SET state=?,version=version+1 WHERE id=? AND version=? AND ((state=0 AND ?=1) OR (state=1 AND ? IN (2,3)) OR (state=2 AND ? IN (1,3)) OR (state=3 AND ?=1))",error);
    if(!update||!num(update.get(),1,state)||!num(update.get(),2,key)||!num(update.get(),3,expected_version)||!num(update.get(),4,state)||!num(update.get(),5,state)||!num(update.get(),6,state)||!num(update.get(),7,state)||!done(db.get(),update.get(),error))return false;
    if(sqlite3_changes(db.get())!=1){error="Stale selection or disallowed lifecycle transition";return false;}update.reset();
    auto event=prepare(db.get(),"INSERT INTO incident_events VALUES(?,?,?,?)",error);
    if(!event||!num(event.get(),1,key)||!num(event.get(),2,expected_version+1)||!num(event.get(),3,now)||!num(event.get(),4,state)||!done(db.get(),event.get(),error))return false;
    event.reset();auto prune=prepare(db.get(),"DELETE FROM incident_events WHERE alert_key=? AND sequence<=?",error);
    if(!prune||!num(prune.get(),1,key)||!num(prune.get(),2,expected_version+1-static_cast<std::int64_t>(incident_event_limit))||!done(db.get(),prune.get(),error))return false;
    prune.reset();return exec(db.get(),"COMMIT",error);
}
bool update_incident_fields(const std::string& path,std::int64_t key,std::int64_t expected_version,IncidentSeverity severity,const std::string& owner,const std::string& description,std::int64_t now,std::string& error) {
    error.clear();const int level=static_cast<int>(severity);
    if(key<=0||expected_version<0||expected_version==std::numeric_limits<std::int64_t>::max()||now<=0||level<0||level>3||!sigma::valid_text(owner,incident_owner_limit,true)||!sigma::valid_text(description,incident_description_limit,true)){error="Invalid incident case fields";return false;}
    auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto prior=prepare(db.get(),"SELECT severity,owner,description FROM alert_history WHERE id=? AND version=?",error);
    if(!prior||!num(prior.get(),1,key)||!num(prior.get(),2,expected_version)){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    if(sqlite3_step(prior.get())!=SQLITE_ROW){error="Stale selection or invalid incident case fields";return false;}
    const int old_severity=sqlite3_column_int(prior.get(),0);
    const auto old_owner=text_col(prior.get(),1),old_description=text_col(prior.get(),2);
    prior.reset();
    if(old_severity<0||old_severity>3){error="Invalid persisted alert row";return false;}
    auto update=prepare(db.get(),"UPDATE alert_history SET severity=?,owner=?,description=?,updated_ms=?,version=version+1 WHERE id=? AND version=?",error);
    if(!update||!num(update.get(),1,level)||!txt(update.get(),2,owner)||!txt(update.get(),3,description)||!num(update.get(),4,now)||!num(update.get(),5,key)||!num(update.get(),6,expected_version)||!done(db.get(),update.get(),error))return false;
    if(sqlite3_changes(db.get())!=1){error="Stale selection or invalid incident case fields";return false;}
    update.reset();
    // Record the case-edit event in the investigation history (schema v4+), keeping the
    // most recent incident_activity_limit events like the transition history does.
    std::string summary;
    const auto append_part=[&](const std::string& part){if(!summary.empty())summary+=" · ";summary+=part;};
    if(old_severity!=level){std::string part="severity ";part+=incident_severity_title(static_cast<IncidentSeverity>(old_severity));part+="->";part+=incident_severity_title(severity);append_part(part);}
    if(old_owner!=owner){std::string part="owner ";part+=old_owner.empty()?"unassigned":old_owner;part+="->";part+=owner.empty()?"unassigned":owner;append_part(part);}
    if(old_description!=description)append_part("description updated");
    if(summary.empty())summary="no field changes";
    if(!sigma::valid_text(summary,incident_activity_summary_limit)){error="Invalid incident case fields";return false;}
    auto next=prepare(db.get(),"SELECT coalesce(max(sequence),0)+1 FROM incident_activity WHERE incident_key=?",error);
    if(!next||!num(next.get(),1,key)||sqlite3_step(next.get())!=SQLITE_ROW){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    const auto sequence=sqlite3_column_int64(next.get(),0);next.reset();
    auto insert=prepare(db.get(),"INSERT INTO incident_activity(incident_key,sequence,at_ms,kind,summary) VALUES(?,?,?,1,?)",error);
    if(!insert||!num(insert.get(),1,key)||!num(insert.get(),2,sequence)||!num(insert.get(),3,now)||!txt(insert.get(),4,summary)||!done(db.get(),insert.get(),error))return false;
    insert.reset();
    auto prune=prepare(db.get(),"DELETE FROM incident_activity WHERE incident_key=? AND sequence<=?",error);
    if(!prune||!num(prune.get(),1,key)||!num(prune.get(),2,sequence-static_cast<std::int64_t>(incident_activity_limit))||!done(db.get(),prune.get(),error))return false;
    prune.reset();return exec(db.get(),"COMMIT",error);
}
bool associate_incident_evidence(const std::string& path,std::int64_t key,EvidenceKind kind,const std::string& segment,std::int64_t ordinal,std::int64_t now,const std::string& digest,std::int64_t bytes,int check_state,bool pinned,std::string& error) {
    error.clear();
    if(key<=0||now<=0||!valid_association(kind,segment,ordinal)||!valid_snapshot(digest,bytes,check_state,pinned)){error="Invalid incident evidence association";return false;}
    auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto exists=prepare(db.get(),"SELECT 1 FROM alert_history WHERE id=?",error);
    if(!exists||!num(exists.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    if(sqlite3_step(exists.get())!=SQLITE_ROW){error="Incident not found";return false;}
    exists.reset();
    auto count=prepare(db.get(),"SELECT count(*) FROM incident_evidence WHERE incident_key=?",error);
    if(!count||!num(count.get(),1,key)||sqlite3_step(count.get())!=SQLITE_ROW){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    const auto total=sqlite3_column_int64(count.get(),0);count.reset();
    if(total<0||total>=static_cast<std::int64_t>(incident_evidence_limit)){error="Incident evidence association limit reached";return false;}
    auto duplicate=prepare(db.get(),"SELECT 1 FROM incident_evidence WHERE incident_key=? AND kind=? AND segment=? AND ordinal=?",error);
    if(!duplicate||!num(duplicate.get(),1,key)||!num(duplicate.get(),2,static_cast<int>(kind))||!txt(duplicate.get(),3,segment)||!num(duplicate.get(),4,ordinal)){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    const int drc=sqlite3_step(duplicate.get());duplicate.reset();
    if(drc==SQLITE_ROW){error="Evidence already associated with this incident";return false;}
    if(drc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return false;}
    auto insert=prepare(db.get(),"INSERT INTO incident_evidence(incident_key,kind,segment,ordinal,added_ms,digest,bytes,check_state,pinned) VALUES(?,?,?,?,?,?,?,?,?)",error);
    if(!insert||!num(insert.get(),1,key)||!num(insert.get(),2,static_cast<int>(kind))||!txt(insert.get(),3,segment)||!num(insert.get(),4,ordinal)||!num(insert.get(),5,now)||!txt(insert.get(),6,digest)||!num(insert.get(),7,bytes)||!num(insert.get(),8,check_state)||!num(insert.get(),9,pinned?1:0)||!done(db.get(),insert.get(),error))return false;
    insert.reset();return exec(db.get(),"COMMIT",error);
}
bool remove_incident_evidence(const std::string& path,std::int64_t key,EvidenceKind kind,const std::string& segment,std::int64_t ordinal,std::string& error) {
    error.clear();
    if(key<=0||!valid_association(kind,segment,ordinal)){error="Invalid incident evidence association";return false;}
    auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto stmt=prepare(db.get(),"DELETE FROM incident_evidence WHERE incident_key=? AND kind=? AND segment=? AND ordinal=?",error);
    if(!stmt||!num(stmt.get(),1,key)||!num(stmt.get(),2,static_cast<int>(kind))||!txt(stmt.get(),3,segment)||!num(stmt.get(),4,ordinal)||!done(db.get(),stmt.get(),error))return false;
    if(sqlite3_changes(db.get())!=1){error="Evidence association not found";return false;}
    stmt.reset();return exec(db.get(),"COMMIT",error);
}
std::vector<IncidentEvidence> read_incident_evidence(const std::string& path,std::int64_t key,std::string& error) {
    error.clear();std::vector<IncidentEvidence> rows;
    if(key<=0){error="Invalid incident evidence query";return rows;}
    int version=0;auto db=open_db(path,false,error,&version);if(!db)return rows;
    if(version<3)return rows; // the association table does not exist before schema v3
    auto stmt=prepare(db.get(),"SELECT incident_key,kind,segment,ordinal,added_ms,digest,bytes,check_state,pinned FROM incident_evidence WHERE incident_key=? ORDER BY added_ms,segment,ordinal LIMIT 65",error);
    if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
    int rc;while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
        if(rows.size()>=incident_evidence_limit){error="Invalid persisted evidence associations";return {};}
        IncidentEvidence row;
        row.incident_key=sqlite3_column_int64(stmt.get(),0);
        row.kind=static_cast<EvidenceKind>(sqlite3_column_int(stmt.get(),1));
        row.segment=text_col(stmt.get(),2);
        row.ordinal=sqlite3_column_int64(stmt.get(),3);
        row.added_ms=sqlite3_column_int64(stmt.get(),4);
        row.digest=text_col(stmt.get(),5);
        row.bytes=sqlite3_column_int64(stmt.get(),6);
        row.check_state=sqlite3_column_int(stmt.get(),7);
        const int pinned_raw=sqlite3_column_int(stmt.get(),8);
        row.pinned=pinned_raw==1;
        if(row.incident_key!=key||!valid_association(row.kind,row.segment,row.ordinal)||row.added_ms<=0||pinned_raw<0||pinned_raw>1||!valid_snapshot(row.digest,row.bytes,row.check_state,row.pinned)){error="Invalid persisted evidence association";return {};}
        rows.push_back(std::move(row));
    }
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
    return rows;
}
bool add_incident_note(const std::string& path,std::int64_t key,const std::string& author,const std::string& body,std::int64_t now,std::string& error) {
    error.clear();
    if(key<=0||now<=0||!sigma::valid_text(author,incident_note_author_limit,true)||!sigma::valid_multiline_text(body,incident_note_body_limit)){error="Invalid incident note";return false;}
    auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto exists=prepare(db.get(),"SELECT 1 FROM alert_history WHERE id=?",error);
    if(!exists||!num(exists.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    if(sqlite3_step(exists.get())!=SQLITE_ROW){error="Incident not found";return false;}
    exists.reset();
    auto count=prepare(db.get(),"SELECT count(*) FROM incident_notes WHERE incident_key=?",error);
    if(!count||!num(count.get(),1,key)||sqlite3_step(count.get())!=SQLITE_ROW){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    const auto total=sqlite3_column_int64(count.get(),0);count.reset();
    if(total<0||total>=static_cast<std::int64_t>(incident_note_limit)){error="Incident note limit reached; delete a note explicitly to add another";return false;}
    auto next=prepare(db.get(),"SELECT coalesce(max(sequence),0)+1 FROM incident_notes WHERE incident_key=?",error);
    if(!next||!num(next.get(),1,key)||sqlite3_step(next.get())!=SQLITE_ROW){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    const auto sequence=sqlite3_column_int64(next.get(),0);next.reset();
    auto insert=prepare(db.get(),"INSERT INTO incident_notes(incident_key,sequence,at_ms,author,body) VALUES(?,?,?,?,?)",error);
    if(!insert||!num(insert.get(),1,key)||!num(insert.get(),2,sequence)||!num(insert.get(),3,now)||!txt(insert.get(),4,author)||!txt(insert.get(),5,body)||!done(db.get(),insert.get(),error))return false;
    insert.reset();return exec(db.get(),"COMMIT",error);
}
bool delete_incident_note(const std::string& path,std::int64_t key,std::int64_t sequence,std::string& error) {
    error.clear();
    if(key<=0||sequence<=0){error="Invalid incident note reference";return false;}
    auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto stmt=prepare(db.get(),"DELETE FROM incident_notes WHERE incident_key=? AND sequence=?",error);
    if(!stmt||!num(stmt.get(),1,key)||!num(stmt.get(),2,sequence)||!done(db.get(),stmt.get(),error))return false;
    if(sqlite3_changes(db.get())!=1){error="Incident note not found";return false;}
    stmt.reset();return exec(db.get(),"COMMIT",error);
}
std::vector<IncidentNote> read_incident_notes(const std::string& path,std::int64_t key,std::string& error) {
    error.clear();std::vector<IncidentNote> rows;
    if(key<=0){error="Invalid incident note query";return rows;}
    int version=0;auto db=open_db(path,false,error,&version);if(!db)return rows;
    if(version<4)return rows; // the notes table does not exist before schema v4
    auto stmt=prepare(db.get(),"SELECT sequence,at_ms,author,body FROM incident_notes WHERE incident_key=? ORDER BY sequence DESC LIMIT 129",error);
    if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
    int rc;while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
        if(rows.size()>=incident_note_limit){error="Invalid persisted incident notes";return {};}
        IncidentNote row;
        row.incident_key=key;
        row.sequence=sqlite3_column_int64(stmt.get(),0);
        row.at_ms=sqlite3_column_int64(stmt.get(),1);
        row.author=text_col(stmt.get(),2);
        row.body=text_col(stmt.get(),3);
        if(row.sequence<=0||row.at_ms<=0||!sigma::valid_text(row.author,incident_note_author_limit,true)||!sigma::valid_multiline_text(row.body,incident_note_body_limit)){error="Invalid persisted incident note";return {};}
        rows.push_back(std::move(row));
    }
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
    return rows;
}
std::vector<TimelineEntry> read_incident_timeline(const std::string& path,std::int64_t key,std::string& error) {
    error.clear();std::vector<TimelineEntry> entries;
    if(key<=0){error="Invalid incident timeline query";return entries;}
    int version=0;auto db=open_db(path,false,error,&version);if(!db)return entries;
    // Lifecycle transitions exist in every schema version.
    {
        auto stmt=prepare(db.get(),"SELECT sequence,at_ms,state FROM incident_events WHERE alert_key=? ORDER BY sequence DESC LIMIT 65",error);
        if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
        int rc;std::size_t count=0;
        while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
            if(++count>incident_event_limit){error="Invalid persisted incident transitions";return {};}
            const int state=sqlite3_column_int(stmt.get(),2);
            TimelineEntry entry;entry.kind=TimelineKind::transition;
            entry.sequence=sqlite3_column_int64(stmt.get(),0);entry.at_ms=sqlite3_column_int64(stmt.get(),1);
            if(entry.sequence<=0||entry.at_ms<=0||state<1||state>3){error="Invalid persisted incident transition";return {};}
            entry.state=static_cast<IncidentState>(state);
            entries.push_back(std::move(entry));
        }
        if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
    }
    if(version>=3){
        auto stmt=prepare(db.get(),"SELECT kind,segment,ordinal,added_ms FROM incident_evidence WHERE incident_key=? ORDER BY added_ms DESC LIMIT 65",error);
        if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
        int rc;std::size_t count=0;
        while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
            if(++count>incident_evidence_limit){error="Invalid persisted evidence associations";return {};}
            TimelineEntry entry;entry.kind=TimelineKind::evidence_association;
            entry.evidence_kind=static_cast<EvidenceKind>(sqlite3_column_int(stmt.get(),0));
            entry.segment=text_col(stmt.get(),1);
            entry.ordinal=sqlite3_column_int64(stmt.get(),2);
            entry.at_ms=sqlite3_column_int64(stmt.get(),3);
            if(entry.at_ms<=0||!valid_association(entry.evidence_kind,entry.segment,entry.ordinal)){error="Invalid persisted evidence association";return {};}
            entries.push_back(std::move(entry));
        }
        if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
    }
    if(version>=4){
        auto stmt=prepare(db.get(),"SELECT sequence,at_ms,author,body FROM incident_notes WHERE incident_key=? ORDER BY sequence DESC LIMIT 129",error);
        if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
        int rc;std::size_t count=0;
        while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
            if(++count>incident_note_limit){error="Invalid persisted incident notes";return {};}
            TimelineEntry entry;entry.kind=TimelineKind::note;
            entry.sequence=sqlite3_column_int64(stmt.get(),0);entry.at_ms=sqlite3_column_int64(stmt.get(),1);
            entry.author=text_col(stmt.get(),2);entry.body=text_col(stmt.get(),3);
            if(entry.sequence<=0||entry.at_ms<=0||!sigma::valid_text(entry.author,incident_note_author_limit,true)||!sigma::valid_multiline_text(entry.body,incident_note_body_limit)){error="Invalid persisted incident note";return {};}
            entries.push_back(std::move(entry));
        }
        if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
        stmt=prepare(db.get(),"SELECT sequence,at_ms,kind,summary FROM incident_activity WHERE incident_key=? ORDER BY sequence DESC LIMIT 257",error);
        if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
        count=0;
        while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
            if(++count>incident_activity_limit){error="Invalid persisted incident activity";return {};}
            const int kind=sqlite3_column_int(stmt.get(),2);
            TimelineEntry entry;entry.kind=TimelineKind::case_fields_updated;
            entry.sequence=sqlite3_column_int64(stmt.get(),0);entry.at_ms=sqlite3_column_int64(stmt.get(),1);
            entry.summary=text_col(stmt.get(),3);
            if(entry.sequence<=0||entry.at_ms<=0||kind!=1||!sigma::valid_text(entry.summary,incident_activity_summary_limit)){error="Invalid persisted incident activity";return {};}
            entries.push_back(std::move(entry));
        }
        if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
    }
    if(version>=5){
        auto stmt=prepare(db.get(),"SELECT playbook,started_ms FROM incident_playbooks WHERE incident_key=? ORDER BY started_ms DESC LIMIT 9",error);
        if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
        int rc;std::size_t count=0;
        while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
            if(++count>incident_playbook_limit){error="Invalid persisted incident playbooks";return {};}
            TimelineEntry entry;entry.kind=TimelineKind::playbook_started;
            entry.playbook=text_col(stmt.get(),0);entry.at_ms=sqlite3_column_int64(stmt.get(),1);
            if(entry.at_ms<=0||!valid_playbook_key(entry.playbook)){error="Invalid persisted incident playbook";return {};}
            entries.push_back(std::move(entry));
        }
        if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
        stmt=prepare(db.get(),"SELECT playbook,step,done_ms FROM incident_playbook_progress WHERE incident_key=? ORDER BY done_ms DESC LIMIT 513",error);
        if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
        count=0;
        while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
            if(++count>incident_playbook_limit*playbook_step_limit){error="Invalid persisted playbook progress";return {};}
            TimelineEntry entry;entry.kind=TimelineKind::playbook_step;
            entry.playbook=text_col(stmt.get(),0);
            entry.step=sqlite3_column_int64(stmt.get(),1);entry.at_ms=sqlite3_column_int64(stmt.get(),2);
            if(entry.at_ms<=0||entry.step<0||entry.step>=static_cast<std::int64_t>(playbook_step_limit)||!valid_playbook_key(entry.playbook)){error="Invalid persisted playbook progress";return {};}
            entries.push_back(std::move(entry));
        }
        if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
    }
    if(version>=6){
        auto stmt=prepare(db.get(),"SELECT sequence,at_ms,action,target,outcome,detail FROM incident_response_log WHERE incident_key=? ORDER BY sequence DESC LIMIT 1025",error);
        if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
        int rc;std::size_t count=0;
        while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
            if(++count>incident_response_limit){error="Invalid persisted response log";return {};}
            const int outcome=sqlite3_column_int(stmt.get(),4);
            TimelineEntry entry;entry.kind=TimelineKind::response_action;
            entry.sequence=sqlite3_column_int64(stmt.get(),0);entry.at_ms=sqlite3_column_int64(stmt.get(),1);
            entry.action=text_col(stmt.get(),2);entry.target=text_col(stmt.get(),3);entry.detail=text_col(stmt.get(),5);
            if(entry.sequence<=0||entry.at_ms<=0||outcome<1||outcome>7||!valid_response_key(entry.action)||(!entry.target.empty()&&!audit::valid_segment(entry.target))||!sigma::valid_text(entry.detail,response_detail_limit,true)){error="Invalid persisted response log entry";return {};}
            entry.outcome=static_cast<ResponseOutcome>(outcome);
            entries.push_back(std::move(entry));
        }
        if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
    }
    if(entries.size()>incident_event_limit+incident_evidence_limit+incident_note_limit+incident_activity_limit+incident_playbook_limit+incident_playbook_limit*playbook_step_limit+incident_response_limit){error="Invalid persisted incident timeline";return {};}
    std::stable_sort(entries.begin(),entries.end(),[](const TimelineEntry& a,const TimelineEntry& b){
        if(a.at_ms!=b.at_ms)return a.at_ms>b.at_ms;
        if(a.sequence!=b.sequence)return a.sequence>b.sequence;
        return static_cast<int>(a.kind)<static_cast<int>(b.kind);
    });
    return entries;
}
bool start_incident_playbook(const std::string& path,std::int64_t key,const std::string& playbook,std::int64_t now,std::string& error) {
    error.clear();
    if(key<=0||now<=0||!valid_playbook_key(playbook)||!find_playbook(playbook)){error="Invalid playbook selection";return false;}
    auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto exists=prepare(db.get(),"SELECT 1 FROM alert_history WHERE id=?",error);
    if(!exists||!num(exists.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    if(sqlite3_step(exists.get())!=SQLITE_ROW){error="Incident not found";return false;}
    exists.reset();
    auto count=prepare(db.get(),"SELECT count(*) FROM incident_playbooks WHERE incident_key=?",error);
    if(!count||!num(count.get(),1,key)||sqlite3_step(count.get())!=SQLITE_ROW){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    const auto total=sqlite3_column_int64(count.get(),0);count.reset();
    if(total<0||total>=static_cast<std::int64_t>(incident_playbook_limit)){error="Incident playbook limit reached";return false;}
    auto duplicate=prepare(db.get(),"SELECT 1 FROM incident_playbooks WHERE incident_key=? AND playbook=?",error);
    if(!duplicate||!num(duplicate.get(),1,key)||!txt(duplicate.get(),2,playbook)){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    const int drc=sqlite3_step(duplicate.get());duplicate.reset();
    if(drc==SQLITE_ROW){error="Playbook already started on this incident";return false;}
    if(drc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return false;}
    auto insert=prepare(db.get(),"INSERT INTO incident_playbooks(incident_key,playbook,started_ms) VALUES(?,?,?)",error);
    if(!insert||!num(insert.get(),1,key)||!txt(insert.get(),2,playbook)||!num(insert.get(),3,now)||!done(db.get(),insert.get(),error))return false;
    insert.reset();return exec(db.get(),"COMMIT",error);
}
bool remove_incident_playbook(const std::string& path,std::int64_t key,const std::string& playbook,std::string& error) {
    error.clear();
    if(key<=0||!valid_playbook_key(playbook)){error="Invalid playbook selection";return false;}
    auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto stmt=prepare(db.get(),"DELETE FROM incident_playbooks WHERE incident_key=? AND playbook=?",error);
    if(!stmt||!num(stmt.get(),1,key)||!txt(stmt.get(),2,playbook)||!done(db.get(),stmt.get(),error))return false;
    if(sqlite3_changes(db.get())!=1){error="Playbook not started on this incident";return false;}
    stmt.reset();
    auto progress=prepare(db.get(),"DELETE FROM incident_playbook_progress WHERE incident_key=? AND playbook=?",error);
    if(!progress||!num(progress.get(),1,key)||!txt(progress.get(),2,playbook)||!done(db.get(),progress.get(),error))return false;
    progress.reset();return exec(db.get(),"COMMIT",error);
}
bool set_incident_playbook_step(const std::string& path,std::int64_t key,const std::string& playbook,std::size_t step,bool checked,std::int64_t now,std::string& error) {
    error.clear();
    const auto* definition=find_playbook(playbook);
    if(key<=0||now<=0||!valid_playbook_key(playbook)||!definition||step>=definition->step_count||step>=playbook_step_limit){error="Invalid playbook step selection";return false;}
    auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto instance=prepare(db.get(),"SELECT 1 FROM incident_playbooks WHERE incident_key=? AND playbook=?",error);
    if(!instance||!num(instance.get(),1,key)||!txt(instance.get(),2,playbook)){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    if(sqlite3_step(instance.get())!=SQLITE_ROW){error="Playbook not started on this incident";return false;}
    instance.reset();
    if(checked){
        auto existing=prepare(db.get(),"SELECT 1 FROM incident_playbook_progress WHERE incident_key=? AND playbook=? AND step=?",error);
        if(!existing||!num(existing.get(),1,key)||!txt(existing.get(),2,playbook)||!num(existing.get(),3,static_cast<std::int64_t>(step))){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
        const int rc=sqlite3_step(existing.get());existing.reset();
        if(rc==SQLITE_ROW){error="Playbook step already checked";return false;}
        if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return false;}
        auto insert=prepare(db.get(),"INSERT INTO incident_playbook_progress(incident_key,playbook,step,done_ms) VALUES(?,?,?,?)",error);
        if(!insert||!num(insert.get(),1,key)||!txt(insert.get(),2,playbook)||!num(insert.get(),3,static_cast<std::int64_t>(step))||!num(insert.get(),4,now)||!done(db.get(),insert.get(),error))return false;
        insert.reset();
    } else {
        auto stmt=prepare(db.get(),"DELETE FROM incident_playbook_progress WHERE incident_key=? AND playbook=? AND step=?",error);
        if(!stmt||!num(stmt.get(),1,key)||!txt(stmt.get(),2,playbook)||!num(stmt.get(),3,static_cast<std::int64_t>(step))||!done(db.get(),stmt.get(),error))return false;
        if(sqlite3_changes(db.get())!=1){error="Playbook step not checked";return false;}
        stmt.reset();
    }
    return exec(db.get(),"COMMIT",error);
}
std::vector<IncidentPlaybook> read_incident_playbooks(const std::string& path,std::int64_t key,std::string& error) {
    error.clear();std::vector<IncidentPlaybook> rows;
    if(key<=0){error="Invalid incident playbook query";return rows;}
    int version=0;auto db=open_db(path,false,error,&version);if(!db)return rows;
    if(version<5)return rows; // the playbook tables do not exist before schema v5
    auto stmt=prepare(db.get(),"SELECT playbook,started_ms FROM incident_playbooks WHERE incident_key=? ORDER BY started_ms DESC LIMIT 9",error);
    if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
    int rc;while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
        if(rows.size()>=incident_playbook_limit){error="Invalid persisted incident playbooks";return {};}
        IncidentPlaybook row;row.incident_key=key;
        row.playbook=text_col(stmt.get(),0);row.started_ms=sqlite3_column_int64(stmt.get(),1);
        if(row.started_ms<=0||!valid_playbook_key(row.playbook)){error="Invalid persisted incident playbook";return {};}
        rows.push_back(std::move(row));
    }
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
    return rows;
}
std::vector<PlaybookProgress> read_incident_playbook_progress(const std::string& path,std::int64_t key,const std::string& playbook,std::string& error) {
    error.clear();std::vector<PlaybookProgress> rows;
    if(key<=0||!valid_playbook_key(playbook)){error="Invalid playbook progress query";return rows;}
    int version=0;auto db=open_db(path,false,error,&version);if(!db)return rows;
    if(version<5)return rows;
    auto stmt=prepare(db.get(),"SELECT step,done_ms FROM incident_playbook_progress WHERE incident_key=? AND playbook=? ORDER BY step LIMIT 65",error);
    if(!stmt||!num(stmt.get(),1,key)||!txt(stmt.get(),2,playbook)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
    int rc;while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
        if(rows.size()>=playbook_step_limit){error="Invalid persisted playbook progress";return {};}
        PlaybookProgress row;
        const auto step=sqlite3_column_int64(stmt.get(),0);
        row.done_ms=sqlite3_column_int64(stmt.get(),1);
        if(step<0||step>=static_cast<std::int64_t>(playbook_step_limit)||row.done_ms<=0){error="Invalid persisted playbook progress";return {};}
        row.step=static_cast<std::size_t>(step);
        rows.push_back(row);
    }
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
    return rows;
}
bool log_response_action(const std::string& path,std::int64_t key,const std::string& action,const std::string& target,ResponseOutcome outcome,const std::string& detail,std::int64_t now,std::string& error) {
    error.clear();
    const int level=static_cast<int>(outcome);
    if(key<=0||now<=0||level<1||level>7||!valid_response_key(action)||!find_response_action(action)||(!target.empty()&&!audit::valid_segment(target))||!sigma::valid_text(detail,response_detail_limit,true)){error="Invalid response action log entry";return false;}
    auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto exists=prepare(db.get(),"SELECT 1 FROM alert_history WHERE id=?",error);
    if(!exists||!num(exists.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    if(sqlite3_step(exists.get())!=SQLITE_ROW){error="Incident not found";return false;}
    exists.reset();
    auto next=prepare(db.get(),"SELECT coalesce(max(sequence),0)+1 FROM incident_response_log WHERE incident_key=?",error);
    if(!next||!num(next.get(),1,key)||sqlite3_step(next.get())!=SQLITE_ROW){if(error.empty())error=sqlite3_errmsg(db.get());return false;}
    const auto sequence=sqlite3_column_int64(next.get(),0);next.reset();
    auto insert=prepare(db.get(),"INSERT INTO incident_response_log(incident_key,sequence,at_ms,action,target,outcome,detail) VALUES(?,?,?,?,?,?,?)",error);
    if(!insert||!num(insert.get(),1,key)||!num(insert.get(),2,sequence)||!num(insert.get(),3,now)||!txt(insert.get(),4,action)||!txt(insert.get(),5,target)||!num(insert.get(),6,level)||!txt(insert.get(),7,detail)||!done(db.get(),insert.get(),error))return false;
    insert.reset();
    auto prune=prepare(db.get(),"DELETE FROM incident_response_log WHERE incident_key=? AND sequence<=?",error);
    if(!prune||!num(prune.get(),1,key)||!num(prune.get(),2,sequence-static_cast<std::int64_t>(incident_response_limit))||!done(db.get(),prune.get(),error))return false;
    prune.reset();return exec(db.get(),"COMMIT",error);
}
std::vector<ResponseLogEntry> read_response_log(const std::string& path,std::int64_t key,std::string& error) {
    error.clear();std::vector<ResponseLogEntry> rows;
    if(key<=0){error="Invalid response log query";return rows;}
    int version=0;auto db=open_db(path,false,error,&version);if(!db)return rows;
    if(version<6)return rows; // the response log does not exist before schema v6
    auto stmt=prepare(db.get(),"SELECT sequence,at_ms,action,target,outcome,detail FROM incident_response_log WHERE incident_key=? ORDER BY sequence DESC LIMIT 1025",error);
    if(!stmt||!num(stmt.get(),1,key)){if(error.empty())error=sqlite3_errmsg(db.get());return {};}
    int rc;while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
        if(rows.size()>=incident_response_limit){error="Invalid persisted response log";return {};}
        const int outcome=sqlite3_column_int(stmt.get(),4);
        ResponseLogEntry row;row.incident_key=key;
        row.sequence=sqlite3_column_int64(stmt.get(),0);row.at_ms=sqlite3_column_int64(stmt.get(),1);
        row.action=text_col(stmt.get(),2);row.target=text_col(stmt.get(),3);row.detail=text_col(stmt.get(),5);
        if(row.sequence<=0||row.at_ms<=0||outcome<1||outcome>7||!valid_response_key(row.action)||(!row.target.empty()&&!audit::valid_segment(row.target))||!sigma::valid_text(row.detail,response_detail_limit,true)){error="Invalid persisted response log entry";return {};}
        row.outcome=static_cast<ResponseOutcome>(outcome);
        rows.push_back(std::move(row));
    }
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
    return rows;
}
bool delete_history_row(const std::string& path,std::int64_t key,std::int64_t expected_version,std::string& error) {
    error.clear();auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto stmt=prepare(db.get(),"DELETE FROM alert_history WHERE id=? AND version=? AND state IN (0,3)",error);
    if(!stmt||!num(stmt.get(),1,key)||!num(stmt.get(),2,expected_version)||!done(db.get(),stmt.get(),error))return false;
    if(sqlite3_changes(db.get())!=1){error="Active incident protected or stale selection";return false;}
    stmt.reset();return exec(db.get(),"COMMIT",error);
}
bool prune_oldest_history(const std::string& path,std::size_t& removed,std::string& error) {
    error.clear();removed=0;auto db=open_db(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    if(!exec(db.get(),"DELETE FROM alert_history WHERE id IN (SELECT id FROM alert_history WHERE state IN (0,3) ORDER BY id LIMIT 100)",error))return false;
    const auto changed=sqlite3_changes(db.get());if(!exec(db.get(),"COMMIT",error))return false;
    removed=static_cast<std::size_t>(changed);return true;
}

}
