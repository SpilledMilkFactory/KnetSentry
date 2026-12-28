// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "alert_history.hpp"
#include "sigma_model.hpp"
#include <sqlite3.h>
#include <memory>
#include <limits>
namespace ks {
namespace {
using Db=std::unique_ptr<sqlite3,decltype(&sqlite3_close)>;
using Stmt=std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)>;
constexpr auto schema="CREATE TABLE IF NOT EXISTS alert_history("
 "id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL, alert_id INTEGER NOT NULL, started_ms INTEGER NOT NULL, "
 "rule TEXT NOT NULL, source TEXT NOT NULL, destination TEXT NOT NULL, vlan INTEGER NOT NULL, transport INTEGER NOT NULL, "
 "threshold_count INTEGER NOT NULL, elapsed_ms INTEGER NOT NULL, evidence TEXT NOT NULL, constituent_a INTEGER NOT NULL, constituent_b INTEGER NOT NULL, "
 "state INTEGER NOT NULL DEFAULT 0 CHECK(state BETWEEN 0 AND 3), version INTEGER NOT NULL DEFAULT 0, "
 "severity INTEGER NOT NULL DEFAULT 1 CHECK(severity BETWEEN 0 AND 3), owner TEXT NOT NULL DEFAULT '', "
 "description TEXT NOT NULL DEFAULT '', updated_ms INTEGER NOT NULL DEFAULT 0, UNIQUE(session,alert_id));"
 "CREATE TABLE IF NOT EXISTS incident_events(alert_key INTEGER NOT NULL REFERENCES alert_history(id) ON DELETE CASCADE, "
 "sequence INTEGER NOT NULL, at_ms INTEGER NOT NULL, state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 3), PRIMARY KEY(alert_key,sequence));";
// Transactional v1 -> v2 migration: case-management columns with safe defaults.
// The trailing COMMIT closes the BEGIN IMMEDIATE issued by open_db.
constexpr auto migrate_v1="ALTER TABLE alert_history ADD COLUMN severity INTEGER NOT NULL DEFAULT 1 CHECK(severity BETWEEN 0 AND 3);"
 "ALTER TABLE alert_history ADD COLUMN owner TEXT NOT NULL DEFAULT '';"
 "ALTER TABLE alert_history ADD COLUMN description TEXT NOT NULL DEFAULT '';"
 "ALTER TABLE alert_history ADD COLUMN updated_ms INTEGER NOT NULL DEFAULT 0;"
 "PRAGMA user_version=2; COMMIT";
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
        if (!exec(raw,schema,error) || !exec(raw,"PRAGMA application_id=1263741000; PRAGMA user_version=2; COMMIT",error)) return {nullptr,sqlite3_close};
        v=2;
    } else if (application==1263741000 && v==1 && write) {
        if (!exec(raw,"BEGIN IMMEDIATE",error) || !exec(raw,migrate_v1,error)) return {nullptr,sqlite3_close};
        v=2;
    } else if (!(application==1263741000 && (v==1 || v==2))) {error="Unsupported alert history schema"; return {nullptr,sqlite3_close};}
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
    auto update=prepare(db.get(),"UPDATE alert_history SET severity=?,owner=?,description=?,updated_ms=?,version=version+1 WHERE id=? AND version=?",error);
    if(!update||!num(update.get(),1,level)||!txt(update.get(),2,owner)||!txt(update.get(),3,description)||!num(update.get(),4,now)||!num(update.get(),5,key)||!num(update.get(),6,expected_version)||!done(db.get(),update.get(),error))return false;
    if(sqlite3_changes(db.get())!=1){error="Stale selection or invalid incident case fields";return false;}
    update.reset();return exec(db.get(),"COMMIT",error);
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
