// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "operational_audit.hpp"
#include "notice_model.hpp"
#include <sqlite3.h>
#include <memory>
#include <algorithm>
namespace ks::audit {
namespace {
using Db=std::unique_ptr<sqlite3,decltype(&sqlite3_close)>;
using Stmt=std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)>;
constexpr int app_id=1263741269;
bool exec(sqlite3* db,const char* sql,std::string& error) {
    if(sqlite3_exec(db,sql,nullptr,nullptr,nullptr)==SQLITE_OK) return true;
    error=sqlite3_errmsg(db); return false;
}
Stmt prepare(sqlite3* db,const char* sql,std::string& error) {
    sqlite3_stmt* raw=nullptr;
    if(sqlite3_prepare_v2(db,sql,-1,&raw,nullptr)!=SQLITE_OK) error=sqlite3_errmsg(db);
    return {raw,sqlite3_finalize};
}
std::int64_t scalar(sqlite3* db,const char* sql,std::string& error) {
    auto stmt=prepare(db,sql,error);
    if(stmt&&sqlite3_step(stmt.get())==SQLITE_ROW) return sqlite3_column_int64(stmt.get(),0);
    error=sqlite3_errmsg(db); return -1;
}
Db open(const std::string& path,bool write,std::string& error) {
    error.clear(); sqlite3* raw=nullptr;
    if(path.empty()) {error="Audit storage unavailable";return {nullptr,sqlite3_close};}
    const int rc=sqlite3_open_v2(path.c_str(),&raw,(write?SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE:SQLITE_OPEN_READONLY)|SQLITE_OPEN_NOFOLLOW,nullptr);
    Db db(raw,sqlite3_close);
    if(rc!=SQLITE_OK) {error=raw?sqlite3_errmsg(raw):"Cannot open audit storage";return {nullptr,sqlite3_close};}
    sqlite3_busy_timeout(raw,0); sqlite3_limit(raw,SQLITE_LIMIT_LENGTH,65536);
    if(!exec(raw,"PRAGMA trusted_schema=OFF;",error)) return {nullptr,sqlite3_close};
    const auto version=scalar(raw,"PRAGMA user_version",error), application=scalar(raw,"PRAGMA application_id",error);
    if(write&&version==0&&application==0) {
        if(!exec(raw,"BEGIN IMMEDIATE",error)||scalar(raw,"SELECT count(*) FROM sqlite_schema",error)!=0) {error="Refusing unrelated or unavailable audit database";return {nullptr,sqlite3_close};}
        if(!exec(raw,"CREATE TABLE journal(id INTEGER PRIMARY KEY AUTOINCREMENT,at_ms INTEGER NOT NULL,kind INTEGER NOT NULL,detail INTEGER NOT NULL);"
            "CREATE TABLE fingerprints(segment TEXT PRIMARY KEY,digest TEXT NOT NULL,bytes INTEGER NOT NULL,at_ms INTEGER NOT NULL,checked_ms INTEGER NOT NULL,legacy INTEGER NOT NULL,pinned INTEGER NOT NULL,check_state INTEGER NOT NULL);"
            "CREATE TABLE imports(id INTEGER PRIMARY KEY AUTOINCREMENT,at_ms INTEGER NOT NULL,catalog INTEGER NOT NULL,bytes INTEGER NOT NULL,digest TEXT NOT NULL);"
            "PRAGMA application_id=1263741269; PRAGMA user_version=1; COMMIT;",error)) return {nullptr,sqlite3_close};
    } else if(version!=1||application!=app_id) {error="Unsupported audit schema";return {nullptr,sqlite3_close};}
    if(write&&!exec(raw,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA max_page_count=2048;",error)) return {nullptr,sqlite3_close};
    return db;
}
bool text(sqlite3_stmt* stmt,int idx,const std::string& value) {return sqlite3_bind_text(stmt,idx,value.data(),static_cast<int>(value.size()),SQLITE_TRANSIENT)==SQLITE_OK;}
bool num(sqlite3_stmt* stmt,int idx,std::int64_t value) {return sqlite3_bind_int64(stmt,idx,value)==SQLITE_OK;}
bool done(sqlite3* db,sqlite3_stmt* stmt,std::string& error) {if(sqlite3_step(stmt)==SQLITE_DONE) return true;error=sqlite3_errmsg(db);return false;}
std::string col(sqlite3_stmt* stmt,int idx) {
    const auto* value=sqlite3_column_text(stmt,idx); const auto size=sqlite3_column_bytes(stmt,idx);
    return value&&size>=0&&size<=128?std::string(reinterpret_cast<const char*>(value),static_cast<std::size_t>(size)):std::string{};
}
bool hex(char ch) {return (ch>='0'&&ch<='9')||(ch>='a'&&ch<='f');}
bool valid_digest(const std::string& digest) {return digest.size()==64&&std::all_of(digest.begin(),digest.end(),hex);}
bool valid_kind(Kind kind) {return static_cast<int>(kind)>=1&&kind<=Kind::last;}
bool insert(sqlite3* db,Kind kind,std::int64_t at,std::int64_t detail,std::string& error) {
    if(!valid_kind(kind)||at<=0||detail<0) {error="Invalid operational record";return false;}
    auto stmt=prepare(db,"INSERT INTO journal(at_ms,kind,detail) VALUES(?,?,?)",error);
    if(!stmt||!num(stmt.get(),1,at)||!num(stmt.get(),2,static_cast<int>(kind))||!num(stmt.get(),3,detail)||!done(db,stmt.get(),error)) return false;
    stmt=prepare(db,"DELETE FROM journal WHERE at_ms<?",error);
    if(!stmt||!num(stmt.get(),1,at>journal_age_ms?at-journal_age_ms:0)||!done(db,stmt.get(),error)) return false;
    return exec(db,"DELETE FROM journal WHERE id <= (SELECT id FROM journal ORDER BY id DESC LIMIT 1 OFFSET 4096)",error);
}
bool read_fp(sqlite3_stmt* stmt,Fingerprint& row) {
    row.segment=col(stmt,0);row.digest=col(stmt,1);row.bytes=sqlite3_column_int64(stmt,2);row.at=sqlite3_column_int64(stmt,3);row.checked=sqlite3_column_int64(stmt,4);
    const int legacy=sqlite3_column_int(stmt,5),pin=sqlite3_column_int(stmt,6),state=sqlite3_column_int(stmt,7);
    row.legacy=legacy==1;row.pinned=pin==1;row.check=static_cast<Check>(state);
    return valid_segment(row.segment)&&valid_digest(row.digest)&&row.bytes>=24&&row.bytes<=artifact_bytes_limit&&row.at>0&&row.checked>0&&legacy>=0&&legacy<=1&&pin>=0&&pin<=1&&state>=0&&state<=4;
}
constexpr auto select_fp="SELECT segment,digest,bytes,at_ms,checked_ms,legacy,pinned,check_state FROM fingerprints WHERE segment=?";
bool update_check(sqlite3* db,const std::string& segment,Check state,std::int64_t at,std::string& error) {
    auto stmt=prepare(db,"UPDATE fingerprints SET checked_ms=?,check_state=? WHERE segment=?",error);
    if(!stmt||!num(stmt.get(),1,at)||!num(stmt.get(),2,static_cast<int>(state))||!text(stmt.get(),3,segment)||!done(db,stmt.get(),error))return false;
    if(sqlite3_changes(db)!=1){error="Fingerprint not found";return false;}return true;
}
}
const char* title(Kind kind) {
    switch(kind) {
    case Kind::launch:return "Application started"; case Kind::shutdown:return "Application closed";
    case Kind::discovery_approved:return "Discovery approved";case Kind::discovery_stopped:return "Discovery stopped";case Kind::scope_changed:return "Scope selection changed";
    case Kind::capture_approved:return "Capture approved";case Kind::capture_started:return "Capture started";case Kind::capture_stopped:return "Capture stopped";case Kind::capture_failed:return "Capture failed";
    case Kind::recording_fault:return "Recording fault";case Kind::index_completed:return "Index pass completed";case Kind::index_fault:return "Index pass incomplete";
    case Kind::history_fault:return "Alert history write fault";case Kind::history_recovered:return "Alert history write recovered";
    case Kind::catalog_started:return "Catalog operation started";case Kind::catalog_completed:return "Catalog operation completed";case Kind::catalog_fault:return "Catalog operation incomplete";
    case Kind::dhcp_approved:return "DHCP import approved";case Kind::dhcp_completed:return "DHCP import completed";case Kind::dhcp_fault:return "DHCP import refused";
    case Kind::incident_open:return "Incident opened";case Kind::incident_investigating:return "Incident investigating";case Kind::incident_resolved:return "Incident resolved";
    case Kind::history_deleted:return "Alert history row deleted";case Kind::history_pruned:return "Alert history pruned";case Kind::settings_changed:return "Storage preferences saved";
    case Kind::fingerprint_added:return "Evidence baseline recorded";case Kind::fingerprint_match:return "Evidence fingerprint matched";case Kind::fingerprint_modified:return "Evidence fingerprint mismatch";
    case Kind::fingerprint_unavailable:return "Evidence unavailable";case Kind::fingerprint_refused:return "Evidence fingerprint refused";case Kind::protection_added:return "Evidence protected";case Kind::protection_released:return "Evidence protection released";
    case Kind::fingerprint_forgotten:return "Evidence baseline explicitly forgotten";case Kind::retention_refused:return "Retention blocked by protection or unavailable policy";case Kind::capture_removed:return "Expired capture removed";case Kind::hash_abandoned:return "Fingerprint work abandoned";
    case Kind::local_log_retained:return "Local log retention completed";case Kind::local_log_refused:return "Local log retention refused";case Kind::local_log_cleared:return "Local log summaries cleared";
    case Kind::incident_case_updated:return "Incident case fields updated";
    case Kind::evidence_associated:return "Incident evidence associated";case Kind::evidence_disassociated:return "Incident evidence association removed";
    case Kind::incident_note_added:return "Incident note added";case Kind::incident_note_deleted:return "Incident note deleted";
    case Kind::playbook_started:return "Response playbook started";case Kind::playbook_step_checked:return "Playbook step checked";
    case Kind::playbook_step_unchecked:return "Playbook step unchecked";case Kind::playbook_removed:return "Playbook removed from incident";
    case Kind::incident_report_exported:return "Incident report exported";
    case Kind::security_report_exported:return "Security report exported";
    }
    return "Unknown operational event";
}
bool record_import(const std::string& path,const Receipt& receipt,std::string& error) {
    if(receipt.at<=0||receipt.catalog<1||receipt.catalog>4||receipt.bytes<=0||receipt.bytes>128LL*1024*1024||!valid_digest(receipt.digest)){error="Invalid import receipt";return false;}
    auto db=open(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto stmt=prepare(db.get(),"INSERT INTO imports(at_ms,catalog,bytes,digest) VALUES(?,?,?,?)",error);
    if(!stmt||!num(stmt.get(),1,receipt.at)||!num(stmt.get(),2,receipt.catalog)||!num(stmt.get(),3,receipt.bytes)||!text(stmt.get(),4,receipt.digest)||!done(db.get(),stmt.get(),error))return false;
    return exec(db.get(),"DELETE FROM imports WHERE id <= (SELECT id FROM imports ORDER BY id DESC LIMIT 1 OFFSET 512)",error)&&insert(db.get(),Kind::catalog_completed,receipt.at,receipt.catalog,error)&&exec(db.get(),"COMMIT",error);
}
std::vector<Receipt> imports(const std::string& path,std::int64_t before,std::string& error) {
    auto db=open(path,false,error);if(!db)return {};
    auto stmt=prepare(db.get(),"SELECT id,at_ms,bytes,catalog,digest FROM imports WHERE (?=0 OR id<?) ORDER BY id DESC LIMIT 200",error);
    if(!stmt||!num(stmt.get(),1,before)||!num(stmt.get(),2,before))return {};
    std::vector<Receipt> rows;int rc;
    while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){Receipt row{sqlite3_column_int64(stmt.get(),0),sqlite3_column_int64(stmt.get(),1),sqlite3_column_int64(stmt.get(),2),sqlite3_column_int(stmt.get(),3),col(stmt.get(),4)};
        if(row.id<=0||row.at<=0||row.bytes<=0||row.bytes>128LL*1024*1024||row.catalog<1||row.catalog>4||!valid_digest(row.digest)){error="Invalid import receipt";return {};}rows.push_back(std::move(row));}
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}return rows;
}
bool no_active_incidents(const std::string& path,std::string& error) {
    error.clear(); sqlite3* raw=nullptr;
    const int rc=sqlite3_open_v2(path.c_str(),&raw,SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,nullptr);
    Db db(raw,sqlite3_close);
    if(rc!=SQLITE_OK){error="Incident history unavailable";return false;}
    sqlite3_busy_timeout(raw,0);sqlite3_limit(raw,SQLITE_LIMIT_LENGTH,65536);
    if(!exec(raw,"PRAGMA trusted_schema=OFF;",error)||scalar(raw,"PRAGMA application_id",error)!=1263741000){error="Incident history schema unavailable";return false;}
    const auto history_version=scalar(raw,"PRAGMA user_version",error);
    if(history_version!=1&&history_version!=2&&history_version!=3&&history_version!=4&&history_version!=5&&history_version!=6){error="Incident history schema unavailable";return false;}
    const auto count=scalar(raw,"SELECT count(*) FROM alert_history WHERE state IN (1,2)",error);
    if(count<0)return false;
    if(count>0){error="Open or investigating incident: automatic raw deletion held";return false;}
    return true;
}
bool valid_segment(const std::string& name) {
    if(name.size()!=49||name.compare(0,8,"capture-")!=0||name.compare(44,5,".pcap")!=0) return false;
    bool nonzero=false;
    for(std::size_t i=0;i<36;++i) {const auto ch=name[i+8];if(i==8||i==13||i==18||i==23){if(ch!='-')return false;}else {if(!hex(ch))return false;nonzero=nonzero||ch!='0';}}
    return nonzero;
}
bool fingerprint(const std::string& path, const std::string& segment, Fingerprint& out, std::string& error) {
    error.clear();
    if(!valid_segment(segment)){error="Invalid evidence segment";return false;}
    auto db=open(path,false,error);if(!db)return false;
    auto stmt=prepare(db.get(),select_fp,error);
    if(!stmt||!text(stmt.get(),1,segment)){if(error.empty())error="Fingerprint lookup failed";return false;}
    if(sqlite3_step(stmt.get())!=SQLITE_ROW)return false; // no baseline retained; not an error
    Fingerprint row;if(!read_fp(stmt.get(),row)){error="Invalid fingerprint row";return false;}
    out=std::move(row);return true;
}
bool segment_incident_hold(const std::string& path, const std::string& segment, std::string& error) {
    error.clear();
    if(!valid_segment(segment)){error="Invalid evidence segment";return true;}
    sqlite3* raw=nullptr;
    const int rc=sqlite3_open_v2(path.c_str(),&raw,SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,nullptr);
    Db db(raw,sqlite3_close);
    if(rc!=SQLITE_OK){error="Incident history unavailable";return true;}
    sqlite3_busy_timeout(raw,0);sqlite3_limit(raw,SQLITE_LIMIT_LENGTH,65536);
    if(!exec(raw,"PRAGMA trusted_schema=OFF;",error)||scalar(raw,"PRAGMA application_id",error)!=1263741000){error="Incident history schema unavailable";return true;}
    const auto history_version=scalar(raw,"PRAGMA user_version",error);
    if(history_version!=1&&history_version!=2&&history_version!=3&&history_version!=4&&history_version!=5&&history_version!=6){error="Incident history schema unavailable";return true;}
    if(history_version<3)return false; // no association table before schema v3
    auto stmt=prepare(db.get(),"SELECT count(*) FROM incident_evidence e JOIN alert_history h ON h.id=e.incident_key WHERE e.segment=? AND h.state IN (1,2)",error);
    if(!stmt||!text(stmt.get(),1,segment)||sqlite3_step(stmt.get())!=SQLITE_ROW){if(error.empty())error="Incident evidence hold unavailable";return true;}
    const auto count=sqlite3_column_int64(stmt.get(),0);
    if(count<0){error="Incident evidence hold unavailable";return true;}
    return count>0;
}
bool append(const std::string& path,Kind kind,std::int64_t at,std::int64_t detail,std::string& error) {
    auto db=open(path,true,error);return db&&exec(db.get(),"BEGIN IMMEDIATE",error)&&insert(db.get(),kind,at,detail,error)&&exec(db.get(),"COMMIT",error);
}
std::vector<Entry> journal(const std::string& path,std::int64_t before,std::string& error) {
    auto db=open(path,false,error);if(!db)return {};
    auto stmt=prepare(db.get(),"SELECT id,at_ms,kind,detail FROM journal WHERE (?=0 OR id<?) ORDER BY id DESC LIMIT 200",error);
    if(!stmt||!num(stmt.get(),1,before)||!num(stmt.get(),2,before))return {};
    std::vector<Entry> rows;int rc;
    while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW) {Entry row{sqlite3_column_int64(stmt.get(),0),sqlite3_column_int64(stmt.get(),1),sqlite3_column_int64(stmt.get(),3),static_cast<Kind>(sqlite3_column_int(stmt.get(),2))};if(row.id<=0||row.at<=0||row.detail<0||!valid_kind(row.kind)){error="Invalid operational row";return {};}rows.push_back(row);}
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}return rows;
}
std::vector<Fingerprint> fingerprints(const std::string& path,const std::string& after,std::string& error) {
    auto db=open(path,false,error);if(!db)return {};
    auto stmt=prepare(db.get(),"SELECT segment,digest,bytes,at_ms,checked_ms,legacy,pinned,check_state FROM fingerprints WHERE segment>? ORDER BY segment LIMIT 200",error);
    if(!stmt||!text(stmt.get(),1,after))return {};
    std::vector<Fingerprint> rows;int rc;
    while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){Fingerprint row;if(!read_fp(stmt.get(),row)){error="Invalid fingerprint row";return {};}rows.push_back(std::move(row));}
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}return rows;
}
Result remember(const std::string& path,const Fingerprint& value,bool allow_new,std::string& error) {
    if(!valid_segment(value.segment)||!valid_digest(value.digest)||value.bytes<24||value.bytes>artifact_bytes_limit||value.at<=0){error="Invalid evidence fingerprint";return Result::refused;}
    auto db=open(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return Result::refused;
    auto stmt=prepare(db.get(),select_fp,error);if(!stmt||!text(stmt.get(),1,value.segment))return Result::refused;
    const int rc=sqlite3_step(stmt.get());
    if(rc==SQLITE_ROW){Fingerprint old;if(!read_fp(stmt.get(),old)){error="Invalid retained baseline";return Result::refused;}stmt.reset();
        const bool match=old.digest==value.digest&&old.bytes==value.bytes;
        if(!update_check(db.get(),value.segment,match?Check::match:Check::modified,value.at,error)||!insert(db.get(),match?Kind::fingerprint_match:Kind::fingerprint_modified,value.at,0,error)||!exec(db.get(),"COMMIT",error))return Result::refused;
        return match?Result::match:Result::modified;
    }
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return Result::refused;}stmt.reset();
    const auto count=scalar(db.get(),"SELECT count(*) FROM fingerprints",error);
    if(!allow_new||count<0||count>=fingerprint_limit){error="No baseline or fingerprint quota reached; no existing baseline replaced";return Result::refused;}
    stmt=prepare(db.get(),"INSERT INTO fingerprints VALUES(?,?,?,?,?,?,0,0)",error);
    if(!stmt||!text(stmt.get(),1,value.segment)||!text(stmt.get(),2,value.digest)||!num(stmt.get(),3,value.bytes)||!num(stmt.get(),4,value.at)||!num(stmt.get(),5,value.at)||!num(stmt.get(),6,value.legacy?1:0)||!done(db.get(),stmt.get(),error)||!insert(db.get(),Kind::fingerprint_added,value.at,0,error)||!exec(db.get(),"COMMIT",error))return Result::refused;
    return Result::added;
}
bool mark_unavailable(const std::string& path,const std::string& segment,Check state,std::int64_t at,std::string& error) {
    if(!valid_segment(segment)||at<=0||(state!=Check::missing&&state!=Check::unavailable)){error="Invalid evidence status";return false;}
    auto db=open(path,true,error);return db&&exec(db.get(),"BEGIN IMMEDIATE",error)&&update_check(db.get(),segment,state,at,error)&&insert(db.get(),Kind::fingerprint_unavailable,at,0,error)&&exec(db.get(),"COMMIT",error);
}
bool protect(const std::string& path,const std::string& segment,bool pin,std::int64_t at,std::string& error) {
    if(!valid_segment(segment)||at<=0){error="Invalid protection request";return false;}
    auto db=open(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto stmt=prepare(db.get(),select_fp,error);Fingerprint row;
    if(!stmt||!text(stmt.get(),1,segment)||sqlite3_step(stmt.get())!=SQLITE_ROW||!read_fp(stmt.get(),row)){error="Fingerprint unavailable";return false;}stmt.reset();
    if(row.pinned==pin)return exec(db.get(),"COMMIT",error);
    if(pin){const auto count=scalar(db.get(),"SELECT count(*) FROM fingerprints WHERE pinned=1",error),bytes=scalar(db.get(),"SELECT coalesce(sum(bytes),0) FROM fingerprints WHERE pinned=1",error);
        if(count<0||bytes<0||count>=pin_limit||bytes>pin_bytes_limit-row.bytes){error="Protection budget reached";return false;}}
    stmt=prepare(db.get(),"UPDATE fingerprints SET pinned=? WHERE segment=?",error);
    return stmt&&num(stmt.get(),1,pin?1:0)&&text(stmt.get(),2,segment)&&done(db.get(),stmt.get(),error)&&insert(db.get(),pin?Kind::protection_added:Kind::protection_released,at,0,error)&&exec(db.get(),"COMMIT",error);
}
bool forget(const std::string& path,const std::string& segment,std::int64_t at,std::string& error) {
    if(!valid_segment(segment)||at<=0){error="Invalid forget request";return false;}
    auto db=open(path,true,error);if(!db||!exec(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto stmt=prepare(db.get(),"DELETE FROM fingerprints WHERE segment=? AND pinned=0",error);
    if(!stmt||!text(stmt.get(),1,segment)||!done(db.get(),stmt.get(),error)||sqlite3_changes(db.get())!=1){error="Protected or absent fingerprint";return false;}
    return insert(db.get(),Kind::fingerprint_forgotten,at,0,error)&&exec(db.get(),"COMMIT",error);
}
std::vector<std::string> protected_segments(const std::string& path,std::string& error) {
    auto db=open(path,false,error);if(!db)return {};
    auto stmt=prepare(db.get(),"SELECT segment,bytes FROM fingerprints WHERE pinned=1 LIMIT 129",error);if(!stmt)return {};
    std::vector<std::string> rows;std::int64_t total=0;int rc;
    while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){const auto name=col(stmt.get(),0);const auto bytes=sqlite3_column_int64(stmt.get(),1);if(!valid_segment(name)||bytes<24||bytes>artifact_bytes_limit||rows.size()>=static_cast<std::size_t>(pin_limit)||total>pin_bytes_limit-bytes){error="Invalid protection ledger";return {};}total+=bytes;rows.push_back(name);}
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}return rows;
}
}

namespace ks::notices {
namespace {
// The additive table is independent of audit journal and evidence retention.
constexpr auto schema="CREATE TABLE IF NOT EXISTS notices(id INTEGER PRIMARY KEY AUTOINCREMENT,first_ms INTEGER NOT NULL,last_ms INTEGER NOT NULL,kind INTEGER NOT NULL,count INTEGER NOT NULL,read_flag INTEGER NOT NULL,ack_flag INTEGER NOT NULL)";
}
std::vector<Row> load(const std::string& path,std::int64_t now,std::string& error,std::int64_t* high_water){
    if(high_water)*high_water=0;
    auto db=audit::open(path,false,error);if(!db)return {};
    const auto exists=audit::scalar(db.get(),"SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='notices'",error);
    if(exists!=1)return {};
    if(high_water){*high_water=audit::scalar(db.get(),"SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='notices'),0)",error);if(*high_water<0)return {};}
    auto stmt=audit::prepare(db.get(),"SELECT id,first_ms,last_ms,count,kind,read_flag,ack_flag FROM notices WHERE last_ms>=? ORDER BY id DESC LIMIT 257",error);
    if(!stmt||!audit::num(stmt.get(),1,now>age_ms?now-age_ms:0))return {};
    std::vector<Row> rows;int rc;
    while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
        const auto read=sqlite3_column_int64(stmt.get(),5),ack=sqlite3_column_int64(stmt.get(),6),kind=sqlite3_column_int64(stmt.get(),4);
        Row r{sqlite3_column_int64(stmt.get(),0),sqlite3_column_int64(stmt.get(),1),sqlite3_column_int64(stmt.get(),2),sqlite3_column_int64(stmt.get(),3),static_cast<Kind>(kind),read==1,ack==1};
        bool integers=true;for(int col=0;col<7;++col)integers=integers&&sqlite3_column_type(stmt.get(),col)==SQLITE_INTEGER;
        if(!integers||kind<1||kind>static_cast<int>(Kind::last)||!valid(r)||!durable(r.kind)||read<0||read>1||ack<0||ack>1||rows.size()==capacity){error="Invalid notice history";return {};}
        rows.push_back(r);
    }
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}
    std::reverse(rows.begin(),rows.end());return rows;
}
bool save(const std::string& path,const Row& row,bool inserted,std::int64_t now,std::string& error){
    if(!valid(row)||!durable(row.kind)||now<=0){error="Invalid durable notice";return false;}
    auto db=audit::open(path,true,error);if(!db||!audit::exec(db.get(),"BEGIN IMMEDIATE",error)||!audit::exec(db.get(),schema,error))return false;
    // Remove expired IDs before insertion (a restored session may reuse an expired ID).
    auto stmt=audit::prepare(db.get(),"DELETE FROM notices WHERE last_ms<?",error);
    if(!stmt||!audit::num(stmt.get(),1,now>age_ms?now-age_ms:0)||!audit::done(db.get(),stmt.get(),error))return false;
    stmt=audit::prepare(db.get(),inserted?"INSERT INTO notices(id,first_ms,last_ms,kind,count,read_flag,ack_flag) VALUES(?,?,?,?,?,?,?)":"UPDATE notices SET last_ms=?3,count=?5,read_flag=?6,ack_flag=?7 WHERE id=?1 AND first_ms=?2 AND kind=?4",error);
    if(!stmt)return false;
    const std::int64_t values[]{row.id,row.first,row.last,static_cast<int>(row.kind),row.count,row.read?1:0,row.acknowledged?1:0};
    for(int i=0;i<7;++i)if(!audit::num(stmt.get(),i+1,values[i]))return false;
    if(!audit::done(db.get(),stmt.get(),error)||sqlite3_changes(db.get())!=1){if(error.empty())error="Notice record unavailable";return false;}
    return audit::exec(db.get(),"DELETE FROM notices WHERE id IN (SELECT id FROM notices ORDER BY id DESC LIMIT -1 OFFSET 256); COMMIT",error);
}
bool remove(const std::string& path,const Row& row,std::string& error){
    if(!valid(row)||!durable(row.kind)){error="Invalid durable notice";return false;}
    auto db=audit::open(path,true,error);if(!db)return false;
    auto stmt=audit::prepare(db.get(),"DELETE FROM notices WHERE id=? AND first_ms=? AND kind=?",error);
    if(!stmt||!audit::num(stmt.get(),1,row.id)||!audit::num(stmt.get(),2,row.first)||!audit::num(stmt.get(),3,static_cast<int>(row.kind))||!audit::done(db.get(),stmt.get(),error))return false;
    if(sqlite3_changes(db.get())!=1){error="Notice record unavailable";return false;}return true;
}
}
