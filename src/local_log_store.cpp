// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "local_log_store.hpp"
#include <sqlite3.h>
#include <memory>
#include <set>
namespace ks::logs {
namespace {
using Db=std::unique_ptr<sqlite3,decltype(&sqlite3_close)>;
using Stmt=std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)>;
constexpr int app_id=1263744071; // separate local log store
bool exec(sqlite3* db,const char* sql){return sqlite3_exec(db,sql,nullptr,nullptr,nullptr)==SQLITE_OK;}
Stmt prep(sqlite3* db,const char* sql){sqlite3_stmt* s=nullptr;sqlite3_prepare_v2(db,sql,-1,&s,nullptr);return {s,sqlite3_finalize};}
std::int64_t scalar(sqlite3* db,const char* sql){auto s=prep(db,sql);return s&&sqlite3_step(s.get())==SQLITE_ROW?sqlite3_column_int64(s.get(),0):-1;}
bool digest_ok(std::string_view s){if(s.size()!=64)return false;for(char c:s)if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;return true;}
Db open(const std::string& path,bool write,bool initialize=false){
    sqlite3* raw=nullptr;if(path.empty())return {nullptr,sqlite3_close};
    const auto rc=sqlite3_open_v2(path.c_str(),&raw,(write?SQLITE_OPEN_READWRITE|(initialize?SQLITE_OPEN_CREATE:0):SQLITE_OPEN_READONLY)|SQLITE_OPEN_NOFOLLOW,nullptr);
    Db db(raw,sqlite3_close);
    if(rc!=SQLITE_OK||!exec(raw,"PRAGMA trusted_schema=OFF"))return {nullptr,sqlite3_close};
    sqlite3_busy_timeout(raw,0);sqlite3_limit(raw,SQLITE_LIMIT_LENGTH,16384);
    if(initialize&&scalar(raw,"PRAGMA user_version")==0&&scalar(raw,"PRAGMA application_id")==0){
        if(!exec(raw,"BEGIN IMMEDIATE")||scalar(raw,"SELECT count(*) FROM sqlite_schema")!=0||!exec(raw,
            "CREATE TABLE records(id INTEGER PRIMARY KEY AUTOINCREMENT,scope TEXT NOT NULL,format INTEGER NOT NULL,kind INTEGER NOT NULL,outcome INTEGER NOT NULL,priority INTEGER NOT NULL,reported TEXT NOT NULL,event_ms INTEGER,sender TEXT NOT NULL,application TEXT NOT NULL,imported INTEGER NOT NULL,file_digest TEXT NOT NULL,file_bytes INTEGER NOT NULL,line INTEGER NOT NULL,record_digest TEXT NOT NULL,occurrence INTEGER NOT NULL,UNIQUE(scope,format,record_digest,occurrence));"
            "CREATE INDEX records_age ON records(imported);PRAGMA application_id=1263744071;PRAGMA user_version=1;COMMIT"))return {nullptr,sqlite3_close};
    }
    if(scalar(raw,"PRAGMA user_version")!=1||scalar(raw,"PRAGMA application_id")!=app_id)return {nullptr,sqlite3_close};
    if(scalar(raw,"PRAGMA page_count")>2048)return {nullptr,sqlite3_close};
    if(write&&!exec(raw,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA max_page_count=2048;"))return {nullptr,sqlite3_close};
    return db;
}
bool text(sqlite3_stmt* s,int i,const std::string& value){return sqlite3_bind_text(s,i,value.data(),static_cast<int>(value.size()),SQLITE_TRANSIENT)==SQLITE_OK;}
bool number(sqlite3_stmt* s,int i,std::int64_t value){return sqlite3_bind_int64(s,i,value)==SQLITE_OK;}
std::string get(sqlite3_stmt* s,int i){const auto* v=sqlite3_column_text(s,i);return v?std::string(reinterpret_cast<const char*>(v),static_cast<std::size_t>(sqlite3_column_bytes(s,i))):std::string{};}
bool expire(sqlite3* db,std::int64_t now){auto s=prep(db,"DELETE FROM records WHERE imported < ?");return s&&number(s.get(),1,now-age_ms)&&sqlite3_step(s.get())==SQLITE_DONE;}
bool time_ok(std::int64_t t){return t>0&&t<=max_time;}
}
bool valid(const Stored& r){return valid(r.record)&&label_ok(r.scope)&&r.scope!="-"&&digest_ok(r.file_digest)&&digest_ok(r.record_digest)&&time_ok(r.imported)&&r.file_bytes>0&&r.file_bytes<=static_cast<std::int64_t>(file_limit)&&r.occurrence>0&&r.occurrence<=batch_limit;}
ImportResult retain(const std::string& path,const std::vector<Stored>& rows,std::int64_t now){
    const ImportResult failed{0,0,"Import refused: unavailable store, invalid batch or retention budget"};
    if(!time_ok(now)||rows.empty()||rows.size()>batch_limit)return failed;
    std::set<std::size_t> lines;
    for(const auto& r:rows)if(!valid(r)||r.imported!=now||r.scope!=rows.front().scope||r.record.format!=rows.front().record.format||r.file_digest!=rows.front().file_digest||r.file_bytes!=rows.front().file_bytes||!lines.insert(r.record.line).second)return failed;
    auto db=open(path,true,true);if(!db||!exec(db.get(),"BEGIN IMMEDIATE")||!expire(db.get(),now))return failed;
    auto count=scalar(db.get(),"SELECT count(*) FROM records");if(count<0||count>static_cast<std::int64_t>(row_limit))return failed;
    auto exists=prep(db.get(),"SELECT 1 FROM records WHERE scope=? AND format=? AND record_digest=? AND occurrence=?");
    auto insert=prep(db.get(),"INSERT INTO records(scope,format,kind,outcome,priority,reported,event_ms,sender,application,imported,file_digest,file_bytes,line,record_digest,occurrence) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    if(!exists||!insert)return failed;
    ImportResult result;
    for(const auto& r:rows){
        const auto& v=r.record;auto* e=exists.get();sqlite3_reset(e);sqlite3_clear_bindings(e);
        if(!text(e,1,r.scope)||!number(e,2,static_cast<int>(v.format))||!text(e,3,r.record_digest)||!number(e,4,r.occurrence))return failed;
        const auto rc=sqlite3_step(e);if(rc==SQLITE_ROW){++result.duplicate;continue;}if(rc!=SQLITE_DONE||count>=static_cast<std::int64_t>(row_limit))return failed;
        auto* s=insert.get();sqlite3_reset(s);sqlite3_clear_bindings(s);
        if(!text(s,1,r.scope)||!number(s,2,static_cast<int>(v.format))||!number(s,3,static_cast<int>(v.kind))||!number(s,4,static_cast<int>(v.outcome))||!number(s,5,v.priority)||!text(s,6,v.reported)||
            (v.event_ms?!number(s,7,*v.event_ms):sqlite3_bind_null(s,7)!=SQLITE_OK)||!text(s,8,v.sender)||!text(s,9,v.application)||!number(s,10,now)||!text(s,11,r.file_digest)||!number(s,12,r.file_bytes)||!number(s,13,static_cast<std::int64_t>(v.line))||!text(s,14,r.record_digest)||!number(s,15,r.occurrence)||sqlite3_step(s)!=SQLITE_DONE)return failed;
        ++count;++result.added;
    }
    sqlite3_reset(exists.get());sqlite3_reset(insert.get());if(!exec(db.get(),"COMMIT"))return failed;
    return result;
}
Page read(const std::string& path,std::int64_t before,std::int64_t now){
    const Page failed{{},false,"Log history unavailable or invalid"};if(!time_ok(now)||before<0)return failed;
    auto db=open(path,false);if(!db)return failed;
    auto st=prep(db.get(),"SELECT id,scope,format,kind,outcome,priority,reported,event_ms,sender,application,imported,file_digest,file_bytes,line,record_digest,occurrence FROM records WHERE (?=0 OR id<?) AND imported>=? ORDER BY id DESC LIMIT 201");
    auto* s=st.get();if(!s||!number(s,1,before)||!number(s,2,before)||!number(s,3,now-age_ms))return failed;
    Page page;int rc=0;
    while((rc=sqlite3_step(s))==SQLITE_ROW){
        for(int col:{0,2,3,4,5,10,12,13,15})if(sqlite3_column_type(s,col)!=SQLITE_INTEGER)return failed;
        for(int col:{1,6,8,9,11,14})if(sqlite3_column_type(s,col)!=SQLITE_TEXT||sqlite3_column_bytes(s,col)>64)return failed;
        if(sqlite3_column_type(s,7)!=SQLITE_NULL&&sqlite3_column_type(s,7)!=SQLITE_INTEGER)return failed;
        const auto fmt=sqlite3_column_int64(s,2),kind=sqlite3_column_int64(s,3),outcome=sqlite3_column_int64(s,4),priority=sqlite3_column_int64(s,5),line=sqlite3_column_int64(s,13),occurrence=sqlite3_column_int64(s,15);
        if(fmt<1||fmt>3||kind<1||kind>4||outcome<0||outcome>4||priority< -1||priority>191||line<1||line>static_cast<std::int64_t>(batch_limit)||occurrence<1||occurrence>static_cast<std::int64_t>(batch_limit))return failed;
        Stored r{};auto& v=r.record;r.id=sqlite3_column_int64(s,0);r.scope=get(s,1);v.format=static_cast<Format>(sqlite3_column_int(s,2));v.kind=static_cast<Kind>(sqlite3_column_int(s,3));v.outcome=static_cast<Outcome>(sqlite3_column_int(s,4));v.priority=sqlite3_column_int(s,5);v.reported=get(s,6);if(sqlite3_column_type(s,7)!=SQLITE_NULL)v.event_ms=sqlite3_column_int64(s,7);v.sender=get(s,8);v.application=get(s,9);r.imported=sqlite3_column_int64(s,10);r.file_digest=get(s,11);r.file_bytes=sqlite3_column_int64(s,12);v.line=static_cast<std::size_t>(sqlite3_column_int64(s,13));r.record_digest=get(s,14);r.occurrence=static_cast<unsigned>(sqlite3_column_int(s,15));
        if(r.id<=0||!valid(r))return failed;
        if(page.rows.size()==page_limit){page.more=true;return page;}
        page.rows.push_back(std::move(r));
    }
    return rc==SQLITE_DONE?page:failed;
}
bool prune(const std::string& path,std::int64_t now){
    if(!time_ok(now))return false;
    {
        auto db=open(path,false);if(!db)return false;
        auto s=prep(db.get(),"SELECT 1 FROM records WHERE imported<? LIMIT 1");
        if(!s||!number(s.get(),1,now-age_ms))return false;
        const auto rc=sqlite3_step(s.get());if(rc==SQLITE_DONE)return true;if(rc!=SQLITE_ROW)return false;
    }
    auto db=open(path,true);return db&&expire(db.get(),now);
}
bool clear(const std::string& path){auto db=open(path,true);return db&&exec(db.get(),"DELETE FROM records");}
}
