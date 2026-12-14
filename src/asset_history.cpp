// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "asset_history.hpp"
#include <sqlite3.h>
#include <algorithm>
#include <memory>
namespace ks::assets {
namespace {
constexpr int app_id=1263741256;
using Db=std::unique_ptr<sqlite3,decltype(&sqlite3_close)>;
using Stmt=std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)>;
bool run(sqlite3* db,const char* sql,std::string& error){if(sqlite3_exec(db,sql,nullptr,nullptr,nullptr)==SQLITE_OK)return true;error=sqlite3_errmsg(db);return false;}
Stmt prep(sqlite3* db,const char* sql,std::string& error){sqlite3_stmt* s=nullptr;if(sqlite3_prepare_v2(db,sql,-1,&s,nullptr)!=SQLITE_OK)error=sqlite3_errmsg(db);return {s,sqlite3_finalize};}
std::int64_t scalar(sqlite3* db,const char* sql,std::string& error){auto s=prep(db,sql,error);if(s&&sqlite3_step(s.get())==SQLITE_ROW)return sqlite3_column_int64(s.get(),0);error=sqlite3_errmsg(db);return -1;}
Db open_db(const std::string& path,bool write,std::string& error){
    error.clear();sqlite3* raw=nullptr;
    if(path.empty()){error="Asset history unavailable";return {nullptr,sqlite3_close};}
    const auto rc=sqlite3_open_v2(path.c_str(),&raw,(write?SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE:SQLITE_OPEN_READONLY)|SQLITE_OPEN_NOFOLLOW,nullptr);
    Db db(raw,sqlite3_close);if(rc!=SQLITE_OK){error=raw?sqlite3_errmsg(raw):"Cannot open asset history";return {nullptr,sqlite3_close};}
    sqlite3_busy_timeout(raw,0);sqlite3_limit(raw,SQLITE_LIMIT_LENGTH,16384);
    if(!run(raw,"PRAGMA trusted_schema=OFF",error))return {nullptr,sqlite3_close};
    const auto version=scalar(raw,"PRAGMA user_version",error),application=scalar(raw,"PRAGMA application_id",error);
    if(write&&version==0&&application==0){
        if(!run(raw,"BEGIN IMMEDIATE",error)||scalar(raw,"SELECT count(*) FROM sqlite_schema",error)!=0){error="Unrelated asset database";return {nullptr,sqlite3_close};}
        if(!run(raw,"CREATE TABLE observations(id INTEGER PRIMARY KEY AUTOINCREMENT,scope TEXT NOT NULL,address TEXT NOT NULL,mac TEXT NOT NULL,peer TEXT NOT NULL,reference TEXT NOT NULL,kind INTEGER NOT NULL,vlan INTEGER NOT NULL,protocol INTEGER NOT NULL,directions INTEGER NOT NULL,first_ms INTEGER NOT NULL,last_ms INTEGER NOT NULL,expiry_ms INTEGER NOT NULL,UNIQUE(scope,address,mac,peer,reference,kind,vlan,protocol,directions,first_ms,last_ms,expiry_ms)); CREATE INDEX observations_time ON observations(last_ms); PRAGMA application_id=1263741256; PRAGMA user_version=1; COMMIT",error))return {nullptr,sqlite3_close};
    }else if(version!=1||application!=app_id){error="Unsupported asset history database";return {nullptr,sqlite3_close};}
    if(write&&!run(raw,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA max_page_count=8192",error))return {nullptr,sqlite3_close};
    return db;
}
bool put_text(sqlite3_stmt* s,int n,const std::string& v){return sqlite3_bind_text(s,n,v.data(),static_cast<int>(v.size()),SQLITE_TRANSIENT)==SQLITE_OK;}
bool put_num(sqlite3_stmt* s,int n,std::int64_t v){return sqlite3_bind_int64(s,n,v)==SQLITE_OK;}
std::string get_text(sqlite3_stmt* s,int n){const auto* p=sqlite3_column_text(s,n);const auto size=sqlite3_column_bytes(s,n);return p&&size>=0&&size<=4096?std::string(reinterpret_cast<const char*>(p),static_cast<std::size_t>(size)):std::string{};}
}
bool append(const std::string& path,const std::vector<Observation>& rows,std::int64_t now,std::string& error){
    error.clear();if(rows.empty()||rows.size()>batch_limit||now<=0||now>max_time||!std::all_of(rows.begin(),rows.end(),[now](const auto& r){return valid(r)&&r.last<=now&&r.last>=std::max<std::int64_t>(0,now-age_ms);})) {error="Invalid or expired asset batch";return false;}
    auto db=open_db(path,true,error);if(!db||!run(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto s=prep(db.get(),"INSERT INTO observations(scope,address,mac,peer,reference,kind,vlan,protocol,directions,first_ms,last_ms,expiry_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",error);
    if(!s)return false;
    for(const auto& r:rows){if(!put_text(s.get(),1,r.scope)||!put_text(s.get(),2,r.address)||!put_text(s.get(),3,r.mac)||!put_text(s.get(),4,r.peer)||!put_text(s.get(),5,r.reference)||!put_num(s.get(),6,static_cast<int>(r.kind))||!put_num(s.get(),7,r.vlan)||!put_num(s.get(),8,r.protocol)||!put_num(s.get(),9,r.directions)||!put_num(s.get(),10,r.first)||!put_num(s.get(),11,r.last)||!put_num(s.get(),12,r.expiry)||sqlite3_step(s.get())!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return false;}sqlite3_reset(s.get());sqlite3_clear_bindings(s.get());}
    s=prep(db.get(),"DELETE FROM observations WHERE last_ms<?",error);
    if(!s||!put_num(s.get(),1,std::max<std::int64_t>(0,now-age_ms))||sqlite3_step(s.get())!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return false;}
    s.reset();return run(db.get(),"DELETE FROM observations WHERE id <= (SELECT id FROM observations ORDER BY id DESC LIMIT 1 OFFSET 4096); COMMIT",error);
}
bool prune(const std::string& path,std::int64_t now,std::string& error){
    error.clear();if(now<=0||now>max_time){error="Invalid retention time";return false;}
    const auto cutoff=std::max<std::int64_t>(0,now-age_ms);
    // No write transaction when nothing is due; maintenance may run every minute.
    {
        auto db=open_db(path,false,error);if(!db)return false;
        auto s=prep(db.get(),"SELECT 1 FROM observations WHERE last_ms<? LIMIT 1",error);
        if(!s||!put_num(s.get(),1,cutoff))return false;
        const auto rc=sqlite3_step(s.get());if(rc==SQLITE_DONE)return true;
        if(rc!=SQLITE_ROW){error=sqlite3_errmsg(db.get());return false;}
    }
    auto db=open_db(path,true,error);if(!db||!run(db.get(),"BEGIN IMMEDIATE",error))return false;
    auto s=prep(db.get(),"DELETE FROM observations WHERE last_ms<?",error);
    if(!s||!put_num(s.get(),1,cutoff)||sqlite3_step(s.get())!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return false;}
    s.reset();return run(db.get(),"COMMIT",error);
}
bool clear(const std::string& path,std::string& error){
    auto db=open_db(path,true,error);return db&&run(db.get(),"BEGIN IMMEDIATE; DELETE FROM observations; COMMIT",error);
}
Page query(const std::string& path,const Query& q){
    Page result;if(!valid_query(q)){result.error="Invalid asset history query";return result;}
    auto db=open_db(path,false,result.error);if(!db)return result;
    auto s=prep(db.get(),"SELECT scope,address,mac,peer,reference,kind,vlan,protocol,directions,first_ms,last_ms,expiry_ms,id FROM observations WHERE (?1='' OR scope=?1) AND (?2='' OR address=?2 OR peer=?2) AND (?3=-1 OR vlan=?3) AND last_ms>=?4 AND last_ms<=?5 AND id<?6 AND (?7='' OR mac=?7) ORDER BY id DESC LIMIT 201",result.error);
    if(!s||!put_text(s.get(),1,q.scope)||!put_text(s.get(),2,q.address)||!put_num(s.get(),3,q.vlan?static_cast<std::int64_t>(*q.vlan):-1)||!put_num(s.get(),4,std::max<std::int64_t>(0,q.now-age_ms))||!put_num(s.get(),5,q.at)||!put_num(s.get(),6,q.before?q.before:std::numeric_limits<std::int64_t>::max())||!put_text(s.get(),7,q.mac)){if(result.error.empty())result.error=sqlite3_errmsg(db.get());return result;}
    int rc;while((rc=sqlite3_step(s.get()))==SQLITE_ROW){
        bool types=true;for(int i=0;i<5;++i)types=types&&sqlite3_column_type(s.get(),i)==SQLITE_TEXT&&sqlite3_column_bytes(s.get(),i)<=4096;for(int i=5;i<13;++i)types=types&&sqlite3_column_type(s.get(),i)==SQLITE_INTEGER;
        const auto k=sqlite3_column_int64(s.get(),5),v=sqlite3_column_int64(s.get(),6),p=sqlite3_column_int64(s.get(),7),d=sqlite3_column_int64(s.get(),8);
        if(!types||k<1||k>6||v<0||v>4094||p<0||p>255||d<0||d>3){result.error="Invalid stored asset observation";result.rows.clear();return result;}
        Observation r{get_text(s.get(),0),get_text(s.get(),1),get_text(s.get(),2),get_text(s.get(),3),get_text(s.get(),4),static_cast<Kind>(k),static_cast<unsigned>(v),static_cast<unsigned>(p),static_cast<unsigned>(d),sqlite3_column_int64(s.get(),9),sqlite3_column_int64(s.get(),10),sqlite3_column_int64(s.get(),11),sqlite3_column_int64(s.get(),12)};
        if(r.id<=0||!valid(r)){result.error="Invalid stored asset observation";result.rows.clear();return result;}
        if(result.rows.size()==page_limit){result.more=true;return result;}result.rows.push_back(std::move(r));
    }
    if(rc!=SQLITE_DONE){result.error=sqlite3_errmsg(db.get());result.rows.clear();}return result;
}
}
