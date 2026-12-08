// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "software_history.hpp"
#include <sqlite3.h>
#include <memory>
#include <algorithm>
#include <set>
#include <utility>
namespace ks {
namespace {
using Db=std::unique_ptr<sqlite3,decltype(&sqlite3_close)>;
using Stmt=std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)>;
Db open_db(const std::string& path,int flags,std::string& error) {
    sqlite3* raw=nullptr;
    Db db(nullptr,sqlite3_close);
    const auto rc=sqlite3_open_v2(path.c_str(),&raw,flags|SQLITE_OPEN_NOFOLLOW,nullptr); db.reset(raw);
    if(rc!=SQLITE_OK){error=raw?sqlite3_errmsg(raw):"Cannot open history";db.reset();return db;}
    sqlite3_busy_timeout(raw,100); sqlite3_limit(raw,SQLITE_LIMIT_LENGTH,512*1024);
    sqlite3_db_config(raw,SQLITE_DBCONFIG_DEFENSIVE,1,nullptr);
    sqlite3_db_config(raw,SQLITE_DBCONFIG_TRUSTED_SCHEMA,0,nullptr);
    return db;
}
bool exec_sql(sqlite3* db,const char* sql,std::string& error){if(sqlite3_exec(db,sql,nullptr,nullptr,nullptr)==SQLITE_OK)return true;error=sqlite3_errmsg(db);return false;}
Stmt prepare(sqlite3* db,const char* sql,std::string& error){sqlite3_stmt* raw=nullptr;if(sqlite3_prepare_v2(db,sql,-1,&raw,nullptr)!=SQLITE_OK)error=sqlite3_errmsg(db);return Stmt(raw,sqlite3_finalize);}
bool bind(sqlite3_stmt* stmt,int i,const std::string& text){return sqlite3_bind_text(stmt,i,text.data(),static_cast<int>(text.size()),SQLITE_TRANSIENT)==SQLITE_OK;}
std::string read(sqlite3_stmt* stmt,int i){const auto* ptr=sqlite3_column_text(stmt,i);return ptr?std::string(reinterpret_cast<const char*>(ptr),static_cast<std::size_t>(sqlite3_column_bytes(stmt,i))):std::string{};}
bool bounded(const std::string& s,std::size_t limit){return s.size()<=limit&&s.find('\0')==std::string::npos;}
bool valid(const SoftwareRow& r){return r.at>0&&!r.id.empty()&&bounded(r.id,80)&&!r.address.empty()&&bounded(r.address,64)&&
    ((r.source=="TCP inspection"&&r.port>0&&r.port<=65535)||(r.source=="DNS-SD"&&r.port==0&&r.vendor.empty()&&r.product.empty()&&r.version.empty()))&&
    ((r.source=="TCP inspection"&&(r.outcome=="Open"||r.outcome=="Refused"||r.outcome=="Unknown"))||(r.source=="DNS-SD"&&(r.outcome=="Bounded lookup finished"||r.outcome=="Partial / unavailable")))&&
    ((r.vendor.empty()&&r.product.empty()&&r.version.empty())||(r.outcome=="Open"&&!r.vendor.empty()&&!r.product.empty()&&!r.version.empty()))&&
    bounded(r.outcome,64)&&bounded(r.protocol,80)&&bounded(r.vendor,80)&&bounded(r.product,80)&&bounded(r.version,80)&&bounded(r.evidence,256*1024);}
constexpr auto schema="CREATE TABLE IF NOT EXISTS software_history(id TEXT PRIMARY KEY, device_key TEXT NOT NULL, observed_ms INTEGER NOT NULL, address TEXT NOT NULL, source TEXT NOT NULL, port INTEGER NOT NULL, outcome TEXT NOT NULL, protocol TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL, version TEXT NOT NULL, evidence TEXT NOT NULL); CREATE INDEX IF NOT EXISTS software_device_time ON software_history(device_key, observed_ms DESC, id DESC); CREATE INDEX IF NOT EXISTS software_device_product_time ON software_history(device_key,vendor,product,observed_ms DESC,id DESC); CREATE INDEX IF NOT EXISTS software_age ON software_history(observed_ms);";
}
bool save_software(const std::string& path,const std::string& key,const std::vector<SoftwareRow>& rows,std::string& error){
    error.clear(); if(key.empty()||!bounded(key,256)||rows.empty()||rows.size()>64){error="Invalid history batch";return false;}
    std::set<std::string> ids; std::size_t bytes=0;
    for(const auto& row:rows){if(!valid(row)||row.at!=rows.front().at||!ids.insert(row.id).second){error="Invalid history observation";return false;}bytes+=row.evidence.size();}
    if(bytes>256*1024){error="History batch exceeds evidence budget";return false;}
    auto db=open_db(path,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE,error);if(!db)return false;
    if(!exec_sql(db.get(),"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; BEGIN IMMEDIATE;",error)||!exec_sql(db.get(),schema,error))return false;
    auto stmt=prepare(db.get(),"INSERT INTO software_history VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",error);if(!stmt)return false;
    for(const auto& row:rows){
        if(!bind(stmt.get(),1,row.id)||!bind(stmt.get(),2,key)||sqlite3_bind_int64(stmt.get(),3,row.at)!=SQLITE_OK||!bind(stmt.get(),4,row.address)||!bind(stmt.get(),5,row.source)||sqlite3_bind_int(stmt.get(),6,row.port)!=SQLITE_OK||!bind(stmt.get(),7,row.outcome)||!bind(stmt.get(),8,row.protocol)||!bind(stmt.get(),9,row.vendor)||!bind(stmt.get(),10,row.product)||!bind(stmt.get(),11,row.version)||!bind(stmt.get(),12,row.evidence)||sqlite3_step(stmt.get())!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return false;}
        sqlite3_reset(stmt.get());sqlite3_clear_bindings(stmt.get());
    }
    stmt.reset();return exec_sql(db.get(),"COMMIT",error);
}
SoftwarePage load_software(const std::string& path,const std::string& key,const SoftwareCursor& before,std::int64_t cutoff,const SoftwareFilter& filter){
    SoftwarePage page;if(key.empty()||!bounded(key,256)||!bounded(before.id,80)||before.at<0||!bounded(filter.vendor,80)||!bounded(filter.product,80)||filter.vendor.empty()!=filter.product.empty()){page.error="Invalid history query";return page;}
    auto db=open_db(path,SQLITE_OPEN_READONLY,page.error);if(!db)return page;
    auto stmt=prepare(db.get(),filter.vendor.empty()?
        "SELECT observed_ms,id,address,source,port,outcome,protocol,vendor,product,version,evidence FROM software_history WHERE device_key=? AND observed_ms>=? AND (observed_ms,id)<(?,?) ORDER BY observed_ms DESC,id DESC LIMIT 21":
        "SELECT observed_ms,id,address,source,port,outcome,protocol,vendor,product,version,evidence FROM software_history WHERE device_key=? AND observed_ms>=? AND (observed_ms,id)<(?,?) AND vendor=? AND product=? ORDER BY observed_ms DESC,id DESC LIMIT 21",page.error);
    const auto at=before.at?before.at:INT64_MAX;const auto id=before.at?before.id:std::string("~");
    if(!stmt||!bind(stmt.get(),1,key)||sqlite3_bind_int64(stmt.get(),2,cutoff)!=SQLITE_OK||sqlite3_bind_int64(stmt.get(),3,at)!=SQLITE_OK||!bind(stmt.get(),4,id)||(!filter.vendor.empty()&&(!bind(stmt.get(),5,filter.vendor)||!bind(stmt.get(),6,filter.product)))){if(page.error.empty())page.error=sqlite3_errmsg(db.get());return page;}
    int rc;while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
        SoftwareRow row{sqlite3_column_int64(stmt.get(),0),read(stmt.get(),1),read(stmt.get(),2),read(stmt.get(),3),sqlite3_column_int(stmt.get(),4),read(stmt.get(),5),read(stmt.get(),6),read(stmt.get(),7),read(stmt.get(),8),read(stmt.get(),9),read(stmt.get(),10)};
        if(!valid(row)){page.error="Invalid stored history row";page.rows.clear();return page;}
        if(page.rows.size()==software_page_size){page.more=true;return page;}page.rows.push_back(std::move(row));
    }
    if(rc!=SQLITE_DONE){page.error=sqlite3_errmsg(db.get());page.rows.clear();}return page;
}
bool prune_software(const std::string& path,std::int64_t cutoff,std::string& error){
    error.clear();if(cutoff<=0)return true;auto db=open_db(path,SQLITE_OPEN_READWRITE,error);if(!db)return false;
    // Bounded per maintenance pass; read queries exclude all expired rows immediately.
    auto stmt=prepare(db.get(),"DELETE FROM software_history WHERE id IN (SELECT id FROM software_history WHERE observed_ms<? ORDER BY observed_ms LIMIT 256)",error);
    if(stmt&&sqlite3_bind_int64(stmt.get(),1,cutoff)==SQLITE_OK&&sqlite3_step(stmt.get())==SQLITE_DONE)return true;
    if(error.empty())error=sqlite3_errmsg(db.get());
    return false;
}
}
