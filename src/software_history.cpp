// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "software_history.hpp"
#include <sqlite3.h>
#include <memory>
#include <algorithm>
#include <set>
#include <utility>
#include <chrono>
#include <limits>
#include <charconv>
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
std::optional<std::int64_t> observation_time(std::int64_t started_ms,std::uint64_t elapsed_ms) {
    if(started_ms<=0||elapsed_ms>static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()-started_ms))return {};
    return started_ms+static_cast<std::int64_t>(elapsed_ms);
}
bool supported_association(const ObservationAnchor& anchor) {
    return anchor.vlan==0u&&anchor.at_ms>0&&std::holds_alternative<Ip>(anchor.source.value)&&
        std::holds_alternative<Ip>(anchor.destination.value)&&(static_cast<bool>(anchor.source)||static_cast<bool>(anchor.destination));
}
namespace {
bool scoped_association_key(const std::string& key,Ip address) {
    if(!bounded(key,256))return false;
    const auto left=key.find('|'),right=key.rfind('|');
    if(left==std::string::npos||right<=left)return false;
    const auto subnet=std::string_view(key).substr(left+1,right-left-1);
    const auto slash=subnet.find('/');if(slash==std::string_view::npos)return false;
    unsigned prefix{};const auto end=subnet.data()+subnet.size();
    const auto parsed=std::from_chars(subnet.data()+slash+1,end,prefix);
    if(parsed.ec!=std::errc{}||parsed.ptr!=end)return false;
    const auto scope=Scope::create(address,prefix);if(!scope)return false;
    const auto expected=identity::alias_key(*scope,std::string_view(key).substr(0,left),std::string_view(key).substr(right+1));
    return expected&&*expected==key;
}
struct AssociationBudget { std::chrono::steady_clock::time_point deadline; unsigned callbacks{}; };
int association_progress(void* opaque) {
    auto& budget=*static_cast<AssociationBudget*>(opaque);
    return ++budget.callbacks>2000u||std::chrono::steady_clock::now()>=budget.deadline;
}
}
AssociationPage load_observation_candidates(const std::string& path,const ObservationAnchor& anchor,std::int64_t retention_cutoff) {
    AssociationPage result;
    if(!supported_association(anchor)||retention_cutoff<0||path.empty()||path.find('\0')!=std::string::npos){result.error="Unsupported observation scope, time or storage";return result;}
    // No new index or schema migration. Bound the historical scan even on old or malformed stores.
    AssociationBudget budget{std::chrono::steady_clock::now()+std::chrono::milliseconds(250)};
    auto db=open_db(path,SQLITE_OPEN_READONLY,result.error);if(!db)return result;
    sqlite3_busy_timeout(db.get(),0);sqlite3_progress_handler(db.get(),1000,association_progress,&budget);
    auto stmt=prepare(db.get(),"SELECT observed_ms,id,address,source,port,outcome,protocol,vendor,product,version,device_key FROM software_history WHERE address IN (?,?) AND observed_ms>=? AND observed_ms<=? AND source='TCP inspection' AND outcome='Open' AND vendor<>'' AND product<>'' ORDER BY observed_ms DESC,id DESC LIMIT 21",result.error);
    const auto source=anchor.source?address_text(anchor.source):std::string{};
    const auto destination=anchor.destination?address_text(anchor.destination):std::string{};
    const auto cutoff=std::max(retention_cutoff,std::max<std::int64_t>(1,anchor.at_ms-association_age_ms));
    if(!stmt||!bind(stmt.get(),1,source)||!bind(stmt.get(),2,destination)||sqlite3_bind_int64(stmt.get(),3,cutoff)!=SQLITE_OK||sqlite3_bind_int64(stmt.get(),4,anchor.at_ms)!=SQLITE_OK){if(result.error.empty())result.error=sqlite3_errmsg(db.get());return result;}
    int rc;std::size_t examined=0;
    while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
        if(examined++==association_limit){result.partial=true;return result;}
        SoftwareRow row{sqlite3_column_int64(stmt.get(),0),read(stmt.get(),1),read(stmt.get(),2),read(stmt.get(),3),sqlite3_column_int(stmt.get(),4),read(stmt.get(),5),read(stmt.get(),6),read(stmt.get(),7),read(stmt.get(),8),read(stmt.get(),9),{}};
        const auto key=read(stmt.get(),10);const auto ip=parse_ipv4(row.address);
        if(!valid(row)||!ip||!scoped_association_key(key,*ip)||!identity::valid_product({row.vendor,row.product,"1"})||row.at<cutoff||row.at>anchor.at_ms||(row.address!=source&&row.address!=destination)){
            result.partial=true;continue;
        }
        result.rows.push_back({std::move(row),key,path});
    }
    if(rc!=SQLITE_DONE){result.error=sqlite3_errmsg(db.get());result.partial=true;result.rows.clear();}
    return result;
}
ExplorerSoftwarePage explore_software(const std::string& path,std::int64_t cutoff,std::int64_t through,const std::atomic_bool& stop){
    ExplorerSoftwarePage result;auto db=open_db(path,SQLITE_OPEN_READONLY,result.error);if(!db)return result;
    struct Budget { const std::atomic_bool& cancel; std::chrono::steady_clock::time_point deadline; } budget{stop,std::chrono::steady_clock::now()+std::chrono::milliseconds(250)};
    sqlite3_progress_handler(db.get(),1000,[](void* ptr){const auto& b=*static_cast<Budget*>(ptr);return (b.cancel.load()||std::chrono::steady_clock::now()>=b.deadline)?1:0;},&budget);
    auto stmt=prepare(db.get(),"SELECT observed_ms,id,address,source,port,outcome,protocol,vendor,product,version,device_key FROM software_history WHERE observed_ms>=? AND observed_ms<=? ORDER BY observed_ms DESC,id DESC LIMIT 201",result.error);
    if(!stmt||sqlite3_bind_int64(stmt.get(),1,cutoff)!=SQLITE_OK||sqlite3_bind_int64(stmt.get(),2,through)!=SQLITE_OK){if(result.error.empty())result.error="Software search unavailable";return result;}
    int rc;while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
        if(stop.load()){result.error="Cancelled";result.rows.clear();return result;}
        SoftwareRow row{sqlite3_column_int64(stmt.get(),0),read(stmt.get(),1),read(stmt.get(),2),read(stmt.get(),3),sqlite3_column_int(stmt.get(),4),read(stmt.get(),5),read(stmt.get(),6),read(stmt.get(),7),read(stmt.get(),8),read(stmt.get(),9),{}};
        auto scope=read(stmt.get(),10);if(!valid(row)||scope.empty()||!bounded(scope,256)){result.error="Invalid software observation";result.rows.clear();return result;}
        if(result.rows.size()==200){result.more=true;return result;}result.rows.push_back({std::move(row),std::move(scope)});
    }
    if(rc!=SQLITE_DONE){result.error=sqlite3_errmsg(db.get());result.rows.clear();}return result;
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
