// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "applicability.hpp"
#include <sqlite3.h>
#include <algorithm>
#include <charconv>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <utility>
namespace ks::cve {
namespace {
using Clock=std::chrono::steady_clock;
using Db=std::unique_ptr<sqlite3,decltype(&sqlite3_close)>;
using Stmt=std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)>;
void require(bool ok,const char* msg) {if(!ok) throw std::runtime_error(msg);}
void sql(bool ok,sqlite3* d) {require(ok,sqlite3_errmsg(d));}
Stmt prep(sqlite3* d,const char* query) {sqlite3_stmt* raw=nullptr; const int rc=sqlite3_prepare_v2(d,query,-1,&raw,nullptr); Stmt p(raw,sqlite3_finalize); sql(rc==SQLITE_OK,d); return p;}
std::string text(sqlite3_stmt* p,int i) {const auto* s=sqlite3_column_text(p,i); return s?std::string(reinterpret_cast<const char*>(s),static_cast<std::size_t>(sqlite3_column_bytes(p,i))):std::string{};}
std::vector<std::string_view> split(std::string_view s,char delimiter) {std::vector<std::string_view> parts; for(;;){const auto n=s.find(delimiter); parts.push_back(s.substr(0,n)); if(n==s.npos) return parts; s.remove_prefix(n+1);}}
std::optional<std::vector<unsigned>> numeric(std::string_view s) {
    if(s.empty()||s.size()>80) return {};
    std::vector<unsigned> v;
    for(auto part:split(s,'.')) {unsigned n=0; if(part.empty()||part.size()>9||(part.size()>1&&part.front()=='0')) return {}; const auto r=std::from_chars(part.data(),part.data()+part.size(),n); if(r.ec!=std::errc{}||r.ptr!=part.data()+part.size()) return {}; v.push_back(n);}
    if(v.size()>8) return {};
    return v;
}
// Do not silently apply semantic-version, Debian, RPM or vendor-specific ordering.
// Unequal component counts are ambiguous unless the supplied versions are identical.
std::optional<int> compare(std::string_view a,std::string_view b) {
    if(a==b) return 0;
    const auto x=numeric(a), y=numeric(b);
    if(!x||!y||x->size()!=y->size()) return {};
    return *x<*y?-1:*y<*x?1:0;
}
enum class Match { no, uncertain, yes };
std::pair<std::string_view,std::string_view> ssh_version(std::string_view v) {
    const auto at=v.find('p');
    if(at!=v.npos&&numeric(v.substr(0,at))&&numeric(v.substr(at+1))&&v.substr(at+1).find('.')==v.npos) return {v.substr(0,at),v.substr(at)};
    return {v,{}};
}
std::optional<int> version_compare(std::string_view a,std::string_view b,bool ssh) {
    if(auto cmp=compare(a,b)) return cmp;
    if(!ssh) return {};
    const auto [base_a,patch_a]=ssh_version(a); const auto [base_b,patch_b]=ssh_version(b);
    const auto base=compare(base_a,base_b); if(!base||*base!=0) return base;
    if(patch_a.empty()||patch_b.empty()) return {};
    return compare(patch_a.substr(1),patch_b.substr(1));
}
Match version(const std::vector<std::string_view>& parts,sqlite3_stmt* row,const identity::Product& product) {
    const auto& actual=product.version;
    const bool ssh=product.part=="a"&&product.vendor=="openbsd"&&product.name=="openssh";
    const auto [base,patch]=ssh?ssh_version(actual):std::pair<std::string_view,std::string_view>{actual,{}};
    bool uncertain=false;
    const auto specified=parts[5];
    if(specified!="*"&&specified!=actual&&specified!=base) {
        if(specified.find_first_of("*?\\")!=specified.npos) uncertain=true;
        else return Match::no;
    }
    if(parts[6]!="*") {
        if(!ssh) uncertain=true;
        else if(parts[6]=="-"&& !patch.empty()) return Match::no;
        else if(parts[6]!="-"&&parts[6]!=patch) { if(parts[6].find_first_of("*?\\")!=parts[6].npos||patch.empty()) uncertain=true; else return Match::no; }
    }
    if(std::any_of(parts.begin()+7,parts.end(),[](auto p){return p!="*";})) uncertain=true;
    // Unsupported or contradictory range fields are not positive matches.
    if((sqlite3_column_type(row,1)!=SQLITE_NULL&&sqlite3_column_type(row,2)!=SQLITE_NULL)||
       (sqlite3_column_type(row,3)!=SQLITE_NULL&&sqlite3_column_type(row,4)!=SQLITE_NULL)) return Match::uncertain;
    for(int i=1;i<=4;++i) {
        if(sqlite3_column_type(row,i)==SQLITE_NULL) continue;
        if(sqlite3_column_type(row,i)!=SQLITE_TEXT) {uncertain=true; continue;}
        const auto boundary=text(row,i); const auto cmp=version_compare(actual,boundary,ssh);
        if(!cmp) {uncertain=true; continue;}
        if((i==1&&*cmp<0)||(i==2&&*cmp<=0)||(i==3&&*cmp>0)||(i==4&&*cmp>=0)) return Match::no;
    }
    return uncertain?Match::uncertain:Match::yes;
}
}
Assessment assess(const std::string& path,const identity::Product& product,std::int64_t after,const std::atomic_bool* stop) {
    Assessment result; result.next=after;
    try {
        require(identity::valid_product(product)&&after>=0,"Choose a CPE part and enter an exact lowercase vendor/product and a literal version");
        require(!path.empty()&&path.find('\0')==std::string::npos,"CVE database unavailable");
        struct Budget {Clock::time_point deadline; const std::atomic_bool* stop;};
        Budget budget{Clock::now()+std::chrono::seconds(15),stop};
        sqlite3* raw=nullptr; const auto rc=sqlite3_open_v2(path.c_str(),&raw,SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,nullptr);
        Db db(raw,sqlite3_close); require(raw!=nullptr,"Cannot open CVE catalog"); sql(rc==SQLITE_OK,raw);
        sqlite3_busy_timeout(raw,200); sqlite3_limit(raw,SQLITE_LIMIT_LENGTH,32*1024*1024);
        sql(sqlite3_exec(raw,"PRAGMA trusted_schema=OFF; PRAGMA cache_size=-2048; PRAGMA temp_store=MEMORY;",nullptr,nullptr,nullptr)==SQLITE_OK,raw);
        sqlite3_progress_handler(raw,1000,[](void* p){const auto& b=*static_cast<Budget*>(p); return (Clock::now()>=b.deadline||(b.stop&&b.stop->load()))?1:0;},&budget);
        auto rows=prep(raw,"SELECT rowid,id,status,score,record_json FROM cves WHERE rowid>? ORDER BY rowid");
        sql(sqlite3_bind_int64(rows.get(),1,after)==SQLITE_OK,raw);
        auto criteria=prep(raw,R"SQL(SELECT json_extract(m.value,'$.criteria'),json_extract(m.value,'$.versionStartIncluding'),json_extract(m.value,'$.versionStartExcluding'),json_extract(m.value,'$.versionEndIncluding'),json_extract(m.value,'$.versionEndExcluding'),
          (json_type(cfg.value,'$.nodes')='array' AND (json_extract(cfg.value,'$.operator')='OR' OR (json_type(cfg.value,'$.operator') IS NULL AND json_array_length(cfg.value,'$.nodes')=1)) AND COALESCE(json_type(cfg.value,'$.negate'),'false')='false'
           AND json_extract(node.value,'$.operator')='OR' AND COALESCE(json_type(node.value,'$.negate'),'false')='false' AND json_type(node.value,'$.children') IS NULL AND json_type(node.value,'$.cpeMatch')='array')
          FROM json_each(?1,'$.configurations') cfg JOIN json_each(cfg.value,'$.nodes') node JOIN json_each(node.value,'$.cpeMatch') m
          WHERE json_type(?1,'$.configurations')='array' AND cfg.type='object' AND node.type='object' AND m.type='object' AND json_type(m.value,'$.vulnerable')='true' AND json_type(m.value,'$.criteria')='text')SQL");
        const auto prefix=std::string("cpe:2.3:")+product.part+':'+product.vendor+':'+product.name+':';
        int r=SQLITE_DONE;
        while(result.examined<100000&&result.rows.size()<100&&Clock::now()<budget.deadline&&(!stop||!stop->load())) {
            r=sqlite3_step(rows.get()); if(r==SQLITE_DONE) return result;
            if(r==SQLITE_INTERRUPT) {result.more=true; return result;}
            sql(r==SQLITE_ROW,raw);
            const auto id=text(rows.get(),1), status=text(rows.get(),2), score=text(rows.get(),3), record=text(rows.get(),4);
            require(record.size()<=2*1024*1024,"Oversized CVE record in local catalog");
            if(status!="Rejected"&&record.find(prefix)!=std::string::npos) {
                sql(sqlite3_bind_text(criteria.get(),1,record.data(),static_cast<int>(record.size()),SQLITE_TRANSIENT)==SQLITE_OK,raw);
                std::optional<Candidate> best; int c;
                while((c=sqlite3_step(criteria.get()))==SQLITE_ROW) {
                    const auto value=text(criteria.get(),0); if(!value.starts_with(prefix)||value.size()>1024) continue;
                    const auto parts=split(value,':'); if(parts.size()!=13) {if(!best) best=Candidate{id,score,value,false}; continue;}
                    const auto m=version(parts,criteria.get(),product); if(m==Match::no) continue;
                    const bool positive=m==Match::yes&&sqlite3_column_int(criteria.get(),5)==1;
                    if(!best||positive) best=Candidate{id,score,value,positive};
                    if(positive) break;
                }
                if(c==SQLITE_INTERRUPT) {result.more=true; return result;}
                sql(c==SQLITE_DONE||c==SQLITE_ROW,raw); sqlite3_reset(criteria.get()); sqlite3_clear_bindings(criteria.get());
                if(best) result.rows.push_back(std::move(*best));
            }
            result.next=sqlite3_column_int64(rows.get(),0); ++result.examined;
        }
        result.more=true;
    } catch(const std::exception& e) {result.error=e.what(); result.more=true;}
    return result;
}
}
