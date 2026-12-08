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
void exec(sqlite3* d,const char* query) {sql(sqlite3_exec(d,query,nullptr,nullptr,nullptr)==SQLITE_OK,d);}
void bind_text(sqlite3_stmt* p,int i,const std::string& value) {sql(sqlite3_bind_text(p,i,value.data(),static_cast<int>(value.size()),SQLITE_TRANSIENT)==SQLITE_OK,sqlite3_db_handle(p));}
void done(sqlite3_stmt* p) {sql(sqlite3_step(p)==SQLITE_DONE,sqlite3_db_handle(p)); sqlite3_reset(p); sqlite3_clear_bindings(p);}
// Stable CVE IDs, not implicit rowids, own derived links (VACUUM may renumber rowids).
constexpr auto index_objects="SELECT count(*) FROM sqlite_schema WHERE (type='table' AND name IN ('product_links_v1','product_state_v1','product_dirty_v1')) OR (type='trigger' AND name IN ('product_insert_v1','product_update_v1','product_delete_v1'))";
int object_count(sqlite3* d) {auto q=prep(d,index_objects); sql(sqlite3_step(q.get())==SQLITE_ROW,d); return sqlite3_column_int(q.get(),0);}
bool index_ready(sqlite3* d) {
    if(object_count(d)!=6) return false;
    auto q=prep(d,"SELECT complete=1 AND NOT EXISTS(SELECT 1 FROM product_dirty_v1) FROM product_state_v1 WHERE singleton=1");
    return sqlite3_step(q.get())==SQLITE_ROW&&sqlite3_column_int(q.get(),0)==1;
}
struct Budget {Clock::time_point deadline; const std::atomic_bool* stop;};
void configure(sqlite3* d,Budget& budget) {
    sqlite3_busy_timeout(d,200); sqlite3_limit(d,SQLITE_LIMIT_LENGTH,32*1024*1024);
    exec(d,"PRAGMA trusted_schema=OFF; PRAGMA cache_size=-2048; PRAGMA temp_store=FILE;");
    sqlite3_progress_handler(d,1000,[](void* p){const auto& b=*static_cast<Budget*>(p); return (Clock::now()>=b.deadline||(b.stop&&b.stop->load()))?1:0;},&budget);
}
std::vector<std::string_view> split(std::string_view s,char delimiter) {std::vector<std::string_view> parts; for(;;){const auto n=s.find(delimiter); parts.push_back(s.substr(0,n)); if(n==s.npos) return parts; s.remove_prefix(n+1);}}
std::optional<std::string> product_prefix(std::string_view criteria) {
    if(criteria.size()>1024||!criteria.starts_with("cpe:2.3:")) return {};
    // Same literal prefix accepted by the original evaluator; never widen CPE semantics.
    auto rest=criteria.substr(8); const auto a=rest.find(':');
    if(a==rest.npos) return {};
    const auto part=rest.substr(0,a); rest.remove_prefix(a+1);
    const auto b=rest.find(':'); if(b==rest.npos) return {};
    const auto vendor=rest.substr(0,b); rest.remove_prefix(b+1);
    const auto c=rest.find(':'); if(c==rest.npos) return {};
    const auto name=rest.substr(0,c);
    if(!identity::valid_product({std::string(vendor),std::string(name),"1",std::string(part)})) return {};
    return std::string(criteria.substr(0,8+a+1+b+1+c+1));
}
// Share the original candidate extraction contract, including vulnerable=true only.
constexpr auto match_source=R"SQL( FROM json_each(?1,'$.configurations') cfg JOIN json_each(cfg.value,'$.nodes') node JOIN json_each(node.value,'$.cpeMatch') m
 WHERE json_type(?1,'$.configurations')='array' AND cfg.type='object' AND node.type='object' AND m.type='object' AND json_type(m.value,'$.vulnerable')='true' AND json_type(m.value,'$.criteria')='text')SQL";
std::optional<std::vector<unsigned>> numeric(std::string_view s) {
    if(s.empty()||s.size()>80) return {};
    std::vector<unsigned> v;
    for(auto part:split(s,'.')) {unsigned n=0; if(part.empty()||part.size()>9||(part.size()>1&&part.front()=='0')) return {}; const auto r=std::from_chars(part.data(),part.data()+part.size(),n); if(r.ec!=std::errc{}||r.ptr!=part.data()+part.size()) return {}; v.push_back(n);}
    if(v.size()>8) return {};
    return v;
}
// Do not silently apply semantic-version, Debian, RPM or vendor-specific ordering.
// Unequal component counts are ambiguous unless the supplied versions are identical.
bool equal_ascii(std::string_view a,std::string_view b) {
    auto lower=[](char ch){return ch>='A'&&ch<='Z'?static_cast<char>(ch-'A'+'a'):ch;};
    return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin(),[&](char x,char y){return lower(x)==lower(y);});
}
std::optional<int> compare(std::string_view a,std::string_view b) {
    if(equal_ascii(a,b)) return 0;
    const auto x=numeric(a), y=numeric(b);
    if(!x||!y||x->size()!=y->size()) return {};
    return *x<*y?-1:*y<*x?1:0;
}
// Preserve escaped separators; do not interpret arbitrary CPE patterns as literal versions.
std::vector<std::string_view> cpe_components(std::string_view value) {
    std::vector<std::string_view> parts; std::size_t start=0;
    for(std::size_t i=0;i<value.size();++i) {
        const auto ch=static_cast<unsigned char>(value[i]);
        if(ch<=32||ch==127) return {};
        if(ch=='\\') {if(++i==value.size()||static_cast<unsigned char>(value[i])<=32||static_cast<unsigned char>(value[i])==127) return {};}
        else if(ch==':') {parts.push_back(value.substr(start,i-start));start=i+1;}
    }
    parts.push_back(value.substr(start));
    if(parts.size()!=13||std::any_of(parts.begin(),parts.end(),[](auto x){return x.empty();})) return {};
    return parts;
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
    if(specified!="*"&&!equal_ascii(specified,actual)&&!equal_ascii(specified,base)) {
        if(specified.find_first_of("*?\\")!=specified.npos) uncertain=true;
        else return Match::no;
    }
    if(parts[6]!="*") {
        if(!ssh) uncertain=true;
        else if(parts[6]=="-"&& !patch.empty()) return Match::no;
        else if(parts[6]!="-"&&!equal_ascii(parts[6],patch)) { if(parts[6].find_first_of("*?\\")!=parts[6].npos||patch.empty()) uncertain=true; else return Match::no; }
    }
    if(std::any_of(parts.begin()+7,parts.end(),[](auto p){return p!="*";})) uncertain=true;
    // Unsupported or contradictory range fields are not positive matches.
    if(sqlite3_column_int(row,9)!=1) return Match::uncertain;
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
IndexBuild prepare_product_index(const std::string& path,const std::atomic_bool* stop,std::atomic_uint64_t* progress,unsigned max_batches) {
    IndexBuild result;
    try {
        if(stop&&stop->load()){result.cancelled=true; return result;}
        require(!path.empty()&&path.find('\0')==std::string::npos,"CVE database unavailable");
        Budget budget{Clock::now()+std::chrono::seconds(15),stop};
        sqlite3* raw=nullptr; const auto rc=sqlite3_open_v2(path.c_str(),&raw,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,nullptr);
        Db db(raw,sqlite3_close); require(raw!=nullptr,"Cannot open CVE catalog"); sql(rc==SQLITE_OK,raw); configure(raw,budget);
        exec(raw,"PRAGMA synchronous=FULL; BEGIN IMMEDIATE;");
        const auto objects=object_count(raw);
        require(objects==0||objects==6,"Incomplete product-index schema; original scan remains available");
        if(objects==0) exec(raw,R"SQL(
          CREATE TABLE product_links_v1(prefix TEXT NOT NULL,id TEXT NOT NULL,PRIMARY KEY(prefix,id)) WITHOUT ROWID;
          CREATE INDEX product_links_id_v1 ON product_links_v1(id);
          CREATE TABLE product_state_v1(singleton INTEGER PRIMARY KEY CHECK(singleton=1),cursor TEXT NOT NULL,complete INTEGER NOT NULL CHECK(complete IN(0,1)));
          INSERT INTO product_state_v1 VALUES(1,'',0);
          CREATE TABLE product_dirty_v1(id TEXT PRIMARY KEY) WITHOUT ROWID;
          CREATE TRIGGER product_insert_v1 AFTER INSERT ON cves BEGIN INSERT INTO product_dirty_v1 VALUES(new.id) ON CONFLICT(id) DO NOTHING; END;
          CREATE TRIGGER product_update_v1 AFTER UPDATE ON cves BEGIN INSERT INTO product_dirty_v1 VALUES(old.id) ON CONFLICT(id) DO NOTHING; INSERT INTO product_dirty_v1 VALUES(new.id) ON CONFLICT(id) DO NOTHING; END;
          CREATE TRIGGER product_delete_v1 AFTER DELETE ON cves BEGIN INSERT INTO product_dirty_v1 VALUES(old.id) ON CONFLICT(id) DO NOTHING; END;
        )SQL");
        exec(raw,"COMMIT;");
        const auto query=std::string("SELECT json_extract(m.value,'$.criteria')")+match_source;
        auto matches=prep(raw,query.c_str());
        auto record=prep(raw,"SELECT status,record_json FROM cves WHERE id=?");
        auto erase=prep(raw,"DELETE FROM product_links_v1 WHERE id=?");
        auto insert=prep(raw,"INSERT OR IGNORE INTO product_links_v1 VALUES(?,?)");
        auto clean=prep(raw,"DELETE FROM product_dirty_v1 WHERE id=?");
        unsigned committed_batches=0;
        while(!stop||!stop->load()) {
            budget.deadline=Clock::now()+std::chrono::seconds(15);
            exec(raw,"BEGIN IMMEDIATE;");
            auto state=prep(raw,"SELECT cursor,complete FROM product_state_v1 WHERE singleton=1");
            require(sqlite3_step(state.get())==SQLITE_ROW,"Missing product-index state");
            const auto cursor=text(state.get(),0); const bool complete=sqlite3_column_int(state.get(),1)==1; state.reset();
            auto batch=prep(raw,complete?"SELECT id FROM product_dirty_v1 ORDER BY id LIMIT 256":"SELECT id FROM cves WHERE id>? ORDER BY id LIMIT 256");
            if(!complete) bind_text(batch.get(),1,cursor);
            std::vector<std::string> ids; int step;
            while((step=sqlite3_step(batch.get()))==SQLITE_ROW) ids.push_back(text(batch.get(),0));
            sql(step==SQLITE_DONE,raw); batch.reset();
            if(ids.empty()) {
                if(complete){exec(raw,"COMMIT;"); result.ready=true; return result;}
                exec(raw,"UPDATE product_state_v1 SET complete=1 WHERE singleton=1; COMMIT;"); continue;
            }
            for(const auto& id:ids) {
                if(stop&&stop->load()){result.cancelled=true; return result;}
                bind_text(erase.get(),1,id); done(erase.get());
                bind_text(record.get(),1,id); const int rr=sqlite3_step(record.get());
                if(rr==SQLITE_ROW&&text(record.get(),0)!="Rejected") {
                    const auto json=text(record.get(),1); require(json.size()<=2*1024*1024,"Oversized CVE record in local catalog");
                    bind_text(matches.get(),1,json); int mr;
                    while((mr=sqlite3_step(matches.get()))==SQLITE_ROW) {
                        const auto value=text(matches.get(),0); const auto prefix=product_prefix(value);
                        if(prefix){bind_text(insert.get(),1,*prefix); bind_text(insert.get(),2,id); done(insert.get());}
                    }
                    sql(mr==SQLITE_DONE,raw); sqlite3_reset(matches.get()); sqlite3_clear_bindings(matches.get());
                } else sql(rr==SQLITE_ROW||rr==SQLITE_DONE,raw);
                sqlite3_reset(record.get()); sqlite3_clear_bindings(record.get());
                bind_text(clean.get(),1,id); done(clean.get());
            }
            if(!complete){auto advance=prep(raw,"UPDATE product_state_v1 SET cursor=? WHERE singleton=1"); bind_text(advance.get(),1,ids.back()); done(advance.get());}
            exec(raw,"COMMIT;"); result.processed+=ids.size(); if(progress) progress->store(result.processed);
            if(max_batches&&++committed_batches>=max_batches) return result;
        }
        result.cancelled=true;
    } catch(const std::exception& e){if(stop&&stop->load())result.cancelled=true; else result.error=e.what();}
    return result;
}
Assessment assess(const std::string& path,const identity::Product& product,std::int64_t after,const std::atomic_bool* stop,ResearchMode mode) {
    Assessment result; result.next=after; result.product_only=mode==ResearchMode::product_only;
    try {
        // Product-only validation uses a literal placeholder, never the supplied version.
        // Construct it directly to avoid GCC 12's optimized string assignment -Wrestrict diagnostic.
        const auto validated=result.product_only
            ? identity::Product{product.vendor,product.name,"1",product.part}
            : product;
        require(identity::valid_product(validated)&&after>=0,"Choose a CPE part and enter a literal lowercase vendor/product; version-specific mode requires an exact version");
        require(!path.empty()&&path.find('\0')==std::string::npos,"CVE database unavailable");
        Budget budget{Clock::now()+std::chrono::seconds(15),stop};
        sqlite3* raw=nullptr; const auto rc=sqlite3_open_v2(path.c_str(),&raw,SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,nullptr);
        Db db(raw,sqlite3_close); require(raw!=nullptr,"Cannot open CVE catalog"); sql(rc==SQLITE_OK,raw);
        configure(raw,budget);
        exec(raw,"BEGIN;"); // readiness and all records belong to the same SQLite read snapshot
        result.indexed=index_ready(raw);
        const auto prefix=std::string("cpe:2.3:")+product.part+':'+product.vendor+':'+product.name+':';
        auto rows=prep(raw,result.indexed?"SELECT c.rowid FROM product_links_v1 l CROSS JOIN cves c ON c.id=l.id WHERE l.prefix=?2 AND c.rowid>?1 ORDER BY c.rowid":"SELECT rowid,id,status,score,record_json FROM cves WHERE rowid>?1 ORDER BY rowid");
        sql(sqlite3_bind_int64(rows.get(),1,after)==SQLITE_OK,raw);
        if(result.indexed) bind_text(rows.get(),2,prefix);
        auto fetch=prep(raw,"SELECT id,status,score,record_json FROM cves WHERE rowid=?");
        const auto criteria_sql=std::string(R"SQL(SELECT json_extract(m.value,'$.criteria'),json_extract(m.value,'$.versionStartIncluding'),json_extract(m.value,'$.versionStartExcluding'),json_extract(m.value,'$.versionEndIncluding'),json_extract(m.value,'$.versionEndExcluding'),
          (json_type(cfg.value,'$.nodes')='array' AND (json_extract(cfg.value,'$.operator')='OR' OR (json_type(cfg.value,'$.operator') IS NULL AND json_array_length(cfg.value,'$.nodes')=1)) AND COALESCE(json_type(cfg.value,'$.negate'),'false')='false'
           AND json_extract(node.value,'$.operator')='OR' AND COALESCE(json_type(node.value,'$.negate'),'false')='false' AND json_type(node.value,'$.children') IS NULL AND json_type(cfg.value,'$.children') IS NULL AND json_type(node.value,'$.cpeMatch')='array'),
          json_extract(m.value,'$.matchCriteriaId'), substr(cfg.value,1,4096),
          length(cfg.value),
          (COALESCE(json_type(m.value,'$.versionStartIncluding'),'text')='text' AND COALESCE(json_type(m.value,'$.versionStartExcluding'),'text')='text' AND COALESCE(json_type(m.value,'$.versionEndIncluding'),'text')='text' AND COALESCE(json_type(m.value,'$.versionEndExcluding'),'text')='text')
          )SQL")+match_source;
        auto criteria=prep(raw,criteria_sql.c_str());
        int r=SQLITE_DONE;
        while(result.examined<100000&&result.rows.size()<100&&Clock::now()<budget.deadline&&(!stop||!stop->load())) {
            r=sqlite3_step(rows.get()); if(r==SQLITE_DONE) return result;
            if(r==SQLITE_INTERRUPT) {result.more=true; return result;}
            sql(r==SQLITE_ROW,raw);
            const auto rid=sqlite3_column_int64(rows.get(),0);
            auto* source=rows.get(); int offset=1;
            if(result.indexed) {
                sql(sqlite3_bind_int64(fetch.get(),1,rid)==SQLITE_OK,raw);
                const auto fr=sqlite3_step(fetch.get()); if(fr==SQLITE_INTERRUPT){result.more=true; return result;} sql(fr==SQLITE_ROW,raw);
                source=fetch.get(); offset=0;
            }
            const auto id=text(source,offset), status=text(source,offset+1), score=text(source,offset+2), record=text(source,offset+3);
            if(result.indexed){sqlite3_reset(fetch.get()); sqlite3_clear_bindings(fetch.get());}
            require(record.size()<=2*1024*1024,"Oversized CVE record in local catalog");
            if(status!="Rejected"&&record.find(prefix)!=std::string::npos) {
                sql(sqlite3_bind_text(criteria.get(),1,record.data(),static_cast<int>(record.size()),SQLITE_TRANSIENT)==SQLITE_OK,raw);
                std::optional<Candidate> best; int c; std::string details; unsigned relevant=0;
                constexpr std::size_t detail_limit=16384;
                while((c=sqlite3_step(criteria.get()))==SQLITE_ROW) {
                    const auto value=text(criteria.get(),0); if(!value.starts_with(prefix)||value.size()>1024) continue;
                    const auto parts=cpe_components(value);
                    const auto m=result.product_only||parts.empty()?Match::uncertain:version(parts,criteria.get(),product);
                    if(m==Match::no) continue;
                    const bool positive=!result.product_only&&m==Match::yes&&sqlite3_column_int(criteria.get(),5)==1;
                    if(!best||(positive&&!best->version_match)) best=Candidate{id,score,value,positive,{}};
                    ++relevant;
                    if(relevant<=32&&details.size()<detail_limit) {
                        auto add=[&](std::string_view label,std::string value_text){
                            if(details.size()>=detail_limit) return;
                            if(value_text.size()>4096) value_text.resize(4096);
                            details.append(label); details+=value_text; details+='\n';
                            if(details.size()>detail_limit) details.resize(detail_limit);
                        };
                        add("Criterion: ",value);
                        add("NVD matchCriteriaId: ",sqlite3_column_type(criteria.get(),6)==SQLITE_TEXT?text(criteria.get(),6):"not supplied");
                        constexpr const char* labels[]={"Start including: ","Start excluding: ","End including: ","End excluding: "};
                        for(int i=1;i<=4;++i) if(sqlite3_column_type(criteria.get(),i)!=SQLITE_NULL) add(labels[i-1],text(criteria.get(),i));
                        add("Evaluation: ",result.product_only?"Product association only; version not evaluated":positive?"Potential upstream version match; not verified installed software":"Manual review — version or configuration conditions unresolved");
                        add("Source configuration (excerpt, includes sibling conditions): ",text(criteria.get(),7));
                        if(sqlite3_column_int64(criteria.get(),8)>4096) add("", "[Configuration excerpt truncated; open original CVE for full source.]");
                        add("","");
                    }
                }
                if(best) {
                    best->details=std::move(details);
                    if(relevant>32||best->details.size()>=detail_limit) best->details+="\nAdditional criteria/context omitted by display limit; open original CVE for full source.\n";
                }
                if(c==SQLITE_INTERRUPT) {result.more=true; return result;}
                sql(c==SQLITE_DONE||c==SQLITE_ROW,raw); sqlite3_reset(criteria.get()); sqlite3_clear_bindings(criteria.get());
                if(best) result.rows.push_back(std::move(*best));
            }
            result.next=rid; ++result.examined;
        }
        result.more=true;
    } catch(const std::exception& e) {result.error=e.what(); result.more=true;}
    return result;
}
}
