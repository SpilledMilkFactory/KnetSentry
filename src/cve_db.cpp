// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "cve_db.hpp"
#include "cpe_db.hpp"
#include "cpe_match.hpp"
#include <sstream>
#include <sqlite3.h>
#include <algorithm>
#include <chrono>
#include <memory>
#include <string_view>
#include <stdexcept>
namespace ks::cve {
namespace {
using Db = std::unique_ptr<sqlite3, decltype(&sqlite3_close)>;
using Stmt = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;
using Clock = std::chrono::steady_clock;
void check(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
void sqlcheck(bool ok, sqlite3* db) { if (!ok) throw std::runtime_error(sqlite3_errmsg(db)); }
void exec(sqlite3* db, const char* sql) { sqlcheck(sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK, db); }
Stmt prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* raw = nullptr;
    const int rc = sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
    Stmt stmt(raw, sqlite3_finalize); sqlcheck(rc == SQLITE_OK, db); return stmt;
}
void bind(sqlite3_stmt* s, int i, const std::string& value) {
    sqlcheck(sqlite3_bind_text(s, i, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT) == SQLITE_OK, sqlite3_db_handle(s));
}
std::string text(sqlite3_stmt* s, int i) {
    const auto* p = sqlite3_column_text(s, i);
    return p ? std::string(reinterpret_cast<const char*>(p), static_cast<std::size_t>(sqlite3_column_bytes(s, i))) : std::string{};
}
bool digits(std::string_view value) {
    return !value.empty() && std::all_of(value.begin(),value.end(),[](char c){return c>='0'&&c<='9';});
}
bool id_ok(const std::string& id) {
    return id.size()>=13 && id.size()<=28 && id.starts_with("CVE-") && id[8]=='-' &&
        digits(std::string_view(id).substr(4,4)) && digits(std::string_view(id).substr(9));
}
std::string date(std::string value) {
    // NVD dates are UTC. Normalize optional fractional seconds and trailing Z for lexical comparison.
    if (!value.empty() && value.back() == 'Z') value.pop_back();
    const std::string_view v(value);
    check(v.size()>=19 && v.size()<=26 && v[4]=='-' && v[7]=='-' && v[10]=='T' && v[13]==':' && v[16]==':' &&
          digits(v.substr(0,4)) && digits(v.substr(5,2)) && digits(v.substr(8,2)) && digits(v.substr(11,2)) &&
          digits(v.substr(14,2)) && digits(v.substr(17,2)) && (v.size()==19 || (v[19]=='.' && digits(v.substr(20)))), "Invalid NVD timestamp");
    const int year = std::stoi(value.substr(0,4)), month = std::stoi(value.substr(5,2)), day = std::stoi(value.substr(8,2));
    check(std::chrono::year_month_day(std::chrono::year(year), std::chrono::month(static_cast<unsigned>(month)), std::chrono::day(static_cast<unsigned>(day))).ok() &&
          std::stoi(value.substr(11,2)) < 24 && std::stoi(value.substr(14,2)) < 60 && std::stoi(value.substr(17,2)) < 60, "Invalid NVD calendar date");
    if (value.size() == 19) value += '.';
    value.resize(26, '0'); return value;
}
Db open(const std::string& path, int flags, Clock::time_point& deadline) {
    check(!path.empty() && path.find('\0') == std::string::npos, "CVE database path unavailable");
    sqlite3* raw = nullptr;
    const auto rc = sqlite3_open_v2(path.c_str(), &raw, flags | SQLITE_OPEN_NOFOLLOW, nullptr);
    Db db(raw, sqlite3_close); check(raw != nullptr, "Cannot open CVE database"); sqlcheck(rc == SQLITE_OK, raw);
    sqlite3_busy_timeout(raw, 200);
    sqlite3_limit(raw, SQLITE_LIMIT_LENGTH, 32 * 1024 * 1024);
    sqlite3_progress_handler(raw, 1000, [](void* p) { return Clock::now() >= *static_cast<Clock::time_point*>(p) ? 1 : 0; }, &deadline);
    exec(raw, "PRAGMA trusted_schema=OFF; PRAGMA cache_size=-2048; PRAGMA temp_store=MEMORY;");
    return db;
}
void field(const std::string& value, std::size_t max, bool required = true) {
    check((!required || !value.empty()) && value.size() <= max && value.find('\0') == std::string::npos, "Invalid or oversized CVE field");
}
}
SyncCheckpoint sync_checkpoint(const std::string& path, bool dictionary) {
    SyncCheckpoint result;
    try {
        auto deadline=Clock::now()+std::chrono::seconds(5);
        auto db=open(path,SQLITE_OPEN_READONLY,deadline); auto* d=db.get();
        auto catalog=prepare(d,dictionary?"SELECT EXISTS(SELECT 1 FROM cpes)":"SELECT EXISTS(SELECT 1 FROM cves)");
        check(sqlite3_step(catalog.get())==SQLITE_ROW && sqlite3_column_int(catalog.get(),0)==1,"Populate the local catalog before synchronizing");
        auto exists=prepare(d,"SELECT 1 FROM sqlite_schema WHERE type='table' AND name='nvd_sync_v1'");
        const auto rc=sqlite3_step(exists.get());
        if(rc==SQLITE_DONE) return result;
        sqlcheck(rc==SQLITE_ROW,d);
        auto row=prepare(d,"SELECT utc FROM nvd_sync_v1 WHERE singleton=1");
        const auto state=sqlite3_step(row.get());
        if(state==SQLITE_ROW) result.utc=date(text(row.get(),0));
        else sqlcheck(state==SQLITE_DONE,d);
    } catch(const std::exception& e) {result.error=e.what();}
    return result;
}
std::string save_sync_checkpoint(const std::string& path, bool dictionary,const std::string& utc) {
    try {
        const auto value=date(utc);
        auto deadline=Clock::now()+std::chrono::seconds(5);
        auto db=open(path,SQLITE_OPEN_READWRITE,deadline); auto* d=db.get();
        auto catalog=prepare(d,dictionary?"SELECT EXISTS(SELECT 1 FROM cpes)":"SELECT EXISTS(SELECT 1 FROM cves)");
        check(sqlite3_step(catalog.get())==SQLITE_ROW && sqlite3_column_int(catalog.get(),0)==1,"Local catalog missing or empty");
        catalog.reset();
        exec(d,"BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS nvd_sync_v1(singleton INTEGER PRIMARY KEY CHECK(singleton=1),utc TEXT NOT NULL);");
        auto put=prepare(d,"INSERT INTO nvd_sync_v1 VALUES(1,?) ON CONFLICT(singleton) DO UPDATE SET utc=excluded.utc WHERE excluded.utc>nvd_sync_v1.utc");
        bind(put.get(),1,value); sqlcheck(sqlite3_step(put.get())==SQLITE_DONE,d); put.reset(); exec(d,"COMMIT");
    } catch(const std::exception& e) {return e.what();}
    return {};
}
Import import_page(const std::string& path, const std::string& json, std::int64_t expected_start, int expected_limit) {
    Import result;
    try {
        check(!json.empty() && json.size() <= max_page_bytes, "NVD JSON page must be 1 byte to 16 MiB");
        auto deadline = Clock::now() + std::chrono::seconds(30);
        auto db = open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, deadline);
        auto* d = db.get();
        auto meta = prepare(d, "SELECT json_extract(?1,'$.format'),json_extract(?1,'$.version'),json_type(?1,'$.vulnerabilities'),json_array_length(?1,'$.vulnerabilities'),json_extract(?1,'$.startIndex'),json_extract(?1,'$.totalResults'),json_extract(?1,'$.resultsPerPage')");
        bind(meta.get(),1,json); sqlcheck(sqlite3_step(meta.get()) == SQLITE_ROW,d);
        check(text(meta.get(),0)=="NVD_CVE" && text(meta.get(),1)=="2.0" && text(meta.get(),2)=="array", "Expected NVD CVE API 2.0 JSON page");
        for (int i=3;i<=6;++i) check(sqlite3_column_type(meta.get(),i)==SQLITE_INTEGER,"Invalid NVD pagination");
        const auto n=sqlite3_column_int64(meta.get(),3), start=sqlite3_column_int64(meta.get(),4), total=sqlite3_column_int64(meta.get(),5), declared=sqlite3_column_int64(meta.get(),6);
        check(n>=0 && n<=2000 && start>=0 && total>=0 && start<=total && n<=total-start && declared==n,"Invalid or oversized NVD page range");
        check(expected_limit>0 && expected_limit<=2000 && n<=expected_limit && (expected_start<0 || start==expected_start) && (n>0 || start==total), "Unexpected NVD page offset, size or progress");
        meta.reset();
        exec(d,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS cves(id TEXT PRIMARY KEY,published TEXT NOT NULL,modified TEXT NOT NULL,status TEXT NOT NULL,description TEXT NOT NULL,score TEXT NOT NULL,record_json TEXT NOT NULL);");
        auto rows=prepare(d,R"SQL(SELECT json_type(vuln.value,'$.cve'),json_extract(vuln.value,'$.cve.id'),json_extract(vuln.value,'$.cve.published'),json_extract(vuln.value,'$.cve.lastModified'),json_extract(vuln.value,'$.cve.vulnStatus'),
            COALESCE((SELECT json_extract(e.value,'$.value') FROM json_each(vuln.value,'$.cve.descriptions') e WHERE json_extract(e.value,'$.lang')='en' LIMIT 1),''),json_extract(vuln.value,'$.cve') FROM json_each(?,'$.vulnerabilities') vuln)SQL");
        bind(rows.get(),1,json);
        auto put=prepare(d,"INSERT INTO cves VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET published=excluded.published,modified=excluded.modified,status=excluded.status,description=excluded.description,score=excluded.score,record_json=excluded.record_json WHERE excluded.modified>cves.modified");
        auto metric=prepare(d,R"SQL(SELECT json_extract(m.value,'$.cvssData.version'),json_extract(m.value,'$.cvssData.baseScore'),json_extract(m.value,'$.source') FROM json_each(?,'$.metrics') v JOIN json_each(v.value) m WHERE v.key IN ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2') AND json_type(m.value,'$.cvssData.baseScore') IN ('integer','real') AND json_extract(m.value,'$.cvssData.baseScore') BETWEEN 0 AND 10 ORDER BY CASE v.key WHEN 'cvssMetricV40' THEN 0 WHEN 'cvssMetricV31' THEN 1 WHEN 'cvssMetricV30' THEN 2 ELSE 3 END, CASE json_extract(m.value,'$.type') WHEN 'Primary' THEN 0 ELSE 1 END, json_extract(m.value,'$.source') LIMIT 1)SQL");
        int rc; int changed=0, received=0;
        while ((rc=sqlite3_step(rows.get()))==SQLITE_ROW) {
            check(text(rows.get(),0)=="object", "Invalid CVE object");
            for (int i=1;i<=6;++i) check(sqlite3_column_type(rows.get(),i)==SQLITE_TEXT,"Invalid CVE field type");
            auto id=text(rows.get(),1), pub=date(text(rows.get(),2)), mod=date(text(rows.get(),3)), status=text(rows.get(),4), desc=text(rows.get(),5), record=text(rows.get(),6);
            check(id_ok(id) && mod>=pub,"Invalid CVE ID or date order"); field(status,128); field(desc,65536,false); field(record,2*1024*1024);
            std::string score;
            if (status!="Rejected") {
                bind(metric.get(),1,record); const int mr=sqlite3_step(metric.get());
                if (mr==SQLITE_ROW) {
                    const auto version=text(metric.get(),0), value=text(metric.get(),1), source=text(metric.get(),2);
                    field(source,512,false); field(version,16); field(value,32);
                    score="CVSS "+version+" / "+value+" / "+(source.empty()?"source unspecified":source);
                } else sqlcheck(mr==SQLITE_DONE,d);
                sqlite3_reset(metric.get()); sqlite3_clear_bindings(metric.get());
            }
            bind(put.get(),1,id); bind(put.get(),2,pub); bind(put.get(),3,mod); bind(put.get(),4,status); bind(put.get(),5,desc); bind(put.get(),6,score); bind(put.get(),7,record);
            sqlcheck(sqlite3_step(put.get())==SQLITE_DONE,d); changed+=sqlite3_changes(d); ++received;
            sqlite3_reset(put.get()); sqlite3_clear_bindings(put.get());
        }
        sqlcheck(rc==SQLITE_DONE,d); check(received==n,"Incomplete CVE page");
        rows.reset(); put.reset(); metric.reset(); exec(d,"COMMIT;");
        result.received=received; result.changed=changed; result.next=start+n; result.total=total;
    } catch(const std::exception& e) { result.error=e.what(); }
    return result;
}
Search search(const std::string& path,const std::string& term,const std::string& after) {
    Search result;
    try {
        field(term,256,false); check(after.empty()||id_ok(after),"Invalid CVE page cursor");
        auto deadline=Clock::now()+std::chrono::seconds(20); auto db=open(path,SQLITE_OPEN_READONLY,deadline); auto* d=db.get();
        auto count=prepare(d,"SELECT count(*) FROM cves"); sqlcheck(sqlite3_step(count.get())==SQLITE_ROW,d); result.count=sqlite3_column_int64(count.get(),0); count.reset();
        auto exact=term;
        for (auto& c:exact) if(c>='a'&&c<='z') c=static_cast<char>(c-'a'+'A');
        const bool id_search=id_ok(exact);
        auto s=prepare(d,id_search ? "SELECT id,published,modified,status,substr(COALESCE(NULLIF(description,''),(SELECT json_extract(e.value,'$.value') FROM json_each(cves.record_json,'$.descriptions') e WHERE json_extract(e.value,'$.lang')='en' AND json_type(e.value,'$.value')='text' LIMIT 1),''),1,512),score FROM cves WHERE id>?1 AND id=?2 ORDER BY id LIMIT 101" : "SELECT id,published,modified,status,substr(COALESCE(NULLIF(description,''),(SELECT json_extract(e.value,'$.value') FROM json_each(cves.record_json,'$.descriptions') e WHERE json_extract(e.value,'$.lang')='en' AND json_type(e.value,'$.value')='text' LIMIT 1),''),1,512),score FROM cves WHERE id>?1 AND (?2='' OR instr(lower(id),lower(?2))>0 OR instr(lower(description),lower(?2))>0 OR instr(lower(record_json),lower(?2))>0) ORDER BY id LIMIT 101");
        bind(s.get(),1,after); bind(s.get(),2,id_search?exact:term); int rc;
        while((rc=sqlite3_step(s.get()))==SQLITE_ROW) {
            if(result.rows.size()==static_cast<std::size_t>(page_size)) { result.more=true; break; }
            result.rows.push_back({text(s.get(),0),text(s.get(),1),text(s.get(),2),text(s.get(),3),text(s.get(),4),text(s.get(),5)});
        }
        sqlcheck(rc==SQLITE_ROW||rc==SQLITE_DONE,d);
    } catch(const std::exception& e) { result.error=e.what(); result.rows.clear(); result.more=false; }
    return result;
}
std::string detail(const std::string& path,const std::string& id,std::string& error) {
    error.clear();
    try {
        check(id_ok(id),"Invalid CVE ID"); auto deadline=Clock::now()+std::chrono::seconds(5); auto db=open(path,SQLITE_OPEN_READONLY,deadline);
        auto s=prepare(db.get(),"SELECT record_json FROM cves WHERE id=?"); bind(s.get(),1,id);
        check(sqlite3_step(s.get())==SQLITE_ROW,"CVE record unavailable"); auto value=text(s.get(),0); field(value,2*1024*1024); return value;
    } catch(const std::exception& e) { error=e.what(); return {}; }
}
Remediation remediation(const std::string& path,const std::string& id) {
    Remediation result;
    try {
        check(id_ok(id),"Invalid CVE ID");
        auto deadline=Clock::now()+std::chrono::seconds(5); auto db=open(path,SQLITE_OPEN_READONLY,deadline); auto* d=db.get();
        auto row=prepare(d,"SELECT status,modified,score,record_json FROM cves WHERE id=?"); bind(row.get(),1,id);
        check(sqlite3_step(row.get())==SQLITE_ROW,"CVE record unavailable");
        const auto status=text(row.get(),0), modified=text(row.get(),1), score=text(row.get(),2), record=text(row.get(),3);
        field(record,2*1024*1024); row.reset();
        auto safe=[](std::string value,std::size_t limit) {
            if(value.size()>limit){value.resize(limit);value+=" [truncated]";}
            for(char& c:value) if(static_cast<unsigned char>(c)<32||c==127)c=' ';
            return value;
        };
        auto meta=prepare(d,R"SQL(SELECT json_extract(?1,'$.id'),json_type(?1,'$.references'),
            COALESCE((SELECT json_extract(e.value,'$.value') FROM json_each(?1,'$.descriptions') e WHERE e.type='object' AND json_extract(e.value,'$.lang')='en' LIMIT 1),''),
            json_extract(?1,'$.cisaExploitAdd'),json_extract(?1,'$.cisaActionDue'),json_extract(?1,'$.cisaRequiredAction'),json_extract(?1,'$.configurations'))SQL");
        bind(meta.get(),1,record); sqlcheck(sqlite3_step(meta.get())==SQLITE_ROW,d);
        check(text(meta.get(),0)==id,"Source CVE ID mismatch");
        std::ostringstream out;
        out<<id<<" | Local NVD record | Status: "<<safe(status,128)<<" | Modified UTC: "<<safe(modified,64)<<"\n";
        if(status=="Rejected") {out<<"Rejected record: do not use this CVE as a remediation basis. Consult the current authoritative record.";result.text=out.str();return result;}
        out<<"Source CVSS: "<<safe(score,512)<<" (severity, not device risk)\n\nSOURCE DESCRIPTION (retained, not independently verified)\n"<<safe(text(meta.get(),2),8192)<<"\n";
        const auto added=text(meta.get(),3), due=text(meta.get(),4), action=text(meta.get(),5), config=text(meta.get(),6);
        if(!added.empty()||!action.empty())out<<"\nCISA KEV information retained by NVD (verify current status and your obligations):\nDate added: "<<safe(added,64)<<" | Source due date: "<<safe(due,64)<<"\nSource required action: "<<safe(action,2048)<<"\n";
        else out<<"\nNo KEV action information in this retained record; absence is not evidence of non-exploitation.\n";
        meta.reset();
        auto refs=prepare(d,R"SQL(SELECT json_extract(r.value,'$.url'),json_extract(r.value,'$.source'),
            COALESCE((SELECT group_concat(t.value, ', ') FROM json_each(r.value,'$.tags') t WHERE t.type='text'),''),
            EXISTS(SELECT 1 FROM json_each(r.value,'$.tags') t WHERE t.type='text' AND t.value IN ('Vendor Advisory','Patch','Mitigation'))
            FROM json_each(?,'$.references') r WHERE r.type='object' AND json_type(r.value,'$.url')='text' ORDER BY 4 DESC, r.key LIMIT 65)SQL");
        bind(refs.get(),1,record); int rc,seen=0,shown=0; bool tagged=false;
        out<<"\nREFERENCES (source tags, not verified links; copy manually only after verifying the destination)\n";
        while((rc=sqlite3_step(refs.get()))==SQLITE_ROW){
            if(++seen>64) {out<<"[Additional references omitted; consult the original record.]\n";break;}
            const auto url=text(refs.get(),0);
            if(url.size()>2048||!(url.starts_with("https://")||url.starts_with("http://"))||std::any_of(url.begin(),url.end(),[](unsigned char c){return c<=32||c>=127;}))continue;
            const auto host_end=url.find('/',url.find("://")+3); const auto authority=url.substr(url.find("://")+3,host_end==std::string::npos?std::string::npos:host_end-url.find("://")-3);
            if(authority.empty()||authority.find_first_of("@\\?#")!=std::string::npos)continue;
            ++shown; tagged=tagged||sqlite3_column_int(refs.get(),3)!=0;
            out<<"- "<<safe(text(refs.get(),2),512)<<" | Source: "<<safe(text(refs.get(),1),256)<<"\n  "<<url<<"\n";
        }
        sqlcheck(rc==SQLITE_DONE||rc==SQLITE_ROW,d);
        if(!shown)out<<"No usable HTTP(S) reference in the examined entries.\n";
        out<<"\nDEFENSIVE NEXT STEPS (KnetSentry guidance, not a vendor instruction)\n"
            <<"1. Independently establish the exact installed product, version, patch/backport state and relevant configuration. Product associations and historical banners are not proof.\n";
        if(tagged)out<<"2. Consult the retained Vendor Advisory / Patch / Mitigation tagged references above; verify the publisher, applicable model and vendor-confirmed fixed release or workaround. A tag alone does not establish a fix.\n";
        else out<<"2. No Vendor Advisory / Patch / Mitigation tagged reference was displayed. Consult the product vendor or support channel; do not infer that no fix exists.\n";
        out<<"3. If applicability is confirmed, plan an authorized supported update or vendor-approved mitigation; back up configuration, assess availability impact and verify the result. Until then, review unnecessary exposure and restrict access only where appropriate.\n"
            <<"4. Record the verified installed version and vendor evidence and reassess. No automatic patch, command, URL fetch or configuration change is performed.\n"
            <<"\nSOURCE AFFECTED CONFIGURATIONS (bounded excerpt; not fixed releases)\n"<<safe(config,16384)<<"\nConsult the original CVE for complete conditions.\n";
        result.text=out.str();
    } catch(const std::exception& e){result.error=e.what();result.text.clear();}
    return result;
}

}

namespace ks::cpe {
namespace {
using namespace ks::cve;
bool uuid_ok(std::string_view s) {
    if(s.size()!=36) return false;
    for(std::size_t i=0;i<s.size();++i) {
        const char c=s[i];
        if(i==8||i==13||i==18||i==23) {if(c!='-') return false;}
        else if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return false;
    }
    return true;
}
std::vector<std::string_view> components(std::string_view name) {
    if(name.size()>2048||!name.starts_with("cpe:2.3:")) return {};
    std::vector<std::string_view> parts;
    std::size_t start=0;
    for(std::size_t i=0;i<name.size();++i) {
        const auto c=static_cast<unsigned char>(name[i]);
        if(c<=32||c==127) return {};
        if(c=='\\') {
            if(++i==name.size()||static_cast<unsigned char>(name[i])<=32||static_cast<unsigned char>(name[i])==127) return {};
        } else if(c==':') {parts.push_back(name.substr(start,i-start)); start=i+1;}
    }
    parts.push_back(name.substr(start));
    if(parts.size()!=13||(parts[2]!="a"&&parts[2]!="o"&&parts[2]!="h")||std::any_of(parts.begin(),parts.end(),[](auto p){return p.empty();})) return {};
    return parts;
}
}
std::optional<identity::Product> selection(std::string_view name) {
    const auto parts=components(name); if(parts.empty()) return {};
    identity::Product p{std::string(parts[3]),std::string(parts[4]),"1",std::string(parts[2])};
    if(!identity::valid_product(p)) return {};
    p.version.clear(); return p;
}
cve::Import import_page(const std::string& path,const std::string& json,std::int64_t expected_start,int expected_limit) {
    cve::Import result;
    try {
        check(!json.empty()&&json.size()<=max_page_bytes,"NVD JSON page must be 1 byte to 16 MiB");
        auto deadline=Clock::now()+std::chrono::seconds(30); auto db=open(path,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE,deadline); auto* d=db.get();
        auto meta=prepare(d,"SELECT json_extract(?1,'$.format'),json_extract(?1,'$.version'),json_type(?1,'$.products'),json_array_length(?1,'$.products'),json_extract(?1,'$.startIndex'),json_extract(?1,'$.totalResults'),json_extract(?1,'$.resultsPerPage')");
        bind(meta.get(),1,json); sqlcheck(sqlite3_step(meta.get())==SQLITE_ROW,d);
        check(text(meta.get(),0)=="NVD_CPE"&&text(meta.get(),1)=="2.0"&&text(meta.get(),2)=="array","Expected NVD CPE API 2.0 JSON page");
        for(int i=3;i<=6;++i) check(sqlite3_column_type(meta.get(),i)==SQLITE_INTEGER,"Invalid NVD CPE pagination");
        const auto n=sqlite3_column_int64(meta.get(),3),start=sqlite3_column_int64(meta.get(),4),total=sqlite3_column_int64(meta.get(),5),declared=sqlite3_column_int64(meta.get(),6);
        check(n>=0&&n<=2000&&start>=0&&total>=start&&n<=total-start&&declared==n&&expected_limit>0&&expected_limit<=2000&&n<=expected_limit&&(expected_start<0||start==expected_start)&&(n>0||start==total),"Unexpected NVD CPE page offset, size or progress");
        meta.reset();
        exec(d,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS cpes(id TEXT PRIMARY KEY,created TEXT NOT NULL,modified TEXT NOT NULL,deprecated INTEGER NOT NULL CHECK(deprecated IN (0,1)),name TEXT NOT NULL,title TEXT NOT NULL,record_json TEXT NOT NULL);");
        auto rows=prepare(d,R"SQL(SELECT json_type(p.value,'$.cpe'),json_extract(p.value,'$.cpe.cpeNameId'),json_extract(p.value,'$.cpe.created'),json_extract(p.value,'$.cpe.lastModified'),json_type(p.value,'$.cpe.deprecated'),json_extract(p.value,'$.cpe.cpeName'),COALESCE((SELECT json_extract(t.value,'$.title') FROM json_each(p.value,'$.cpe.titles') t WHERE json_type(t.value,'$.title')='text' AND lower(json_extract(t.value,'$.lang')) IN ('en','en-us','en-gb') ORDER BY CASE lower(json_extract(t.value,'$.lang')) WHEN 'en' THEN 0 ELSE 1 END LIMIT 1),(SELECT json_extract(t.value,'$.title') FROM json_each(p.value,'$.cpe.titles') t WHERE json_type(t.value,'$.title')='text' LIMIT 1),''),json_extract(p.value,'$.cpe') FROM json_each(?,'$.products') p)SQL");
        bind(rows.get(),1,json);
        auto put=prepare(d,"INSERT INTO cpes VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET created=excluded.created,modified=excluded.modified,deprecated=excluded.deprecated,name=excluded.name,title=excluded.title,record_json=excluded.record_json WHERE excluded.modified>cpes.modified");
        int rc,received=0,changed=0;
        while((rc=sqlite3_step(rows.get()))==SQLITE_ROW) {
            check(text(rows.get(),0)=="object","Invalid CPE object");
            for(int i=1;i<=7;++i) check(sqlite3_column_type(rows.get(),i)==SQLITE_TEXT,"Invalid CPE field type");
            auto id=text(rows.get(),1),created=date(text(rows.get(),2)),modified=date(text(rows.get(),3)),deprecated=text(rows.get(),4),name=text(rows.get(),5),title=text(rows.get(),6),record=text(rows.get(),7);
            for(auto& c:id) if(c>='A'&&c<='F') c=static_cast<char>(c-'A'+'a');
            check(uuid_ok(id)&&modified>=created&&(deprecated=="true"||deprecated=="false")&&!components(name).empty(),"Invalid CPE ID, name, deprecation or date order");
            field(title,65536,false); field(record,2*1024*1024);
            bind(put.get(),1,id); bind(put.get(),2,created); bind(put.get(),3,modified); sqlcheck(sqlite3_bind_int(put.get(),4,deprecated=="true") == SQLITE_OK,d); bind(put.get(),5,name); bind(put.get(),6,title); bind(put.get(),7,record);
            sqlcheck(sqlite3_step(put.get())==SQLITE_DONE,d); changed+=sqlite3_changes(d); ++received; sqlite3_reset(put.get()); sqlite3_clear_bindings(put.get());
        }
        sqlcheck(rc==SQLITE_DONE,d); check(received==n,"Incomplete CPE page"); rows.reset(); put.reset(); exec(d,"COMMIT;");
        result.received=received; result.changed=changed; result.next=start+n; result.total=total;
    } catch(const std::exception& e) {result.error=e.what();}
    return result;
}
cve::Search search(const std::string& path,const std::string& term,const std::string& after) {
    cve::Search result;
    try {
        field(term,256,false); check(after.empty()||uuid_ok(after),"Invalid CPE page cursor");
        std::istringstream input(term); std::vector<std::string> tokens; std::string token;
        while(input>>token) {check(tokens.size()<12,"Use at most 12 search terms"); tokens.push_back(token);}
        auto deadline=Clock::now()+std::chrono::seconds(20); auto db=open(path,SQLITE_OPEN_READONLY,deadline); auto* d=db.get();
        auto count=prepare(d,"SELECT count(*) FROM cpes"); sqlcheck(sqlite3_step(count.get())==SQLITE_ROW,d); result.count=sqlite3_column_int64(count.get(),0); count.reset();
        std::string query="SELECT id,created,modified,CASE deprecated WHEN 1 THEN 'Deprecated' ELSE 'Active' END,substr(title,1,512),name FROM cpes WHERE id>?";
        for(std::size_t i=0;i<tokens.size();++i) query+=" AND instr(lower(id||' '||name||' '||title),lower(?))>0";
        query+=" ORDER BY id LIMIT 101";
        auto s=prepare(d,query.c_str()); bind(s.get(),1,after);
        for(std::size_t i=0;i<tokens.size();++i) bind(s.get(),static_cast<int>(i+2),tokens[i]);
        int rc; while((rc=sqlite3_step(s.get()))==SQLITE_ROW) {
            if(result.rows.size()==static_cast<std::size_t>(page_size)) {result.more=true; break;}
            result.rows.push_back({text(s.get(),0),text(s.get(),1),text(s.get(),2),text(s.get(),3),text(s.get(),4),text(s.get(),5)});
        }
        sqlcheck(rc==SQLITE_ROW||rc==SQLITE_DONE,d);
    } catch(const std::exception& e) {result.error=e.what(); result.rows.clear(); result.more=false;}
    return result;
}
std::string detail(const std::string& path,const std::string& id,std::string& error) {
    error.clear();
    try {
        check(uuid_ok(id),"Invalid CPE ID"); auto deadline=Clock::now()+std::chrono::seconds(5); auto db=open(path,SQLITE_OPEN_READONLY,deadline);
        auto s=prepare(db.get(),"SELECT record_json FROM cpes WHERE id=?"); bind(s.get(),1,id); check(sqlite3_step(s.get())==SQLITE_ROW,"CPE record unavailable");
        auto value=text(s.get(),0); field(value,2*1024*1024); return value;
    } catch(const std::exception& e) {error=e.what(); return {};}
}
}

namespace ks::cpe_match {
namespace {
using namespace ks::cve;
std::string uuid(std::string id) {
    for(auto& ch:id) if(ch>='A'&&ch<='F') ch=static_cast<char>(ch-'A'+'a');
    check(cpe::uuid_ok(id),"Invalid NVD match or dictionary UUID"); return id;
}
void criterion(const std::string& value) {
    field(value,2048); check(value.starts_with("cpe:2.3:")&&std::all_of(value.begin(),value.end(),[](unsigned char ch){return ch>32&&ch<127;}),"Invalid CPE match string");
    // Abstract match strings may contain wildcard part/vendor/product, unlike dictionary names.
    unsigned separators=0;
    for(std::size_t i=0;i<value.size();++i) {if(value[i]=='\\') {check(++i<value.size(),"Dangling CPE escape");} else if(value[i]==':') ++separators;}
    check(separators==12,"Invalid CPE match component count");
}
}
cve::Import import_page(const std::string& path,const std::string& json,std::int64_t expected_start,int expected_limit) {
    cve::Import result;
    try {
        check(!json.empty()&&json.size()<=max_page_bytes,"NVD JSON page must be 1 byte to 16 MiB");
        auto deadline=Clock::now()+std::chrono::seconds(30); auto db=open(path,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE,deadline); auto* d=db.get();
        auto meta=prepare(d,"SELECT json_extract(?1,'$.format'),json_extract(?1,'$.version'),json_type(?1,'$.matchStrings'),json_array_length(?1,'$.matchStrings'),json_extract(?1,'$.startIndex'),json_extract(?1,'$.totalResults'),json_extract(?1,'$.resultsPerPage')");
        bind(meta.get(),1,json); sqlcheck(sqlite3_step(meta.get())==SQLITE_ROW,d);
        check(text(meta.get(),0)=="NVD_CPEMatchString"&&text(meta.get(),1)=="2.0"&&text(meta.get(),2)=="array","Expected NVD Match Criteria API 2.0 JSON page");
        for(int i=3;i<=6;++i) check(sqlite3_column_type(meta.get(),i)==SQLITE_INTEGER,"Invalid Match Criteria pagination");
        const auto n=sqlite3_column_int64(meta.get(),3),start=sqlite3_column_int64(meta.get(),4),total=sqlite3_column_int64(meta.get(),5),declared=sqlite3_column_int64(meta.get(),6);
        check(expected_limit>0&&expected_limit<=500&&n>=0&&n<=expected_limit&&start>=0&&total>=start&&n<=total-start&&declared==n&&(expected_start<0||start==expected_start)&&(n>0||start==total),"Unexpected Match Criteria page offset, size or progress"); meta.reset();
        exec(d,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS match_criteria(id TEXT PRIMARY KEY,created TEXT NOT NULL,modified TEXT NOT NULL,cpe_modified TEXT NOT NULL,status TEXT NOT NULL,criteria TEXT NOT NULL,record_json TEXT NOT NULL);");
        auto rows=prepare(d,R"SQL(SELECT json_type(p.value,'$.matchString'),json_extract(p.value,'$.matchString.matchCriteriaId'),json_extract(p.value,'$.matchString.created'),json_extract(p.value,'$.matchString.lastModified'),json_extract(p.value,'$.matchString.status'),json_extract(p.value,'$.matchString.criteria'),json_extract(p.value,'$.matchString'),json_extract(p.value,'$.matchString.cpeLastModified'),json_type(p.value,'$.matchString.cpeLastModified'),json_type(p.value,'$.matchString.matches') FROM json_each(?,'$.matchStrings') p)SQL");
        bind(rows.get(),1,json);
        auto put=prepare(d,"INSERT INTO match_criteria VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET created=excluded.created,modified=excluded.modified,cpe_modified=excluded.cpe_modified,status=excluded.status,criteria=excluded.criteria,record_json=excluded.record_json WHERE excluded.modified>=match_criteria.modified AND excluded.cpe_modified>=match_criteria.cpe_modified AND (excluded.modified>match_criteria.modified OR excluded.cpe_modified>match_criteria.cpe_modified)");
        auto links=prepare(d,"SELECT json_type(value),json_type(value,'$.cpeName'),json_type(value,'$.cpeNameId'),json_extract(value,'$.cpeName'),json_extract(value,'$.cpeNameId') FROM json_each(?,'$.matches')");
        auto bounds=prepare(d,"SELECT json_type(?1,'$.versionStartIncluding'),json_type(?1,'$.versionStartExcluding'),json_type(?1,'$.versionEndIncluding'),json_type(?1,'$.versionEndExcluding')");
        int step,received=0,changed=0;
        while((step=sqlite3_step(rows.get()))==SQLITE_ROW) {
            check(text(rows.get(),0)=="object","Invalid Match Criteria object");
            for(int i=1;i<=6;++i) check(sqlite3_column_type(rows.get(),i)==SQLITE_TEXT,"Invalid Match Criteria field type");
            const auto id=uuid(text(rows.get(),1)),created=date(text(rows.get(),2)),modified=date(text(rows.get(),3)),status=text(rows.get(),4),value=text(rows.get(),5),record=text(rows.get(),6);
            const bool has_cpe_date=sqlite3_column_type(rows.get(),8)!=SQLITE_NULL;
            check(!has_cpe_date||text(rows.get(),8)=="text","Invalid CPE relationship timestamp");
            const auto cpe_modified=has_cpe_date?date(text(rows.get(),7)):std::string{};
            check(modified>=created&&(status=="Active"||status=="Inactive"),"Invalid Match Criteria status or dates"); criterion(value); field(record,max_page_bytes);
            check(sqlite3_column_type(rows.get(),9)==SQLITE_NULL||text(rows.get(),9)=="array","Invalid matching dictionary list");
            bind(bounds.get(),1,record); sqlcheck(sqlite3_step(bounds.get())==SQLITE_ROW,d);
            for(int i=0;i<4;++i) check(sqlite3_column_type(bounds.get(),i)==SQLITE_NULL||text(bounds.get(),i)=="text","Invalid Match Criteria version boundary");
            sqlite3_reset(bounds.get()); sqlite3_clear_bindings(bounds.get());
            bind(links.get(),1,record); int lr;
            while((lr=sqlite3_step(links.get()))==SQLITE_ROW) {
                check(text(links.get(),0)=="object"&&text(links.get(),1)=="text"&&text(links.get(),2)=="text","Invalid dictionary association");
                check(!cpe::components(text(links.get(),3)).empty(),"Invalid associated dictionary name"); (void)uuid(text(links.get(),4));
            }
            sqlcheck(lr==SQLITE_DONE,d); sqlite3_reset(links.get()); sqlite3_clear_bindings(links.get());
            bind(put.get(),1,id); bind(put.get(),2,created); bind(put.get(),3,modified); bind(put.get(),4,cpe_modified); bind(put.get(),5,status); bind(put.get(),6,value); bind(put.get(),7,record);
            sqlcheck(sqlite3_step(put.get())==SQLITE_DONE,d); changed+=sqlite3_changes(d); ++received; sqlite3_reset(put.get()); sqlite3_clear_bindings(put.get());
        }
        sqlcheck(step==SQLITE_DONE,d); check(received==n,"Incomplete Match Criteria page"); rows.reset(); put.reset(); exec(d,"COMMIT;");
        result.received=received; result.changed=changed; result.next=start+n; result.total=total;
    } catch(const std::exception& e){result.error=e.what();}
    return result;
}
cve::Search search(const std::string& path,const std::string& term,const std::string& after) {
    cve::Search result;
    try {
        field(term,256,false); check(after.empty()||cpe::uuid_ok(after),"Invalid Match Criteria cursor");
        auto deadline=Clock::now()+std::chrono::seconds(20); auto db=open(path,SQLITE_OPEN_READONLY,deadline); auto* d=db.get();
        auto count=prepare(d,"SELECT count(*) FROM match_criteria"); sqlcheck(sqlite3_step(count.get())==SQLITE_ROW,d); result.count=sqlite3_column_int64(count.get(),0); count.reset();
        auto rows=prepare(d,"SELECT id,created,modified,status,'Dictionary links: '||COALESCE(json_array_length(record_json,'$.matches'),0),criteria FROM match_criteria WHERE id>? AND (instr(lower(id),lower(?2))>0 OR instr(lower(criteria),lower(?2))>0) ORDER BY id LIMIT 101");
        bind(rows.get(),1,after); bind(rows.get(),2,term); int step;
        while((step=sqlite3_step(rows.get()))==SQLITE_ROW) {if(result.rows.size()==static_cast<std::size_t>(page_size)){result.more=true;break;}result.rows.push_back({text(rows.get(),0),text(rows.get(),1),text(rows.get(),2),text(rows.get(),3),text(rows.get(),4),text(rows.get(),5)});}
        sqlcheck(step==SQLITE_ROW||step==SQLITE_DONE,d);
    } catch(const std::exception& e){result.error=e.what();result.rows.clear();result.more=false;}
    return result;
}
std::string detail(const std::string& path,const std::string& id,std::string& error) {
    error.clear();
    try {const auto normalized=uuid(id);auto deadline=Clock::now()+std::chrono::seconds(5);auto db=open(path,SQLITE_OPEN_READONLY,deadline);auto row=prepare(db.get(),"SELECT record_json FROM match_criteria WHERE id=?");bind(row.get(),1,normalized);check(sqlite3_step(row.get())==SQLITE_ROW,"Match Criteria record unavailable");auto value=text(row.get(),0);field(value,max_page_bytes);return value;}
    catch(const std::exception& e){error=e.what();return {};}
}
std::string dictionary_context(const std::string& record,const std::string& dictionary_path) {
    try {
        field(record,max_page_bytes);
        auto deadline=Clock::now()+std::chrono::seconds(5);auto db=open(dictionary_path,SQLITE_OPEN_READONLY,deadline);auto* d=db.get();
        auto rows=prepare(d,R"SQL(SELECT json_extract(m.value,'$.cpeNameId'),json_extract(m.value,'$.cpeName'),c.id,c.name,c.deprecated FROM json_each(?,'$.matches') m LEFT JOIN cpes c ON c.id=lower(json_extract(m.value,'$.cpeNameId')) LIMIT 101)SQL");
        bind(rows.get(),1,record);std::string result="Local CPE dictionary cross-reference (source UUID/name pairs; not installed products):\n";int step;unsigned count=0;
        while((step=sqlite3_step(rows.get()))==SQLITE_ROW) {
            if(count==100){result+="Additional pairs omitted from this bounded cross-reference; inspect retained source.\n";break;}
            ++count;
            const auto id=text(rows.get(),0),name=text(rows.get(),1); (void)uuid(id);field(name,2048);
            result+=id+" | "+name+"\n  ";
            if(sqlite3_column_type(rows.get(),2)==SQLITE_NULL) result+="Not present in local dictionary";
            else if(text(rows.get(),3)!=name) result+="UUID present but name differs; reconcile catalog revisions";
            else result+=sqlite3_column_int(rows.get(),4)==1?"Local dictionary entry: Deprecated":"Local dictionary entry: Active";
            result+='\n';
        }
        sqlcheck(step==SQLITE_ROW||step==SQLITE_DONE,d);if(count==0)result+="No dictionary pairs supplied by this source record.\n";return result;
    } catch(const std::exception& e){return std::string("Local dictionary cross-reference unavailable: ")+e.what()+"\n";}
}

}
