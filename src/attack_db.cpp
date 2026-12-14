// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "attack_db.hpp"
#include <sqlite3.h>
#include <memory>
#include <fstream>
#include <filesystem>
#include <stdexcept>
#include <set>
#include <chrono>
#include <string_view>
namespace ks::attack {
const char* license_text() {
    return R"LICENSE(ATT&CK®
License
-------
The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

Disclaimers
-----------
MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS, AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.)LICENSE";
}
namespace {
using Db=std::unique_ptr<sqlite3,decltype(&sqlite3_close)>;
using Stmt=std::unique_ptr<sqlite3_stmt,decltype(&sqlite3_finalize)>;
void check(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }
void sql(bool ok,sqlite3* d) { if(!ok) throw std::runtime_error(sqlite3_errmsg(d)); }
void exec(sqlite3* d,const char* s) { sql(sqlite3_exec(d,s,nullptr,nullptr,nullptr)==SQLITE_OK,d); }
Stmt prepare(sqlite3* d,const char* s) { sqlite3_stmt* p=nullptr; const int rc=sqlite3_prepare_v2(d,s,-1,&p,nullptr); Stmt r(p,sqlite3_finalize); sql(rc==SQLITE_OK,d); return r; }
void bind_text(sqlite3_stmt* s,int i,const std::string& v) { sql(sqlite3_bind_text(s,i,v.data(),static_cast<int>(v.size()),SQLITE_TRANSIENT)==SQLITE_OK,sqlite3_db_handle(s)); }
std::string text(sqlite3_stmt* s,int i) { const auto* p=sqlite3_column_text(s,i); return p?std::string(reinterpret_cast<const char*>(p),static_cast<std::size_t>(sqlite3_column_bytes(s,i))):std::string{}; }
void done(sqlite3_stmt* s) { sql(sqlite3_step(s)==SQLITE_DONE,sqlite3_db_handle(s)); sqlite3_reset(s); sqlite3_clear_bindings(s); }
void field(const std::string& v,std::size_t max) { check(v.size()<=max&&v.find('\0')==std::string::npos,"Invalid STIX field"); }
std::string domain_name(const std::string& domain) {
    if(domain=="enterprise-attack") return "Enterprise ATT&CK";
    if(domain=="mobile-attack") return "Mobile ATT&CK";
    if(domain=="ics-attack") return "ICS ATT&CK";
    throw std::runtime_error("Unknown ATT&CK domain");
}
Db open(const std::string& path,int flags) {
    check(!path.empty()&&path.find('\0')==std::string::npos,"Portable ATT&CK path unavailable");
    sqlite3* raw=nullptr; const int rc=sqlite3_open_v2(path.c_str(),&raw,flags|SQLITE_OPEN_NOFOLLOW,nullptr); Db d(raw,sqlite3_close);
    check(raw!=nullptr,"Cannot open ATT&CK database"); sql(rc==SQLITE_OK,raw); sqlite3_busy_timeout(raw,200);
    sqlite3_limit(raw,SQLITE_LIMIT_LENGTH,32*1024*1024); exec(raw,"PRAGMA trusted_schema=OFF; PRAGMA cache_size=-2048; PRAGMA temp_store=MEMORY;"); return d;
}
// Read one JSON value without buffering the enclosing bundle. SQLite validates each value.
class Reader {
    std::ifstream in_; std::size_t count_{}; const std::atomic_bool& stop_;
    const std::function<void(std::string_view)>& consumed_; std::string buffer_;
public:
    Reader(const std::string& file,const std::atomic_bool& stop,const std::function<void(std::string_view)>& consumed):in_(std::filesystem::path(std::u8string(file.begin(),file.end())),std::ios::binary),stop_(stop),consumed_(consumed) { check(in_.is_open(),"Cannot read STIX bundle"); if(consumed_)buffer_.reserve(65536); }
    int peek() { return in_.peek(); }
    bool ended() { const bool ok=peek()==EOF && in_.eof() && !in_.bad(); if(ok&&consumed_&&!buffer_.empty()){consumed_(buffer_);buffer_.clear();}return ok; }
    char get() { check(!stop_.load(),"ATT&CK import canceled"); const int c=in_.get(); check(c!=EOF&&++count_<=max_bundle,"Truncated or oversized STIX bundle"); const auto byte=static_cast<char>(c); if(consumed_){buffer_+=byte;if(buffer_.size()==65536){consumed_(buffer_);buffer_.clear();}} return byte; }
    void space() { while(peek()==' '||peek()=='\r'||peek()=='\n'||peek()=='\t') get(); }
    void expect(char c) { space(); check(get()==c,"Invalid STIX bundle structure"); }
    std::string value() {
        space(); std::string v; std::vector<char> stack; bool quoted=false,escaped=false;
        const char first=get(); v+=first;
        if(first=='"') quoted=true;
        else if(first=='{'||first=='[') stack.push_back(first);
        else { while(peek()!=EOF&&peek()!=','&&peek()!='}'&&peek()!=']'&&peek()!=' '&&peek()!='\r'&&peek()!='\n'&&peek()!='\t') { check(v.size()<1024,"Oversized JSON scalar"); v+=get(); } return v; }
        while(quoted||!stack.empty()) {
            check(v.size()<12u*1024u*1024u,"Oversized STIX object"); const char c=get(); v+=c;
            if(quoted) { if(escaped) escaped=false; else if(c=='\\') escaped=true; else if(c=='"') quoted=false; }
            else if(c=='"') quoted=true;
            else if(c=='{'||c=='[') { check(stack.size()<128,"Excessive JSON nesting"); stack.push_back(c); }
            else if(c=='}'||c==']') { check(!stack.empty()&&stack.back()==(c=='}'?'{':'['),"Mismatched JSON delimiter"); stack.pop_back(); }
        }
        return v;
    }
};
using Clock = std::chrono::steady_clock;
void read_deadline(sqlite3* d, Clock::time_point& deadline) {
    sqlite3_progress_handler(d,1000,[](void* p){return Clock::now()>=*static_cast<Clock::time_point*>(p)?1:0;},&deadline);
}
std::string scalar(sqlite3* d,const std::string& raw) {
    auto s=prepare(d,"SELECT json_extract(?,'$'),json_type(?,'$')"); bind_text(s.get(),1,raw); bind_text(s.get(),2,raw); sql(sqlite3_step(s.get())==SQLITE_ROW,d);
    check(text(s.get(),1)=="text","Invalid STIX bundle property"); return text(s.get(),0);
}
}
Import import_bundle(const std::string& path,const std::string& file,const std::string& domain,const std::atomic_bool& stop,const std::string& expected_version,const std::function<void(std::string_view)>& consumed) {
    Import result;
    try {
        const auto wanted=domain_name(domain); Reader reader(file,stop,consumed); auto db=open(path,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE); auto* d=db.get();
        sqlite3_progress_handler(d,1000,[](void* p){return static_cast<const std::atomic_bool*>(p)->load()?1:0;},const_cast<std::atomic_bool*>(&stop));
        exec(d,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS attack_catalog(domain TEXT PRIMARY KEY,version TEXT NOT NULL,bundle_id TEXT NOT NULL,object_count INTEGER NOT NULL,license TEXT NOT NULL); CREATE TABLE IF NOT EXISTS attack_objects(domain TEXT NOT NULL,id TEXT NOT NULL,external_id TEXT NOT NULL,type TEXT NOT NULL,name TEXT NOT NULL,description TEXT NOT NULL,state TEXT NOT NULL,source_ref TEXT NOT NULL,target_ref TEXT NOT NULL,relation TEXT NOT NULL,record_json TEXT NOT NULL,PRIMARY KEY(domain,id)); CREATE INDEX IF NOT EXISTS attack_external ON attack_objects(domain,external_id); CREATE INDEX IF NOT EXISTS attack_source ON attack_objects(domain,source_ref); CREATE INDEX IF NOT EXISTS attack_target ON attack_objects(domain,target_ref);");
        auto del=prepare(d,"DELETE FROM attack_objects WHERE domain=?"); bind_text(del.get(),1,domain); done(del.get());
        auto obj=prepare(d,R"SQL(SELECT CASE WHEN json_valid(?1) THEN json_type(?1) ELSE NULL END,json_extract(?1,'$.id'),json_extract(?1,'$.type'),json_extract(?1,'$.spec_version'),COALESCE(json_extract(?1,'$.name'),''),COALESCE(json_extract(?1,'$.description'),''),CASE WHEN json_extract(?1,'$.revoked')=1 THEN 'Revoked' WHEN json_extract(?1,'$.x_mitre_deprecated')=1 THEN 'Deprecated' ELSE 'Active' END,COALESCE(json_extract(?1,'$.source_ref'),''),COALESCE(json_extract(?1,'$.target_ref'),''),COALESCE(json_extract(?1,'$.relationship_type'),''),COALESCE((SELECT json_extract(value,'$.external_id') FROM json_each(?1,'$.external_references') WHERE json_extract(value,'$.source_name') IN ('mitre-attack','mitre-mobile-attack','mitre-ics-attack') AND json_type(value,'$.external_id')='text' LIMIT 1),''),COALESCE(json_extract(?1,'$.x_mitre_version'),'') )SQL");
        auto put=prepare(d,"INSERT INTO attack_objects VALUES(?,?,?,?,?,?,?,?,?,?,?)");
        std::string bundle_type,bundle_id,version; std::set<std::string> keys; int count=0,collections=0,techniques=0;
        reader.expect('{'); reader.space();
        while(reader.peek()!='}') {
            const auto key=scalar(d,reader.value()); check(keys.insert(key).second,"Duplicate STIX bundle key"); reader.expect(':');
            if(key=="objects") {
                reader.expect('['); reader.space();
                while(reader.peek()!=']') {
                    check(count<100000,"Too many STIX objects"); const auto record=reader.value(); bind_text(obj.get(),1,record); sql(sqlite3_step(obj.get())==SQLITE_ROW,d);
                    check(text(obj.get(),0)=="object","Expected STIX object");
                    for(int i=1;i<=11;++i) check(sqlite3_column_type(obj.get(),i)==SQLITE_TEXT,"Invalid STIX object field type");
                    const auto id=text(obj.get(),1),type=text(obj.get(),2),name=text(obj.get(),4),ver=text(obj.get(),11);
                    field(id,128); field(type,80); field(name,4096); field(ver,32); field(text(obj.get(),7),128); field(text(obj.get(),8),128); field(text(obj.get(),9),80); field(text(obj.get(),10),128);
                    check(!type.empty()&&id.starts_with(type+"--")&&id.size()>type.size()+2&&text(obj.get(),3)=="2.1","Expected STIX 2.1 object identity");
                    if(type=="x-mitre-collection") { check(name==wanted&&++collections==1&&!ver.empty(),"Wrong or ambiguous ATT&CK collection"); version=ver; }
                    if(type=="attack-pattern") ++techniques;
                    bind_text(put.get(),1,domain); bind_text(put.get(),2,id); bind_text(put.get(),3,text(obj.get(),10)); bind_text(put.get(),4,type); bind_text(put.get(),5,name); bind_text(put.get(),6,text(obj.get(),5)); bind_text(put.get(),7,text(obj.get(),6)); bind_text(put.get(),8,text(obj.get(),7)); bind_text(put.get(),9,text(obj.get(),8)); bind_text(put.get(),10,text(obj.get(),9)); bind_text(put.get(),11,record);
                    done(put.get()); sqlite3_reset(obj.get()); sqlite3_clear_bindings(obj.get()); ++count;
                    reader.space(); if(reader.peek()==']') break; reader.expect(','); reader.space(); check(reader.peek()!=']',"Trailing array comma");
                }
                reader.expect(']');
            } else if(key=="type") bundle_type=scalar(d,reader.value());
            else if(key=="id") bundle_id=scalar(d,reader.value());
            else if(key=="spec_version") check(scalar(d,reader.value())=="2.1","Unsupported STIX version");
            else throw std::runtime_error("Unexpected STIX bundle property");
            reader.space(); if(reader.peek()=='}') break; reader.expect(','); reader.space(); check(reader.peek()!='}',"Trailing bundle comma");
        }
        reader.expect('}'); reader.space(); field(bundle_id,128);
        check(reader.ended()&&bundle_type=="bundle"&&bundle_id.starts_with("bundle--")&&collections==1&&techniques>0&&keys.contains("objects"),"Incomplete ATT&CK collection");
        check(expected_version.empty()||(version==expected_version||version==expected_version+".0"),"Downloaded ATT&CK version mismatch");
        // A collection's own manifest must not reference missing objects. This is structural
        // completeness, not authentication of a user-supplied file.
        auto manifest=prepare(d,R"SQL(SELECT json_type(c.record_json,'$.x_mitre_contents'),json_array_length(c.record_json,'$.x_mitre_contents'),(SELECT count(*) FROM json_each(c.record_json,'$.x_mitre_contents') m LEFT JOIN attack_objects o ON o.domain=c.domain AND o.id=json_extract(m.value,'$.object_ref') WHERE o.id IS NULL OR (json_type(m.value,'$.object_modified')='text' AND COALESCE(json_extract(o.record_json,'$.modified'),json_extract(o.record_json,'$.created'),'')<>json_extract(m.value,'$.object_modified'))) FROM attack_objects c WHERE c.domain=? AND c.type='x-mitre-collection')SQL");
        bind_text(manifest.get(),1,domain); sql(sqlite3_step(manifest.get())==SQLITE_ROW,d);
        check(text(manifest.get(),0)=="array"&&sqlite3_column_int(manifest.get(),1)>0&&sqlite3_column_int(manifest.get(),2)==0,"Collection manifest missing or references unavailable objects/versions"); manifest.reset();
        auto meta=prepare(d,"INSERT INTO attack_catalog VALUES(?,?,?,?,?) ON CONFLICT(domain) DO UPDATE SET version=excluded.version,bundle_id=excluded.bundle_id,object_count=excluded.object_count,license=excluded.license");
        bind_text(meta.get(),1,domain); bind_text(meta.get(),2,version); bind_text(meta.get(),3,bundle_id); sqlite3_bind_int(meta.get(),4,count); bind_text(meta.get(),5,license_text()); done(meta.get());
        check(!stop.load(),"ATT&CK import canceled"); exec(d,"COMMIT;"); result.count=count; result.version=version;
    } catch(const std::exception& e) { result.error=e.what(); }
    return result;
}
Search search(const std::string& path,const std::string& domain,const std::string& term,const std::string& type,bool historical,const std::string& after) {
    Search r;
    try {
        domain_name(domain); field(term,256); field(type,80); field(after,128); auto deadline=Clock::now()+std::chrono::seconds(10); auto db=open(path,SQLITE_OPEN_READONLY); auto* d=db.get(); read_deadline(d,deadline);
        auto meta=prepare(d,"SELECT version,object_count FROM attack_catalog WHERE domain=?"); bind_text(meta.get(),1,domain); const int rc=sqlite3_step(meta.get()); if(rc==SQLITE_DONE) return r; sql(rc==SQLITE_ROW,d); r.version=text(meta.get(),0); r.count=sqlite3_column_int(meta.get(),1);
        auto s=prepare(d,"SELECT id,external_id,type,name,substr(description,1,512),state FROM attack_objects WHERE domain=?1 AND id>?2 AND (?3='' OR type=?3) AND (?4 OR state='Active') AND (?5='' OR instr(lower(external_id),lower(?5)) OR instr(lower(name),lower(?5)) OR instr(lower(description),lower(?5)) OR instr(lower(id),lower(?5))) ORDER BY id LIMIT 101");
        bind_text(s.get(),1,domain); bind_text(s.get(),2,after); bind_text(s.get(),3,type); sqlite3_bind_int(s.get(),4,historical?1:0); bind_text(s.get(),5,term);
        int step; while((step=sqlite3_step(s.get()))==SQLITE_ROW) { if(r.rows.size()==100) { r.more=true; break; } r.rows.push_back({text(s.get(),0),text(s.get(),1),text(s.get(),2),text(s.get(),3),text(s.get(),4),text(s.get(),5)}); } if(!r.more) sql(step==SQLITE_DONE,d);
    } catch(const std::exception& e) { r.error=e.what(); r.rows.clear(); }
    return r;
}
std::string detail(const std::string& path,const std::string& domain,const std::string& id,std::string& error) {
    error.clear();
    try {
        domain_name(domain); field(id,128); auto deadline=Clock::now()+std::chrono::seconds(10); auto db=open(path,SQLITE_OPEN_READONLY); auto* d=db.get(); read_deadline(d,deadline);
        auto s=prepare(d,"SELECT record_json FROM attack_objects WHERE domain=? AND id=?"); bind_text(s.get(),1,domain); bind_text(s.get(),2,id); check(sqlite3_step(s.get())==SQLITE_ROW,"ATT&CK object unavailable"); auto result=text(s.get(),0); if(result.size()>256u*1024u) {result.resize(256u*1024u); result+="\n[Source preview truncated; complete object retained in SQLite.]";}
        auto rel=prepare(d,"SELECT r.relation,r.state,COALESCE(NULLIF(o.external_id,''),o.id,CASE WHEN r.source_ref=?2 THEN r.target_ref ELSE r.source_ref END),substr(COALESCE(o.name,'Unresolved object'),1,512),COALESCE(o.state,''),CASE WHEN r.source_ref=?2 THEN 'outgoing' ELSE 'incoming' END FROM attack_objects r LEFT JOIN attack_objects o ON o.domain=r.domain AND o.id=CASE WHEN r.source_ref=?2 THEN r.target_ref ELSE r.source_ref END WHERE r.domain=?1 AND (r.source_ref=?2 OR r.target_ref=?2) ORDER BY r.id LIMIT 101"); bind_text(rel.get(),1,domain); bind_text(rel.get(),2,id);
        result+="\n\nRelated STIX objects (up to 100; direction / relationship / status):\n"; int n=0,rc; while((rc=sqlite3_step(rel.get()))==SQLITE_ROW) { if(++n>100) { result+="More relationships not shown.\n"; break; } result+=text(rel.get(),5)+" / "+text(rel.get(),0)+" / "+text(rel.get(),1)+": "+text(rel.get(),2)+" "+text(rel.get(),3)+" ["+text(rel.get(),4)+"]\n"; } if(n<=100) sql(rc==SQLITE_DONE,d); return result;
    } catch(const std::exception& e) { error=e.what(); return {}; }
}
}
