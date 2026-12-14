// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "attack_db.hpp"
#include "findings.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <sqlite3.h>
namespace {
void check(bool value,const char* what) {if(!value) throw std::runtime_error(what);}
struct Temp { std::filesystem::path dir=std::filesystem::temp_directory_path()/("ks-attack-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count())); Temp(){check(std::filesystem::create_directory(dir),"temp");} ~Temp(){std::error_code ec;std::filesystem::remove_all(dir,ec);} };
std::string object(const std::string& type,const std::string& suffix,const std::string& extra) {return "{\"id\":\""+type+"--"+suffix+"\",\"type\":\""+type+"\",\"spec_version\":\"2.1\",\"modified\":\"2026-01-01T00:00:00.000Z\","+extra+"}";}
std::string bundle(const std::string& name,const std::string& version,bool missing=false) {
    std::string objects=object("x-mitre-collection","collection","\"name\":\""+name+"\",\"x_mitre_version\":\""+version+"\",\"x_mitre_contents\":[{\"object_ref\":\"attack-pattern--"+(missing?"missing":"tech")+"\",\"object_modified\":\"2026-01-01T00:00:00.000Z\"}]");
    objects.push_back(',');
    objects += object("attack-pattern","tech","\"name\":\"Synthetic discovery\",\"description\":\"Escaped \\\"quote\\\" and braces } [\",\"external_references\":[{\"source_name\":\"mitre-attack\",\"external_id\":\"T1046\"}]");
    objects.push_back(',');
    objects += object("course-of-action","mitigation","\"name\":\"Synthetic mitigation\"");
    objects.push_back(',');
    objects += object("relationship","rel","\"source_ref\":\"course-of-action--mitigation\",\"target_ref\":\"attack-pattern--tech\",\"relationship_type\":\"mitigates\"");
    objects.push_back(',');
    objects += object("attack-pattern","old","\"name\":\"Historical fixture\",\"revoked\":true");
    for(int i=0;i<105;++i) {
        std::string suffix = "page";
        suffix += std::to_string(i);
        objects.push_back(',');
        objects += object("attack-pattern",suffix,"\"name\":\"Pagination fixture\"");
    }
    return "{\"type\":\"bundle\",\"id\":\"bundle--fixture\",\"objects\":["+objects+"]}";
}
}
int main(){
    try {Temp tmp;const auto db=(tmp.dir/"attack.sqlite").string(), file=(tmp.dir/"bundle.json").string();std::atomic_bool stop{false};using namespace ks::attack;
        auto write=[&](const std::string& text){std::ofstream out(file,std::ios::binary|std::ios::trunc);out<<text;check(out.good(),"fixture write");};
        auto load=[&](const std::string& domain="enterprise-attack",const std::string& version=""){return import_bundle(db,file,domain,stop,version);};
        const auto input=bundle("Enterprise ATT&CK","20.1.0")+"\n \t";write(input);std::string consumed;
        auto r=import_bundle(db,file,"enterprise-attack",stop,"20.1",[&](std::string_view chunk){consumed.append(chunk);});if(!r.error.empty())throw std::runtime_error(r.error);check(consumed==input,"exact consumed import bytes");check(r.count==110&&r.version=="20.1.0","import/count/version");
        auto q=search(db,"enterprise-attack","T1046","attack-pattern");check(q.error.empty()&&q.rows.size()==1&&q.rows[0].description.find("quote")!=std::string::npos,"search/extract");
        std::string err;const auto d=detail(db,"enterprise-attack",q.rows[0].id,err);check(err.empty()&&d.find("Synthetic mitigation")!=std::string::npos&&d.find("incoming / mitigates")!=std::string::npos,"relationship detail");
        check(search(db,"enterprise-attack","Historical fixture").rows.empty(),"hide revoked");check(search(db,"enterprise-attack","Historical fixture",{},true).rows.size()==1,"include revoked");
        q=search(db,"enterprise-attack","","attack-pattern");check(q.rows.size()==100&&q.more,"page one");check(search(db,"enterprise-attack","","attack-pattern",false,q.rows.back().id).rows.size()==6,"page two");
        check(search(db,"enterprise-attack","' OR 1=1 --").rows.empty(),"literal search");
        check(!load("mobile-attack").error.empty(),"wrong domain");check(!load("enterprise-attack","20.0").error.empty(),"wrong version");
        write(bundle("Enterprise ATT&CK","20.2",true));check(!load().error.empty(),"missing manifest member");
        write(bundle("Enterprise ATT&CK","20.2")+"junk");check(!load().error.empty(),"trailing bytes");
        write(bundle("Enterprise ATT&CK","20.2"));stop=true;check(!load().error.empty(),"cancel");stop=false;
        check(search(db,"enterprise-attack","").version=="20.1.0","rollback preserves old version");check(load().error.empty()&&search(db,"enterprise-attack","").version=="20.2","atomic replacement");
        write(bundle("Mobile ATT&CK","20.1"));check(load("mobile-attack").error.empty()&&search(db,"enterprise-attack","").version=="20.2","domain isolation");
        write(bundle("ICS ATT&CK","20.1"));check(load("ics-attack").error.empty(),"ICS import");
        check(std::string(ks::finding_attack(ks::FindingKind::port_fanout))=="T1046"&&std::string(ks::finding_attack(ks::FindingKind::peer_fanout))=="T1046"&&!*ks::finding_attack(ks::FindingKind::legacy_port)&&!*ks::finding_attack(ks::FindingKind::external_smb),"conservative findings mapping");
        sqlite3* raw=nullptr;check(sqlite3_open_v2(db.c_str(),&raw,SQLITE_OPEN_READONLY,nullptr)==SQLITE_OK,"open read-only");sqlite3_stmt* stmt=nullptr;check(sqlite3_prepare_v2(raw,"PRAGMA integrity_check",-1,&stmt,nullptr)==SQLITE_OK&&sqlite3_step(stmt)==SQLITE_ROW&&std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt,0)))=="ok","integrity");sqlite3_finalize(stmt);sqlite3_close(raw);
        std::cout<<"STIX collection streaming, version/domain isolation, relationships, rollback, pagination and contextual mapping: PASS\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
