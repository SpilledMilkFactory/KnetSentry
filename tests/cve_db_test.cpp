// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "cve_db.hpp"
#include <sqlite3.h>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
namespace {
void check(bool value, const char* what) { if (!value) throw std::runtime_error(what); }
std::string record(const std::string& id, const std::string& mod, const std::string& status="Analyzed") {
    return "{\"cve\":{\"id\":\""+id+"\",\"published\":\"2025-01-01T00:00:00.000\",\"lastModified\":\""+mod+"\",\"vulnStatus\":\""+status+"\",\"descriptions\":[{\"lang\":\"en\",\"value\":\"Example product synthetic test\"}],\"metrics\":{\"cvssMetricV31\":[{\"source\":\"test@example.invalid\",\"type\":\"Primary\",\"cvssData\":{\"version\":\"3.1\",\"baseScore\":7.5}}]},\"configurations\":[{\"nodes\":[{\"cpeMatch\":[{\"criteria\":\"cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*\",\"vulnerable\":true}]}]}],\"references\":[{\"url\":\"https://example.invalid/\"}]}}";
}
std::string page(const std::string& records,int n) {
    return "{\"format\":\"NVD_CVE\",\"version\":\"2.0\",\"startIndex\":0,\"totalResults\":"+std::to_string(n)+",\"resultsPerPage\":"+std::to_string(n)+",\"vulnerabilities\":["+records+"]}";
}
}
int main() {
    const auto dir=std::filesystem::temp_directory_path()/("ks-cve-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    try {
        check(std::filesystem::create_directory(dir),"temporary directory"); const auto path=(dir/"cve.sqlite").string();
        using namespace ks::cve;
        auto r=import_page(path,page(record("CVE-2025-90001","2025-01-02T00:00:00.000"),1));
        if(!r.error.empty()) throw std::runtime_error(r.error);
        check(r.changed==1 && r.received==1 && r.next==1,"import");
        auto s=search(path,"widget"); check(s.error.empty()&&s.rows.size()==1&&s.rows[0].score=="CVSS 3.1 / 7.5 / test@example.invalid","search/score");
        check(search(path,"synthetic").rows.size()==1&&search(path,"synthetic").rows[0].description=="Example product synthetic test","description search and extraction");
        // Previous releases could store an empty description despite retaining the source JSON.
        sqlite3* legacy=nullptr; check(sqlite3_open(path.c_str(),&legacy)==SQLITE_OK,"legacy fixture open");
        check(sqlite3_exec(legacy,"UPDATE cves SET description=''",nullptr,nullptr,nullptr)==SQLITE_OK,"legacy fixture update"); sqlite3_close(legacy);
        check(search(path,"cve-2025-90001").rows[0].description=="Example product synthetic test","read-only legacy description recovery");
        check(search(path,"cve-2025-90001").rows.size()==1,"exact ID search");
        check(search(path,"' OR 1=1 --").rows.empty(),"literal search");
        check(import_page(path,page(record("CVE-2025-90001","2025-01-02T00:00:00.000"),1)).changed==0,"repeat");
        check(import_page(path,page(record("CVE-2025-90001","2025-01-01T00:00:00.000"),1)).changed==0,"older");
        r=import_page(path,page(record("CVE-2025-90002","2025-01-02T00:00:00.000")+","+record("bad","2025-01-02T00:00:00.000"),2));
        check(!r.error.empty()&&search(path,"").count==1,"atomic invalid-page rollback");
        check(!import_page(path,"{").error.empty(),"malformed JSON");
        check(!import_page(path,page(record("CVE-2025-90002","2025-02-30T00:00:00.000"),1)).error.empty(),"invalid calendar date");
        check(!import_page(path,std::string(max_page_bytes+1,'x')).error.empty(),"byte bound");
        r=import_page(path,page(record("CVE-2025-90001","2025-01-03T00:00:00.000","Rejected"),1));
        check(r.changed==1&&search(path,"").rows[0].score.empty()&&search(path,"").rows[0].status=="Rejected","rejection update");
        std::string err; check(detail(path,"CVE-2025-90001",err).find("configurations")!=std::string::npos&&err.empty(),"record detail");
        std::string many; for(int i=0;i<105;++i) { if(i) many+=','; many+=record("CVE-2025-"+std::to_string(91000+i),"2025-01-02T00:00:00.000"); }
        check(import_page(path,page(many,105)).changed==105,"multi import");
        s=search(path,""); check(s.error.empty()&&s.rows.size()==100&&s.more&&s.count==106,"page one");
        auto next=search(path,"",s.rows.back().id); check(next.rows.size()==6&&!next.more,"page two");
        const auto remote=page(record("CVE-2025-99999","2025-01-02T00:00:00.000"),1);
        check(!import_page(path,remote,1,500).error.empty()&&search(path,"").count==106,"wrong requested offset rollback");
        check(!import_page(path,page(many,105),0,100).error.empty(),"oversized requested page refusal");
        const std::string middle="{\"format\":\"NVD_CVE\",\"version\":\"2.0\",\"startIndex\":500,\"totalResults\":501,\"resultsPerPage\":1,\"vulnerabilities\":["+record("CVE-2025-99999","2025-01-02T00:00:00.000")+"]}";
        r=import_page(path,middle,500,500); check(r.error.empty()&&r.next==501&&r.total==501&&r.changed==1,"bulk continuation");
        const std::string stalled="{\"format\":\"NVD_CVE\",\"version\":\"2.0\",\"startIndex\":500,\"totalResults\":501,\"resultsPerPage\":0,\"vulnerabilities\":[]}";
        check(!import_page(path,stalled,500,500).error.empty()&&search(path,"").count==107,"nonadvancing bulk response");
        check(import_page(path,page("",0),0,500).error.empty(),"empty complete response");
        check(!search((dir/"missing.sqlite").string(),"").error.empty()&&!std::filesystem::exists(dir/"missing.sqlite"),"read-only missing");
        std::filesystem::remove_all(dir); std::cout<<"NVD CVE JSON import, score provenance, monotonic updates, atomic rollback, search and bulk pagination: PASS\n";
        return 0;
    } catch(const std::exception& e) { std::cerr<<e.what()<<'\n'; std::filesystem::remove_all(dir); return 1; }
}
