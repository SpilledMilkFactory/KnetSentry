// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "cve_db.hpp"
#include "cve_retry.hpp"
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
        check(inactivity_ms==60000&&request_deadline_ms==120000&&request_spacing_ms==6500,"request budgets");
        auto plan=retry_plan(0,500,true,true,0);
        check(plan.count==250&&plan.delay_ms==15000,"timeout shrinks page at same offset");
        plan=retry_plan(1,250,true,true,45);
        check(plan.count==125&&plan.delay_ms==45000,"honor Retry-After above backoff");
        plan=retry_plan(2,125,true,true,0);
        check(plan.count==100&&plan.delay_ms==60000,"third retry and floor");
        check(retry_plan(0,50,true,true,0).count==50,"do not increase previously reduced page");
        check(retry_plan(3,100,true,true,0).delay_ms==0,"retry budget exhausted");
        check(retry_plan(0,500,false,false,0).delay_ms==0,"permanent failure refusal");
        check(retry_plan(0,500,false,true,-1).delay_ms==0&&retry_plan(0,500,false,true,301).delay_ms==0,"invalid or excessive Retry-After refusal");
        check(retry_plan(0,500,false,true,300).delay_ms==300000&&retry_plan(0,500,false,true,0).count==500,"bounded server delay and preserve page on HTTP errors");
        check(transient_http(408)&&transient_http(429)&&transient_http(500)&&transient_http(502)&&transient_http(503)&&transient_http(504)&&!transient_http(403)&&!transient_http(404)&&!transient_http(302),"transient HTTP allowlist");
        std::cout<<"NVD bounded retry, adaptive pages and server cooldown policy: PASS\n";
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
        // Retained remediation evidence is read-only and never interprets a tag as a fixed release.
        auto source=record("CVE-2025-98999","2025-01-02T00:00:00.000");
        const auto refs=source.find("\"references\"");
        source.resize(refs);
        source+=R"JSON("cisaExploitAdd":"2025-01-01","cisaActionDue":"2025-02-01","cisaRequiredAction":"Apply vendor mitigations","references":[{"url":"https://vendor.example.invalid/advisory","source":"fixture","tags":["Vendor Advisory","Patch"]},{"url":"javascript:alert(1)","tags":["Patch"]},{"url":"https://vendor.example.invalid@evil.invalid/","tags":["Patch"]},{"url":"https://example.invalid/other","tags":["Third Party Advisory"]}]}})JSON";
        check(import_page(path,page(source,1)).changed==1,"remediation fixture");
        const auto report=remediation(path,"CVE-2025-98999");
        check(report.error.empty()&&report.text.find("Vendor Advisory, Patch")!=std::string::npos&&report.text.find("https://vendor.example.invalid/advisory")!=std::string::npos&&report.text.find("Apply vendor mitigations")!=std::string::npos,"tag and action provenance");
        check(report.text.find("javascript:")==std::string::npos&&report.text.find("@evil.invalid")==std::string::npos&&report.text.find("A tag alone does not establish a fix")!=std::string::npos,"unsafe URL omission and conservative guidance");
        const auto untagged=remediation(path,"CVE-2025-99999");
        check(untagged.error.empty()&&untagged.text.find("No Vendor Advisory / Patch / Mitigation tagged reference")!=std::string::npos,"untagged guidance");
        const auto rejected=remediation(path,"CVE-2025-90001");
        check(rejected.error.empty()&&rejected.text.find("Rejected record")!=std::string::npos&&rejected.text.find("DEFENSIVE NEXT STEPS")==std::string::npos,"rejected record refusal");
        check(!remediation(path,"bad").error.empty()&&!remediation((dir/"absent.sqlite").string(),"CVE-2025-98999").error.empty()&&!std::filesystem::exists(dir/"absent.sqlite"),"invalid and missing research refusal");
        check(detail(path,"CVE-2025-98999",err).find("javascript:")!=std::string::npos&&err.empty(),"original source preserved");
        std::cout<<"Offline remediation source tags, KEV action provenance, rejected records and unsafe reference refusal: PASS\n";
        // Targeted and partial imports alone cannot establish full catalog coverage.
        check(sync_checkpoint(path,false).error.empty()&&sync_checkpoint(path,false).utc.empty(),"initial catalog has no sync checkpoint");
        check(!sync_checkpoint((dir/"no-sync.sqlite").string(),false).error.empty()&&!std::filesystem::exists(dir/"no-sync.sqlite"),"read never creates a catalog");
        check(!save_sync_checkpoint(path,true,"2025-01-03T00:00:00.000Z").empty(),"wrong catalog refused");
        check(save_sync_checkpoint(path,false,"2025-01-03T00:00:00.000Z").empty(),"save completed checkpoint");
        const auto covered=sync_checkpoint(path,false).utc;
        check(covered=="2025-01-03T00:00:00.000000","checkpoint normalized and durable");
        check(save_sync_checkpoint(path,false,"2025-01-02T00:00:00Z").empty()&&sync_checkpoint(path,false).utc==covered,"checkpoint cannot regress");
        check(!save_sync_checkpoint(path,false,"2025-02-30T00:00:00Z").empty()&&sync_checkpoint(path,false).utc==covered,"invalid checkpoint refusal");
        check(import_page(path,page(record("CVE-2025-98999","2025-01-04T00:00:00.000"),1)).changed==1&&sync_checkpoint(path,false).utc==covered,"targeted or partial import does not advance coverage");
        check(!import_page(path,"{").error.empty()&&sync_checkpoint(path,false).utc==covered,"failed import leaves coverage intact");
        check(save_sync_checkpoint(path,false,"2025-01-05T00:00:00Z").empty()&&sync_checkpoint(path,false).utc=="2025-01-05T00:00:00.000000","successful sync advances checkpoint");
        std::cout<<"Durable CVE sync checkpoint, monotonicity, failed/targeted import isolation: PASS\n";
        std::filesystem::remove_all(dir); std::cout<<"NVD CVE JSON import, score provenance, monotonic updates, atomic rollback, search and bulk pagination: PASS\n";
        return 0;
    } catch(const std::exception& e) { std::cerr<<e.what()<<'\n'; std::filesystem::remove_all(dir); return 1; }
}
