// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "applicability.hpp"
#include "cve_db.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <sqlite3.h>
namespace {
void check(bool ok,const char* msg){if(!ok) throw std::runtime_error(msg);}
std::string record(unsigned id,const std::string& match,const std::string& op="OR",const std::string& status="Analyzed",const std::string& config_extra=""){
    return "{\"cve\":{\"id\":\"CVE-2025-"+std::to_string(id)+"\",\"published\":\"2025-01-01T00:00:00.000\",\"lastModified\":\"2025-01-02T00:00:00.000\",\"vulnStatus\":\""+status+"\",\"descriptions\":[{\"lang\":\"en\",\"value\":\"Synthetic test\"}],\"configurations\":[{"+config_extra+"\"nodes\":[{\"operator\":\""+op+"\",\"cpeMatch\":["+match+"]}]}]}}";
}
std::string m(const std::string& criteria,const std::string& extra="",bool vulnerable=true){return "{\"criteria\":\""+criteria+"\",\"vulnerable\":"+(vulnerable?"true":"false")+extra+"}";}
std::string page(const std::vector<std::string>& rows){std::string s="{\"format\":\"NVD_CVE\",\"version\":\"2.0\",\"startIndex\":0,\"totalResults\":"+std::to_string(rows.size())+",\"resultsPerPage\":"+std::to_string(rows.size())+",\"vulnerabilities\":["; bool first=true; for(const auto& r:rows){if(!first) s+=','; first=false; s+=r;} s+="]}"; return s;}
void execute(const std::string& path,const char* sql){sqlite3* db=nullptr; const auto opened=sqlite3_open_v2(path.c_str(),&db,SQLITE_OPEN_READWRITE,nullptr); const auto rc=opened==SQLITE_OK?sqlite3_exec(db,sql,nullptr,nullptr,nullptr):opened; const std::string error=db?sqlite3_errmsg(db):"open failed"; sqlite3_close(db); if(rc!=SQLITE_OK)throw std::runtime_error(error);}
std::string bytes(const std::filesystem::path& p){std::ifstream f(p,std::ios::binary); return {std::istreambuf_iterator<char>(f),{}};}
}
int main(){
    const auto dir=std::filesystem::temp_directory_path()/ ("ks-applicability-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    try {
        using namespace ks::cve; check(std::filesystem::create_directory(dir),"temp dir"); const auto path=(dir/"cve.sqlite").string();
        const std::string exact="cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*", wildcard="cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*";
        std::vector<std::string> rows{record(90001,m(exact)),record(90002,m("cpe:2.3:a:openbsd:openssh:9.2:p2:*:*:*:*:*:*")),record(90003,m(wildcard,",\"versionStartIncluding\":\"8.0\",\"versionEndExcluding\":\"9.3\"")),record(90004,m(wildcard,",\"versionEndExcluding\":\"9.2p1\"")),record(90005,m(exact),"AND"),record(90006,m(exact),"OR","Rejected"),record(90007,m(exact,"",false)),record(90008,m("cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:linux:*:*")),record(90009,m(wildcard,",\"versionEndExcluding\":\"9.2\"")),record(90010,m(exact),"OR","Analyzed","\"negate\":true,"),record(90011,m("cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*")),record(90012,m(wildcard,",\"versionStartExcluding\":\"9.2p1\"")),record(90013,m(wildcard,",\"versionEndIncluding\":\"9.2p1\"")),record(90014,m(wildcard,",\"versionStartIncluding\":\"9.2p1\""))};
        const auto imported=import_page(path,page(rows)); if(!imported.error.empty()) throw std::runtime_error(imported.error);
        const auto before=bytes(path); const auto result=assess(path,{"openbsd","openssh","9.2p1"});
        if(!result.error.empty()) throw std::runtime_error(result.error);
        check(!result.more&&result.examined==14&&result.rows.size()==8,"matched and manual-review count");
        std::map<std::string,bool> found; for(const auto& row:result.rows) found[row.id]=row.version_match;
        check(found==std::map<std::string,bool>{{"CVE-2025-90001",true},{"CVE-2025-90003",true},{"CVE-2025-90005",false},{"CVE-2025-90008",false},{"CVE-2025-90009",false},{"CVE-2025-90010",false},{"CVE-2025-90013",true},{"CVE-2025-90014",true}},"exact, inclusive/exclusive ranges, unknown constraints");
        check(assess(path,{"apache","http_server","2.4.57"}).rows.size()==1,"different product exact match");
        check(assess(path,{"apache","http_server","2.4.58"}).rows.empty(),"different version refusal");
        check(!assess(path,{"openbsd","openssh","*"}).error.empty(),"wildcard input refusal");
        check(!assess((dir/"missing.sqlite").string(),{"openbsd","openssh","9.2p1"}).error.empty()&&!std::filesystem::exists(dir/"missing.sqlite"),"missing read-only catalog");
        check(bytes(path)==before,"catalog byte-for-byte unchanged");
        rows.clear(); for(unsigned i=0;i<105;++i) rows.push_back(record(91000+i,m(exact)));
        check(import_page(path,page(rows)).changed==105,"page fixture");
        const auto p1=assess(path,{"openbsd","openssh","9.2p1"}); check(p1.error.empty()&&p1.rows.size()==100&&p1.more,"first page");
        const auto p2=assess(path,{"openbsd","openssh","9.2p1"},p1.next); check(p2.error.empty()&&p2.rows.size()==13&&!p2.more,"continuation without overlap");
        std::atomic_bool stop{true}; const auto stopped=assess(path,{"openbsd","openssh","9.2p1"},0,&stop); check(stopped.more&&stopped.examined==0&&stopped.next==0,"cancel before scan");
        check(import_page(path,page({record(92001,m("cpe:2.3:o:fixture:printer_firmware:2.0:*:*:*:*:*:*:*")),record(92002,m("cpe:2.3:h:fixture:printer_firmware:2.0:*:*:*:*:*:*:*")),record(92003,m("cpe:2.3:a:fixture:printer_firmware:2.0:*:*:*:*:*:*:*"))})).changed==3,"part fixture");
        const auto firmware=assess(path,{"fixture","printer_firmware","2.0","o"});
        check(firmware.error.empty()&&firmware.rows.size()==1&&firmware.rows[0].id=="CVE-2025-92001","firmware part isolation");
        const auto hardware=assess(path,{"fixture","printer_firmware","2.0","h"});
        check(hardware.error.empty()&&hardware.rows.size()==1&&hardware.rows[0].id=="CVE-2025-92002","hardware part isolation");
        check(!assess(path,{"fixture","printer_firmware","2.0","x"}).error.empty(),"invalid part refusal");
        // Derived index is explicitly built, resumable and never used while incomplete.
        rows.clear(); for(unsigned i=0;i<300;++i) rows.push_back(record(93000+i,m("cpe:2.3:a:fixture:unrelated:1:*:*:*:*:*:*:*")));
        check(import_page(path,page(rows)).changed==300,"unrelated catalog fixture");
        const auto old_first=assess(path,{"openbsd","openssh","9.2p1"});
        const auto old_second=assess(path,{"openbsd","openssh","9.2p1"},old_first.next);
        check(!old_first.indexed&&!old_second.indexed,"legacy scan path");
        const auto cancelled=prepare_product_index(path,&stop);check(cancelled.cancelled&&!cancelled.ready,"index cancellation before writes");
        const auto partial=prepare_product_index(path,nullptr,nullptr,1);check(partial.error.empty()&&!partial.ready&&partial.processed==256,"committed partial batch");
        check(!assess(path,{"fixture","printer_firmware","2.0","o"}).indexed,"partial index cannot hide results");
        check(import_page(path,page({record(80000,m("cpe:2.3:o:fixture:printer_firmware:2.0:*:*:*:*:*:*:*"))})).changed==1,"insert below initial cursor");
        const auto built=prepare_product_index(path); if(!built.error.empty())throw std::runtime_error(built.error);
        check(built.ready&&built.processed==167,"resume and dirty low ID");
        const auto indexed_before=bytes(path);
        const auto new_first=assess(path,{"openbsd","openssh","9.2p1"});
        const auto new_second=assess(path,{"openbsd","openssh","9.2p1"},new_first.next);
        auto equal=[](const Assessment& a,const Assessment& b){if(a.rows.size()!=b.rows.size())return false;for(std::size_t i=0;i<a.rows.size();++i){const auto& x=a.rows[i];const auto& y=b.rows[i];if(x.id!=y.id||x.score!=y.score||x.criteria!=y.criteria||x.version_match!=y.version_match)return false;}return true;};
        check(new_first.indexed&&new_second.indexed&&equal(old_first,new_first)&&equal(old_second,new_second)&&new_second.examined<old_second.examined,"indexed parity, pagination and reduced work");
        const auto new_firmware=assess(path,{"fixture","printer_firmware","2.0","o"});check(new_firmware.indexed&&new_firmware.rows.size()==2&&new_firmware.examined==2,"indexed exact part and inserted low ID");
        const auto absent=assess(path,{"fixture","absent","2.0"});check(absent.indexed&&!absent.more&&absent.rows.empty()&&absent.examined==0,"indexed absent product");
        check(bytes(path)==indexed_before,"indexed assessment remains read-only");
        // A monotonic import changes one CVE and invalidates the index atomically.
        auto modified=record(92001,m("cpe:2.3:o:fixture:other_firmware:2.0:*:*:*:*:*:*:*"));
        const auto date_at=modified.find("2025-01-02");modified.replace(date_at,10,"2025-01-03");
        check(import_page(path,page({modified})).changed==1,"monotonic update");
        check(import_page(path,page({modified})).changed==0,"unchanged import");
        const auto stale=assess(path,{"fixture","printer_firmware","2.0","o"});check(!stale.indexed&&stale.rows.size()==1,"stale index falls back without old association");
        const auto refreshed=prepare_product_index(path);check(refreshed.error.empty()&&refreshed.ready&&refreshed.processed==1,"incremental refresh only changed CVE");
        check(assess(path,{"fixture","other_firmware","2.0","o"}).rows.size()==1,"new association indexed");
        execute(path,"DELETE FROM cves WHERE id='CVE-2025-80000';");
        check(!assess(path,{"fixture","printer_firmware","2.0","o"}).indexed,"delete invalidates");
        check(prepare_product_index(path).ready,"delete refresh");
        const auto gone=assess(path,{"fixture","printer_firmware","2.0","o"});check(gone.indexed&&gone.rows.empty()&&gone.examined==0,"deleted association removed");
        // Multiple matching criteria in one CVE still produce a single assessment candidate.
        check(import_page(path,page({record(94000,m(exact)+","+m(exact))})).changed==1,"duplicate criteria fixture");
        const auto dup_build=prepare_product_index(path);check(dup_build.ready&&dup_build.processed==1,"duplicate criteria refresh");
        const auto dup=assess(path,{"openbsd","openssh","9.2p1"},new_second.next);check(dup.indexed&&dup.rows.size()==1&&dup.rows[0].id=="CVE-2025-94000","deduplicate per product and CVE");
        auto reject=record(94000,m(exact),"OR","Rejected");reject.replace(reject.find("2025-01-02"),10,"2025-01-03");
        check(!import_page(path,page({reject,"{}"})).error.empty(),"bad import rollback");
        const auto after_rollback=assess(path,{"openbsd","openssh","9.2p1"},new_second.next);check(after_rollback.indexed&&after_rollback.rows.size()==1,"rolled back import leaves index current");
        check(import_page(path,page({reject})).changed==1,"rejected revision import");
        check(prepare_product_index(path).ready&&assess(path,{"openbsd","openssh","9.2p1"},new_second.next).rows.empty(),"rejected revision removed from index");
        execute(path,"VACUUM;");check(assess(path,{"fixture","other_firmware","2.0","o"}).rows.size()==1,"stable CVE ID survives VACUUM");
        execute(path,"DROP TRIGGER product_update_v1;");check(!assess(path,{"fixture","other_firmware","2.0","o"}).indexed&&!prepare_product_index(path).error.empty(),"incomplete schema fails safe");
        std::cout<<"Product index resumable build, exact parity, pagination, incremental import/delete, and stale fallback: PASS\n";
        std::cout<<"Synthetic continuation records examined: scan "<<old_second.examined<<", indexed "<<new_second.examined<<" (same "<<new_second.rows.size()<<" candidates)\n";
        std::filesystem::remove_all(dir); std::cout<<"Read-only CPE applicability, exact/range versions, conditional refusal, pagination and cancellation: PASS\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n'; std::filesystem::remove_all(dir); return 1;}
}
