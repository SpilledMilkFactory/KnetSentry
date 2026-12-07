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
namespace {
void check(bool ok,const char* msg){if(!ok) throw std::runtime_error(msg);}
std::string record(unsigned id,const std::string& match,const std::string& op="OR",const std::string& status="Analyzed",const std::string& config_extra=""){
    return "{\"cve\":{\"id\":\"CVE-2025-"+std::to_string(id)+"\",\"published\":\"2025-01-01T00:00:00.000\",\"lastModified\":\"2025-01-02T00:00:00.000\",\"vulnStatus\":\""+status+"\",\"descriptions\":[{\"lang\":\"en\",\"value\":\"Synthetic test\"}],\"configurations\":[{"+config_extra+"\"nodes\":[{\"operator\":\""+op+"\",\"cpeMatch\":["+match+"]}]}]}}";
}
std::string m(const std::string& criteria,const std::string& extra="",bool vulnerable=true){return "{\"criteria\":\""+criteria+"\",\"vulnerable\":"+(vulnerable?"true":"false")+extra+"}";}
std::string page(const std::vector<std::string>& rows){std::string s="{\"format\":\"NVD_CVE\",\"version\":\"2.0\",\"startIndex\":0,\"totalResults\":"+std::to_string(rows.size())+",\"resultsPerPage\":"+std::to_string(rows.size())+",\"vulnerabilities\":["; bool first=true; for(const auto& r:rows){if(!first) s+=','; first=false; s+=r;} s+="]}"; return s;}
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
        std::filesystem::remove_all(dir); std::cout<<"Read-only CPE applicability, exact/range versions, conditional refusal, pagination and cancellation: PASS\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n'; std::filesystem::remove_all(dir); return 1;}
}
