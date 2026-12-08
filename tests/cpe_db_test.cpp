// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "cpe_db.hpp"
#include "cpe_match.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
namespace {
void check(bool ok,const char* message) {if(!ok) throw std::runtime_error(message);}
std::string record(int number,const std::string& name,const std::string& modified="2025-01-02T00:00:00.000",bool deprecated=false) {
    std::string id="00000000-0000-4000-8000-"; const auto suffix=std::to_string(number); id.append(12-suffix.size(),'0'); id+=suffix;
    std::string s="{\"cpe\":{\"cpeNameId\":\""; s+=id; s+="\",\"cpeName\":\""; s+=name; s+="\",\"created\":\"2025-01-01T00:00:00.000\",\"lastModified\":\""; s+=modified; s+="\",\"deprecated\":"; s+=deprecated?"true":"false"; s+=",\"titles\":[{\"lang\":\"en\",\"title\":\"Fixture Color Printer Firmware\"}],\"refs\":[]}}"; return s;
}
std::string page(const std::string& records,int n,int start=0,int total=-1) {
    std::string s="{\"format\":\"NVD_CPE\",\"version\":\"2.0\",\"startIndex\":"; s+=std::to_string(start); s+=",\"resultsPerPage\":"; s+=std::to_string(n); s+=",\"totalResults\":"; s+=std::to_string(total<0?n:total); s+=",\"products\":["; s+=records; s+="]}"; return s;
}
std::string bytes(const std::filesystem::path& path) {std::ifstream file(path,std::ios::binary); return {std::istreambuf_iterator<char>(file),{}};}
}
int main() {
    const auto dir=std::filesystem::temp_directory_path()/ ("ks-cpe-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    try {
        using namespace ks::cpe;
        check(std::filesystem::create_directory(dir),"temporary directory"); const auto path=(dir/"cpe.sqlite").string();
        const std::string name="cpe:2.3:o:fixture:printer_firmware:2.0:*:*:*:*:*:*:*";
        const auto initial=page(record(1,name),1,0,2); auto r=import_page(path,initial,0,100);
        if(!r.error.empty()) throw std::runtime_error(r.error);
        check(r.changed==1&&r.next==1&&r.total==2,"commit and continuation");
        check(import_page(path,initial).changed==0,"idempotence");
        check(import_page(path,page(record(1,name,"2025-01-01T00:00:00.000"),1)).changed==0,"older rejected");
        check(!import_page(path,initial,1,100).error.empty(),"offset refusal");
        check(!import_page(path,page("",0,1,2),1,100).error.empty(),"stalled page refusal");
        check(!import_page(path,page(record(2,name)+","+record(3,"invalid"),2)).error.empty(),"malformed atomic page");
        check(search(path,"").count==1,"rollback");
        check(import_page(path,page(record(1,name,"2025-01-03T00:00:00.000",true),1)).changed==1,"deprecation update");
        auto found=search(path,"COLOR printer fixture"); check(found.error.empty()&&found.rows.size()==1&&found.rows[0].status=="Deprecated"&&found.rows[0].score==name,"literal term intersection and deprecation");
        check(search(path,"%' OR 1=1").rows.empty(),"literal search, not SQL");
        std::string error; const auto before=bytes(path); check(detail(path,found.rows[0].id,error).find("\"refs\"")!=std::string::npos&&error.empty(),"original source record");
        check(bytes(path)==before,"read-only searches");
        check(!search((dir/"missing.sqlite").string(),"").error.empty()&&!std::filesystem::exists(dir/"missing.sqlite"),"missing catalog not created on search");
        check(!import_page(path,"{\"format\":\"NVD_CVE\",\"version\":\"2.0\",\"vulnerabilities\":[]}").error.empty(),"wrong source format refusal");
        const auto choice=selection(name); check(choice&&choice->part=="o"&&choice->vendor=="fixture"&&choice->name=="printer_firmware"&&choice->version.empty(),"dictionary never supplies installed version");
        check(!selection("cpe:2.3:o:*:printer:2.0:*:*:*:*:*:*:*"),"wildcard vendor refused");
        check(!selection("cpe:2.3:o:fixture:printer\\:special:2.0:*:*:*:*:*:*:*"),"escaped product not selectable");
        check(!selection("cpe:2.3:x:fixture:printer:2.0:*:*:*:*:*:*:*"),"invalid part refused");
        std::string many; for(int i=2;i<=105;++i) {if(!many.empty()) many+=','; many+=record(i,name);}
        check(import_page(path,page(many,104)).changed==104,"many entries");
        found=search(path,""); check(found.rows.size()==100&&found.more&&found.count==105,"bounded first page");
        const auto last=search(path,"",found.rows.back().id); check(last.rows.size()==5&&!last.more&&last.rows.front().id>found.rows.back().id,"keyset continuation");
        check(!import_page(path,page(record(106,name,"2025-02-30T00:00:00.000"),1)).error.empty(),"invalid timestamp");
        const auto match_path=(dir/"cpe_match.sqlite").string();
        const std::string mid="00000000-0000-4000-8000-000000000010";
        const std::string match_record=R"JSON({"matchString":{"matchCriteriaId":"00000000-0000-4000-8000-000000000010","created":"2025-01-01T00:00:00.000","lastModified":"2025-01-02T00:00:00.000","cpeLastModified":"2025-01-02T00:00:00.000","status":"Active","criteria":"cpe:2.3:o:fixture:printer_firmware:*:*:*:*:*:*:*:*","versionStartIncluding":"1.0","versionEndExcluding":"3.0","matches":[{"cpeName":"cpe:2.3:o:fixture:printer_firmware:2.0:*:*:*:*:*:*:*","cpeNameId":"00000000-0000-4000-8000-000000000001"}]}})JSON";
        auto match_page=[](const std::string& data,int n,int start=0,int total=-1){return "{\"format\":\"NVD_CPEMatchString\",\"version\":\"2.0\",\"startIndex\":"+std::to_string(start)+",\"resultsPerPage\":"+std::to_string(n)+",\"totalResults\":"+std::to_string(total<0?n:total)+",\"matchStrings\":["+data+"]}";};
        const auto mi=ks::cpe_match::import_page(match_path,match_page(match_record,1,0,2),0,10);
        check(mi.error.empty()&&mi.changed==1&&mi.next==1&&mi.total==2,"Match Criteria import and continuation");
        check(ks::cpe_match::import_page(match_path,match_page(match_record,1)).changed==0,"Match Criteria duplicate");
        const auto mf=ks::cpe_match::search(match_path,"printer_firmware");
        check(mf.error.empty()&&mf.rows.size()==1&&mf.rows[0].id==mid&&mf.rows[0].status=="Active"&&mf.rows[0].description=="Dictionary links: 1","Match Criteria search and association count");
        check(ks::cpe_match::search(match_path,"%' OR 1=1").rows.empty(),"literal match search");
        const auto match_bytes=bytes(match_path);
        const auto md=ks::cpe_match::detail(match_path,mid,error);
        check(error.empty()&&md.find("versionStartIncluding")!=std::string::npos&&md.find("00000000-0000-4000-8000-000000000001")!=std::string::npos,"retained source range and CPE dictionary UUID");
        check(bytes(match_path)==match_bytes,"read-only Match Criteria query");
        const auto dict_before=bytes(path); const auto ctx=ks::cpe_match::dictionary_context(md,path);
        check(ctx.find("Local dictionary entry: Deprecated")!=std::string::npos&&ctx.find(name)!=std::string::npos,"exact dictionary UUID/name and deprecation cross-reference");
        check(bytes(path)==dict_before,"cross-reference does not mutate dictionary");
        check(ks::cpe_match::dictionary_context(md,(dir/"missing_match.sqlite").string()).find("unavailable")!=std::string::npos&&!std::filesystem::exists(dir/"missing_match.sqlite"),"missing dictionary explicitly unavailable");
        auto revised=match_record; revised.replace(revised.find("cpeLastModified\":\"2025-01-02")+18,10,"2025-01-03");
        const auto updated=ks::cpe_match::import_page(match_path,match_page(revised,1));
        check(updated.error.empty()&&updated.changed==1,"relationship-only revision");
        check(ks::cpe_match::import_page(match_path,match_page(match_record,1)).changed==0,"old relationship does not roll back newer data");
        auto inactive=revised; inactive.replace(inactive.find("lastModified\":\"2025-01-02")+15,10,"2025-01-04");inactive.replace(inactive.find("Active"),6,"Inactive");
        check(ks::cpe_match::import_page(match_path,match_page(inactive,1)).changed==1,"inactive update");
        check(ks::cpe_match::search(match_path,mid).rows[0].status=="Inactive","inactive status retained");
        auto malformed=match_record;malformed.replace(malformed.find("00000000-0000-4000-8000-000000000001"),36,"invalid");
        auto second=match_record;second.replace(second.find(mid),36,"00000000-0000-4000-8000-000000000011");
        check(!ks::cpe_match::import_page(match_path,match_page(second+","+malformed,2)).error.empty()&&ks::cpe_match::search(match_path,"").count==1,"malformed dictionary association rolls back page");
        check(!ks::cpe_match::import_page(match_path,match_page(match_record,1),1,10).error.empty(),"Match Criteria offset refusal");
        check(!ks::cpe_match::import_page(match_path,initial).error.empty(),"wrong catalog format refusal");
        check(!ks::cpe_match::search((dir/"missing_match.sqlite").string(),"").error.empty()&&!std::filesystem::exists(dir/"missing_match.sqlite"),"no missing catalog creation on read");
        std::cout<<"Match Criteria atomic import, UUID/range/association provenance, monotonic relationship updates, and offline search: PASS\n";
        check(ks::cve::sync_checkpoint(path,true).error.empty()&&ks::cve::sync_checkpoint(path,true).utc.empty(),"CPE has independent missing checkpoint");
        check(ks::cve::save_sync_checkpoint(path,true,"2025-01-05T12:00:00Z").empty(),"CPE checkpoint save");
        check(ks::cve::sync_checkpoint(path,true).utc=="2025-01-05T12:00:00.000000","CPE checkpoint persisted");
        check(!ks::cve::sync_checkpoint(path,false).error.empty()&&!ks::cve::sync_checkpoint(match_path,true).error.empty(),"catalog type isolation");
        check(import_page(path,page(record(106,name,"2025-01-06T00:00:00.000"),1)).changed==1&&ks::cve::sync_checkpoint(path,true).utc=="2025-01-05T12:00:00.000000","CPE page import cannot advance sync checkpoint");
        std::cout<<"Independent CPE sync checkpoint and partial import isolation: PASS\n";
        std::filesystem::remove_all(dir); std::cout<<"CPE atomic import, deprecation, source retention, literal search, pagination and version-free selection: PASS\n";
    } catch(const std::exception& e) {std::cerr<<e.what()<<'\n'; std::filesystem::remove_all(dir); return 1;}
}
