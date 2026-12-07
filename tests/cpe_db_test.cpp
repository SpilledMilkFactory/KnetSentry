// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "cpe_db.hpp"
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
        std::filesystem::remove_all(dir); std::cout<<"CPE atomic import, deprecation, source retention, literal search, pagination and version-free selection: PASS\n";
    } catch(const std::exception& e) {std::cerr<<e.what()<<'\n'; std::filesystem::remove_all(dir); return 1;}
}
