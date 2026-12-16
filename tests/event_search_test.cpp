// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "event_search.hpp"
#include "timeline.hpp"
#include <filesystem>
#include <chrono>
#include <iostream>
#include <fstream>
#include <stdexcept>
using namespace ks;
namespace {
void check(bool value,const char* why){if(!value)throw std::runtime_error(why);}
struct Lab {
    std::filesystem::path dir=std::filesystem::temp_directory_path()/("ks-event-search-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Lab(){check(std::filesystem::create_directory(dir),"lab");}
    ~Lab(){std::error_code ec;std::filesystem::remove_all(dir,ec);}
};
}
int main(){
    using namespace ks::explorer;
    try{
        Lab lab;std::string error;constexpr std::int64_t now=1797200000000LL;
        const auto logs_path=(lab.dir/"logs.sqlite").string(),asset_path=(lab.dir/"asset.sqlite").string(),audit_path=(lab.dir/"audit.sqlite").string(),software_path=(lab.dir/"software.sqlite").string(),missing_path=(lab.dir/"absent.sqlite").string();
        auto record=logs::parse("2026-01-01T00:00:00Z\thost\tssh\tauthentication\tfailure",logs::Format::endpoint).rows.at(0);
        logs::Stored stored{record,"lab",std::string(64,'a'),std::string(64,'b'),0,now,100,1};
        check(logs::retain(logs_path,{stored},now).added==1,"log fixture");
        assets::Observation asset{"D:fixture","10.77.0.20","02:00:00:00:00:20",{},"lease-a",assets::Kind::dhcp,0,0,0,now-1000,now-1000,now+1000,0};
        check(assets::append(asset_path,{asset},now,error),"asset fixture");check(audit::append(audit_path,audit::Kind::launch,now,0,error),"audit fixture");
        SoftwareRow software{now-1000,"inspection-a","10.77.0.20","TCP inspection",22,"Open","SSH","openbsd","openssh","9.2p1","not exported raw evidence"};check(save_software(software_path,"scope-a",{software},error),"software fixture");
        Request r;r.now=now;r.inputs={{Source::imported_log,logs_path,"logs",true},{Source::scoped_asset,asset_path,"assets",true},{Source::operational,audit_path,"journal",true},{Source::software,software_path,"software",true},{Source::history,missing_path,"missing",true},{Source::saved_packet,"","offline",false}};
        std::atomic_bool stop{false};auto result=search(r,stop);check(result.rows.size()==5&&result.coverage.size()==6,"mixed retained source query");check(!std::filesystem::exists(missing_path),"read never creates store");check(result.coverage.back().partial,"unavailable source status");
        const auto original=result.rows;const auto it=std::find_if(original.begin(),original.end(),[](const auto& e){return e.origin.source==Source::imported_log;});check(it!=original.end(),"log row locator");check(exact(result.rows,*it)!=nullptr,"exact record match");
        const auto receipt=timeline::ordered(result.rows,timeline::Clock::receipt);check(receipt.size()==2,"file-backed log receipt and finding only");
        check(timeline::related(result.rows,receipt.front()).indices.size()==1,"file-backed exact imported relationship");
        check(timeline::ordered(result.rows,timeline::Clock::observation).size()==5,"file-backed observation ordering");
        r.filter.rule="log.auth.failure";result=search(r,stop);check(result.rows.size()==1&&result.rows.front().origin.source==Source::imported_finding,"exact rule filter");
        r.policy.set(RuleId::log_auth_failure,false);check(search(r,stop).rows.empty(),"disabled derived finding");r.filter={};r.filter.mac=asset.mac;check(search(r,stop).rows.size()==1,"no IP-only MAC association");r.filter={};r.filter.port=22;check(search(r,stop).rows.size()==1,"exact software port");
        check(logs::clear(logs_path),"delete retained records");r.filter={};result=search(r,stop);check(exact(result.rows,*it)==nullptr&&result.rows.size()==3,"removed evidence not substituted");
        const auto wrong=(lab.dir/"wrong.sqlite").string();{std::ofstream file(wrong);file<<"not a database";}r.inputs={{Source::imported_log,wrong,"bad",true}};result=search(r,stop);check(result.rows.empty()&&result.coverage.front().partial,"invalid database partial");
        stop.store(true);check(search(r,stop).cancelled&&search(r,stop).rows.empty(),"cancelled results discarded");
        std::cout<<"PASS: mixed retained sources, absent/invalid/offline stores, exact recheck, policy filters and cancellation\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
