// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "notice_model.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
namespace {void check(bool ok,const char* reason){if(!ok)throw std::runtime_error(reason);}struct Lab{std::filesystem::path dir=std::filesystem::temp_directory_path()/("ks-notice-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));Lab(){check(std::filesystem::create_directory(dir),"lab");}~Lab(){std::error_code ec;std::filesystem::remove_all(dir,ec);}};}
int main(){using namespace ks;using namespace ks::notices;try{
    Lab lab;std::string error;constexpr std::int64_t now=1797300000000LL;const auto path=(lab.dir/"audit.sqlite").string();
    check(audit::append(path,audit::Kind::launch,now,0,error),"existing audit schema");std::int64_t high{};
    check(load(path,now,error,&high).empty()&&error.empty()&&high==0,"legacy database read only");
    Model model;auto change=model.publish(Kind::catalog_completed,now,0);check(change&&save(path,change->row,true,now,error),"persist generic");
    check(!save(path,change->row,true,now,error),"duplicate ID not overwritten");
    auto changed=change->row;changed.read=true;changed.acknowledged=true;check(save(path,changed,false,now,error),"durable acknowledgement");
    auto rows=load(path,now,error,&high);check(error.empty()&&rows.size()==1&&rows[0].acknowledged&&high==changed.id,"restart read state");
    auto live=changed;live.kind=Kind::live_review;check(!save(path,live,true,now,error),"temporary persistence rejected");
    auto wrong=changed;wrong.first++;wrong.last++;check(!remove(path,wrong,error),"stale identity cannot clear");
    check(remove(path,changed,error)&&load(path,now,error,&high).empty()&&error.empty()&&high==changed.id,"clear / highwater retained");
    check(audit::journal(path,0,error).size()==1,"audit unaffected");
    for(std::size_t i=0;i<capacity+2;++i){const auto id=static_cast<std::int64_t>(i)+2;check(save(path,{id,now,now,1,Kind::index_completed,false,false},true,now,error),"bounded durable insert");}
    rows=load(path,now,error,&high);check(error.empty()&&rows.size()==capacity&&rows.front().id==4,"durable capacity");
    check(load(path,now+age_ms+1,error,&high).empty()&&error.empty(),"expired notices excluded");
    check(save(path,{high+1,now+age_ms+1,now+age_ms+1,1,Kind::index_fault,false,false},true,now+age_ms+1,error),"prune at append");
    check(load(path,now,error).size()==1,"expired rows physically pruned");
    const auto missing=(lab.dir/"missing.sqlite").string();check(load(missing,now,error).empty()&&!error.empty()&&!std::filesystem::exists(missing),"missing read never creates");
    const auto invalid=(lab.dir/"invalid.sqlite").string();{std::ofstream out(invalid);out<<"invalid";}check(!save(invalid,changed,true,now,error),"invalid schema refused");
    std::cout<<"PASS: additive audit store, lifecycle, capacity, expiry, invalid/missing store and privacy refusal\n";
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
