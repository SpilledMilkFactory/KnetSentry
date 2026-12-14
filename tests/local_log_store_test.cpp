// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "local_log_store.hpp"
#include <sqlite3.h>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
namespace {
void check(bool v,const char* why){if(!v)throw std::runtime_error(why);}
struct Lab {
    std::filesystem::path dir=std::filesystem::temp_directory_path()/("ks-log-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Lab(){check(std::filesystem::create_directory(dir),"private test folder");}
    ~Lab(){std::error_code ec;std::filesystem::remove_all(dir,ec);}
};
}
int main(){
    using namespace ks::logs;
    try {
        Lab lab;const auto path=(lab.dir/"logs.sqlite").string();constexpr std::int64_t now=1797200000000LL;
        auto record=parse("2026-01-01T00:00:00Z\thost\tssh\tauthentication\tfailure",Format::endpoint).rows.at(0);
        Stored row{record,"lab",std::string(64,'a'),std::string(64,'b'),0,now,100,1};
        check(!std::filesystem::exists(path),"no DB before retention");
        auto result=retain(path,{row},now);check(result.added==1&&result.error.empty(),"retention");
        result=retain(path,{row},now);check(result.duplicate==1&&result.added==0&&result.error.empty(),"dedup");
        auto second=row;second.occurrence=2;second.record.line=2;
        result=retain(path,{row,second},now);check(result.added==1&&result.duplicate==1,"duplicate occurrence preserved");
        auto other=row;other.scope="other";check(retain(path,{other},now).added==1,"scope separation");
        auto invalid=row;invalid.record.sender="bad\nname";check(!retain(path,{invalid},now).error.empty(),"invalid row refusal");
        auto page=read(path,0,now);check(page.rows.size()==3&&!page.more&&page.rows.front().scope=="other"&&page.rows.back().record.event_ms==record.event_ms,"restart/read provenance");
        // One bounded database, no large files or disk filling.
        for(unsigned batch=0;batch<4;++batch){std::vector<Stored> rows;for(unsigned i=0;i<1000;++i){auto v=row;v.scope="batch-"+std::to_string(batch);v.record.line=i+1;v.occurrence=i+1;rows.push_back(v);}check(retain(path,rows,now).added==1000,"bounded batch");}
        page=read(path,0,now);check(page.rows.size()==200&&page.more,"page limit");
        auto older=read(path,page.rows.back().id,now);check(older.rows.size()==200&&older.rows.front().id<page.rows.back().id,"keyset paging");
        std::vector<Stored> overflow;for(unsigned i=0;i<100;++i){auto v=row;v.scope="overflow";v.record.line=i+1;v.occurrence=i+1;overflow.push_back(v);}
        check(!retain(path,overflow,now).error.empty()&&read(path,0,now).rows.front().id==page.rows.front().id,"capacity rollback");
        sqlite3* db=nullptr;check(sqlite3_open(path.c_str(),&db)==SQLITE_OK,"open test db");check(sqlite3_exec(db,"BEGIN IMMEDIATE",nullptr,nullptr,nullptr)==SQLITE_OK,"test lock");check(!retain(path,{row},now).error.empty(),"locked store refusal");sqlite3_exec(db,"ROLLBACK",nullptr,nullptr,nullptr);sqlite3_close(db);
        check(read(path,0,now+age_ms+1).rows.empty(),"expired rows not shown");check(prune(path,now+age_ms+1)&&read(path,0,now).rows.empty(),"age prune");
        check(retain(path,{row},now).added==1&&clear(path)&&read(path,0,now).rows.empty(),"clear and reopen");
        const auto wrong=(lab.dir/"wrong.sqlite").string();check(sqlite3_open(wrong.c_str(),&db)==SQLITE_OK,"foreign db");check(sqlite3_exec(db,"CREATE TABLE foreign_data(x)",nullptr,nullptr,nullptr)==SQLITE_OK,"foreign schema");sqlite3_close(db);
        check(!retain(wrong,{row},now).error.empty()&&!clear(wrong),"unrelated database refusal");
        std::cout<<"Local log store: dedup, provenance, keyset paging, atomic capacity, lock, age, clear and unrelated schema PASS\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
