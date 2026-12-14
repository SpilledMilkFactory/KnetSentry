// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "asset_regressions.hpp"
#include <filesystem>
#include <sqlite3.h>
namespace {
void asset_db_regressions(const std::filesystem::path& directory){
    namespace a=ks::assets;
    const auto path=(directory/"assets.sqlite").string();
    constexpr std::int64_t at=1767225600000LL;
    const auto rows=asset_fixture(at);const auto now=at+600000;
    std::string error;
    asset_require(a::append(path,rows,now,error),"asset write");
    asset_require(a::append(path,rows,now,error),"idempotent repeated exact observations");
    a::Query q{{},{},{},now,now,0,{}};
    auto page=a::query(path,q);asset_require(page.error.empty()&&page.rows.size()==rows.size(),"asset read and dedup");
    q.scope=rows[0].scope;q.address=rows[0].address;q.vlan=0;q.at=at+30000;
    page=a::query(path,q);asset_require(page.rows.size()==1&&a::assess(page,q)==a::Association::single_claim,"read-time prior-only association");
    q.at=at+60000;page=a::query(path,q);asset_require(page.rows.size()==2&&a::assess(page,q)==a::Association::conflicting_claims,"durable conflict");
    q.at=at+120000;page=a::query(path,q);asset_require(page.rows.size()==3&&a::assess(page,q)==a::Association::single_claim,"software reference retained but not MAC claim");
    q.address.clear();q.mac=rows[1].mac;page=a::query(path,q);asset_require(page.rows.size()==2&&page.rows[0].address!=page.rows[1].address,"duplicate MAC separate addresses never merged");
    q.mac.clear();q.scope=rows[6].scope;q.address=rows[6].peer;q.vlan=30;page=a::query(path,q);asset_require(page.rows.size()==1&&page.rows[0].reference==rows[6].reference,"exact VLAN IPv6 peer and origin filter");
    q.vlan=20;page=a::query(path,q);asset_require(page.rows.size()==1&&page.rows[0].reference==rows[7].reference,"overlapping VLAN separation");
    auto bad=rows[0];bad.reference="bad";bad.expiry=bad.last;asset_require(!a::append(path,{rows[0],bad},now,error),"atomic invalid batch refusal");
    auto future=rows[0];future.first=future.last=now+1;future.expiry=now+2;asset_require(!a::append(path,{future},now,error),"future write refusal");
    asset_require(!a::append(path,std::vector<a::Observation>(a::batch_limit+1,rows[0]),now,error),"batch bound");
    sqlite3* db=nullptr;asset_require(sqlite3_open(path.c_str(),&db)==SQLITE_OK,"open asset fixture");
    const auto sql=[&](const char* statement){asset_require(sqlite3_exec(db,statement,nullptr,nullptr,nullptr)==SQLITE_OK,statement);};
    sql("BEGIN IMMEDIATE; UPDATE observations SET mac='02:00:00:00:00:99' WHERE reference='lease-a'");
    asset_require(!a::append(path,{rows[0]},now,error),"locked asset write refuses");sql("ROLLBACK");
    q={{},{},{},now,now,0,{}};asset_require(a::query(path,q).rows.size()==rows.size(),"rollback and invalid batches preserve rows");
    // Seed a bounded page and capacity in one transaction; avoid repeated physical writes.
    sql("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<4096) INSERT INTO observations(scope,address,mac,peer,reference,kind,vlan,protocol,directions,first_ms,last_ms,expiry_ms) SELECT 'D:quota','10.77.0.42','','','ref-'||x,4,0,0,0,1767225600000,1767225600000,0 FROM n");
    auto quota=rows[4];quota.reference="quota-last";asset_require(a::append(path,{quota},now,error),"asset row budget");
    sqlite3_stmt* stmt=nullptr;asset_require(sqlite3_prepare_v2(db,"SELECT count(*) FROM observations",-1,&stmt,nullptr)==SQLITE_OK&&sqlite3_step(stmt)==SQLITE_ROW&&sqlite3_column_int64(stmt,0)==static_cast<sqlite3_int64>(a::row_limit),"exact row limit");sqlite3_finalize(stmt);
    q.scope="D:quota";q.address="10.77.0.42";q.vlan=0;page=a::query(path,q);asset_require(page.rows.size()==a::page_limit&&page.more&&a::assess(page,q)==a::Association::incomplete,"bounded page refuses assessment");
    q.before=page.rows.back().id;const auto next=a::query(path,q);asset_require(next.rows.size()==a::page_limit&&next.rows.front().id<page.rows.back().id,"keyset pagination");
    asset_require(a::prune(path,now+a::age_ms+1,error),"expired rows prune");
    q={{},{},{},now+a::age_ms+1,now+a::age_ms+1,0,{}};asset_require(a::query(path,q).rows.empty(),"expired not returned");
    const auto unrelated=(directory/"unrelated-assets.sqlite").string();sqlite3* wrong=nullptr;asset_require(sqlite3_open(unrelated.c_str(),&wrong)==SQLITE_OK,"unrelated db create");asset_require(sqlite3_exec(wrong,"CREATE TABLE other(x)",nullptr,nullptr,nullptr)==SQLITE_OK,"unrelated db schema");sqlite3_close(wrong);asset_require(!a::append(unrelated,rows,now,error),"unrelated database refused");
    asset_require(a::append(path,rows,now,error)&&a::clear(path,error),"explicit clear");q={{},{},{},now,now,0,{}};asset_require(a::query(path,q).rows.empty(),"clear removes only observations");
    sqlite3_close(db);
}
}
