// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "operational_audit.hpp"
#include <sqlite3.h>
#include <stdexcept>
#include <filesystem>
namespace {
void audit_require(bool condition,const char* what) {if(!condition)throw std::runtime_error(what);}
void audit_regressions(const std::filesystem::path& directory) {
    namespace audit=ks::audit;
    const auto path=(directory/"audit.sqlite").string();
    constexpr std::int64_t now=1767225600000LL;
    std::string error;
    const std::string segment="capture-00000000-0000-4000-8000-000000000004.pcap";
    const std::string digest(64,'a');
    audit_require(audit::append(path,audit::Kind::launch,now,0,error),"append journal");
    audit_require(!audit::append(path,static_cast<audit::Kind>(999),now,0,error),"invalid journal kind");
    audit_require(!audit::append(path,audit::Kind::launch,now,-1,error),"negative detail");
    auto rows=audit::journal(path,0,error);
    audit_require(error.empty()&&rows.size()==1&&rows[0].kind==audit::Kind::launch,"initial journal read");
    const audit::Fingerprint fp{segment,digest,128,now,0,true,false,audit::Check::baseline};
    audit_require(audit::remember(path,fp,false,error)==audit::Result::refused,"verify absent baseline must refuse");
    audit_require(audit::remember(path,fp,true,error)==audit::Result::added,"create baseline");
    audit_require(audit::remember(path,fp,true,error)==audit::Result::match,"duplicate compare");
    auto altered=fp;altered.digest=std::string(64,'b');
    audit_require(audit::remember(path,altered,true,error)==audit::Result::modified,"mismatch retains baseline");
    auto fingerprints=audit::fingerprints(path,{},error);
    audit_require(error.empty()&&fingerprints.size()==1&&fingerprints[0].digest==digest&&fingerprints[0].check==audit::Check::modified&&fingerprints[0].legacy,"unchanged original digest");
    audit_require(audit::mark_unavailable(path,segment,audit::Check::missing,now,error),"missing status");
    audit_require(audit::mark_unavailable(path,segment,audit::Check::unavailable,now,error),"offline status");
    audit_require(audit::protect(path,segment,true,now,error),"protect raw");
    audit_require(!audit::forget(path,segment,now,error),"protected baseline refusal");
    audit_require(audit::protected_segments(path,error)==std::vector<std::string>{segment}&&error.empty(),"durable protection");
    audit_require(!audit::valid_segment("../"+segment)&&!audit::valid_segment(segment+".partial"),"safe locator");
    auto bad=fp;bad.digest="invalid";
    audit_require(audit::remember(path,bad,true,error)==audit::Result::refused,"invalid digest");
    audit_require(audit::record_import(path,{0,now,128,1,digest},error),"import receipt");
    audit_require(!audit::record_import(path,{0,now,128,0,digest},error),"invalid receipt kind");
    const auto imports=audit::imports(path,0,error);
    audit_require(error.empty()&&imports.size()==1&&imports[0].digest==digest,"receipt round trip");
    // A locked transaction must not partially commit the journal or overwrite a digest.
    sqlite3* db=nullptr;
    audit_require(sqlite3_open(path.c_str(),&db)==SQLITE_OK,"open fixture db");
    const auto sql=[&](const char* statement){audit_require(sqlite3_exec(db,statement,nullptr,nullptr,nullptr)==SQLITE_OK,statement);};
    sql("BEGIN IMMEDIATE; UPDATE fingerprints SET digest='interrupted';");
    audit_require(audit::remember(path,fp,true,error)==audit::Result::refused,"locked write refused");
    sql("ROLLBACK;");
    audit_require(audit::fingerprints(path,{},error)[0].digest==digest,"rollback preserves original digest");
    // Seed the budget boundary in one transaction to avoid thousands of physical writes.
    sql("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<4096) INSERT INTO journal(at_ms,kind,detail) SELECT 1767225600000,1,0 FROM n;");
    audit_require(audit::append(path,audit::Kind::shutdown,now,0,error),"journal bound append");
    sqlite3_stmt* stmt=nullptr;
    audit_require(sqlite3_prepare_v2(db,"SELECT count(*) FROM journal",-1,&stmt,nullptr)==SQLITE_OK&&sqlite3_step(stmt)==SQLITE_ROW&&sqlite3_column_int64(stmt,0)==audit::journal_limit,"journal count limit");sqlite3_finalize(stmt);
    audit_require(audit::append(path,audit::Kind::launch,now+audit::journal_age_ms+1,0,error),"journal age prune");
    audit_require(audit::journal(path,0,error).size()==1,"journal age bound");
    sql("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<4095) INSERT INTO fingerprints SELECT printf('capture-00000000-0000-4000-8001-%012x.pcap',x), printf('%064x',x),128,1767225600000,1767225600000,1,0,0 FROM n;");
    auto extra=fp;extra.segment="capture-00000000-0000-4000-8002-000000000001.pcap";
    audit_require(audit::remember(path,extra,true,error)==audit::Result::refused,"fingerprint quota refusal");
    sql("UPDATE fingerprints SET pinned=1 WHERE segment LIKE 'capture-00000000-0000-4000-8001-%' AND segment < 'capture-00000000-0000-4000-8001-000000000080.pcap';");
    audit_require(!audit::protect(path,"capture-00000000-0000-4000-8001-000000000080.pcap",true,now,error),"pin count quota");
    sql("UPDATE fingerprints SET pinned=0 WHERE segment<> 'capture-00000000-0000-4000-8000-000000000004.pcap';");
    sql("UPDATE fingerprints SET pinned=1,bytes=16777216 WHERE segment LIKE 'capture-00000000-0000-4000-8001-%' AND segment < 'capture-00000000-0000-4000-8001-000000000020.pcap';");
    sql("UPDATE fingerprints SET bytes=16777216 WHERE segment='capture-00000000-0000-4000-8000-000000000004.pcap';");
    audit_require(!audit::protect(path,"capture-00000000-0000-4000-8001-000000000080.pcap",true,now,error),"pin byte quota");
    sqlite3_close(db);
    audit_require(audit::protect(path,segment,false,now,error)&&audit::forget(path,segment,now,error),"explicit release and forget");
    audit_require(audit::remember(path,extra,true,error)==audit::Result::added,"quota recovery");
    const auto unrelated=(directory/"unrelated-audit.sqlite").string();
    audit_require(sqlite3_open(unrelated.c_str(),&db)==SQLITE_OK,"unrelated fixture");sql("CREATE TABLE unrelated(x);");sqlite3_close(db);
    audit_require(!audit::append(unrelated,audit::Kind::launch,now,0,error),"refuse unrelated schema");
}
}
