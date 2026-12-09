// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage_db.hpp"
#include "software_history.hpp"
#include <filesystem>
#include <iostream>
#include <cstdlib>
#include <chrono>
#include <sqlite3.h>
#include <string_view>
namespace {
void check(bool value) { if (!value) std::abort(); }
}
int main() {
    namespace fs = std::filesystem;
    const auto path = fs::temp_directory_path() / ("ks-db-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    check(fs::create_directory(path));
    const auto db = (path / "inventory.sqlite").string();
    std::string error;
    check(ks::save_snapshot(db, "a", {100, "old"}, 0, error));
    check(ks::save_snapshot(db, "b", {200, "other"}, 0, error));
    check(ks::save_snapshot(db, "a", {300, "new"}, 0, error));
    check(ks::save_snapshot(db, "a", {150, "stale"}, 0, error));
    const auto latest = ks::load_snapshot(db, "a", error);
    check(latest && latest->data == "new" && latest->time == 300);
    check(ks::save_snapshot(db, "c", {400, "third"}, 250, error));
    check(!ks::load_snapshot(db, "b", error));
    check(ks::load_snapshot(db, "a", error).has_value());
    check(!ks::save_snapshot((path / "missing" / "db").string(), "a", {500,"x"}, 0, error));
    check(!ks::save_snapshot(db, "a", {500, std::string(2*1024*1024+1,'x')}, 0, error));
    check(ks::prune_snapshots(db, 350, error));
    check(!ks::load_snapshot(db, "a", error));
    check(ks::load_snapshot(db, "c", error).has_value());
    sqlite3* readonly = nullptr;
    check(sqlite3_open_v2(db.c_str(), &readonly, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
    sqlite3_stmt* integrity = nullptr;
    check(sqlite3_prepare_v2(readonly, "PRAGMA integrity_check", -1, &integrity, nullptr) == SQLITE_OK);
    check(sqlite3_step(integrity) == SQLITE_ROW);
    const auto* result = sqlite3_column_text(integrity, 0);
    check(result && std::string_view(reinterpret_cast<const char*>(result)) == "ok");
    check(sqlite3_step(integrity) == SQLITE_DONE);
    check(sqlite3_finalize(integrity) == SQLITE_OK);
    check(sqlite3_close(readonly) == SQLITE_OK);
    std::cout << "SQLite read-only integrity_check: ok\n";
    const auto history=(path / "software.sqlite").string();
    const ks::SoftwareRow first{100,"scan-a-22","10.77.0.2","TCP inspection",22,"Open","SSH","openbsd","openssh","9.2p1","Synthetic SSH banner"};
    auto newer=first;newer.at=200;newer.id="scan-b-22";newer.address="10.77.0.3";newer.version="9.3p1";
    check(ks::save_software(history,"scoped-mac-a",{first},error));
    check(ks::save_software(history,"scoped-mac-a",{newer},error));
    auto page=ks::load_software(history,"scoped-mac-a",{},0);
    check(page.error.empty()&&page.rows.size()==2&&page.rows.front().version=="9.3p1"&&page.rows.back().version=="9.2p1"&&page.rows.front().address=="10.77.0.3");
    check(ks::load_software(history,"scoped-mac-b",{},0).rows.empty());
    auto rollback=newer;rollback.id="new-before-conflict";
    check(!ks::save_software(history,"scoped-mac-a",{rollback,newer},error));
    check(ks::load_software(history,"scoped-mac-a",{},0).rows.size()==2);
    auto malformed=newer;malformed.id="malformed";malformed.evidence=std::string(256*1024+1,'x');
    check(!ks::save_software(history,"scoped-mac-a",{malformed},error));
    malformed=newer;malformed.outcome="Refused";check(!ks::save_software(history,"scoped-mac-a",{malformed},error));
    check(!ks::save_software((path/"missing"/"software.sqlite").string(),"scoped-mac-a",{first},error));
    const ks::SoftwareRow dns{300,"browse-a","10.77.0.3","DNS-SD",0,"Partial / unavailable","DNS-SD",{},{},{},"Synthetic printer advertisement"};
    check(ks::save_software(history,"scoped-mac-a",{dns},error));
    page=ks::load_software(history,"scoped-mac-a",{},0,{"openbsd","openssh"});check(page.error.empty()&&page.rows.size()==2);
    check(ks::load_software(history,"scoped-mac-a",{},0,{"openbsd",""}).error.size()>0);
    std::vector<ks::SoftwareRow> batch;
    for(int i=0;i<45;++i){auto entry=newer;entry.at=400;entry.id="scan-c-"+std::to_string(100+i);batch.push_back(entry);}
    check(ks::save_software(history,"scoped-mac-a",batch,error));
    page=ks::load_software(history,"scoped-mac-a",{},0);check(page.rows.size()==20&&page.more&&page.rows.front().id=="scan-c-144");
    const auto cursor=ks::SoftwareCursor{page.rows.back().at,page.rows.back().id};
    page=ks::load_software(history,"scoped-mac-a",cursor,0);check(page.rows.size()==20&&page.more&&page.rows.front().id=="scan-c-124");
    page=ks::load_software(history,"scoped-mac-a",{page.rows.back().at,page.rows.back().id},0);check(page.rows.size()==8&&!page.more);
    check(ks::load_software(history,"scoped-mac-a",{},350).rows.front().at==400);
    check(ks::prune_software(history,350,error));
    page=ks::load_software(history,"scoped-mac-a",{400,"scan-c-100"},0);check(page.rows.empty()&&page.error.empty());
    std::cout << "Historical software atomic batches, versions, address changes, isolation, exact product filter, pagination and retention: PASS\n";
    const auto ledger=(path/"capture_sessions.sqlite").string();
    check(ks::save_snapshot(ledger,"session:a",{100,"active"},0,error,true));
    check(ks::save_snapshot(ledger,"segment:capture-a.pcap",{110,"session:a"},0,error,true));
    // Wall clock rollback must not lose a session's final state.
    check(ks::save_snapshot(ledger,"session:a",{90,"stopped"},0,error,true));
    check(ks::save_snapshot(ledger,"session:b",{120,"active"},0,error,true));
    auto recent=ks::recent_capture_sessions(ledger,0,error);
    check(error.empty()&&recent.size()==2&&recent.front().data=="active"&&recent.back().data=="stopped");
    check(ks::load_snapshot(ledger,"segment:capture-a.pcap",error)->data=="session:a");
    check(ks::recent_capture_sessions(ledger,100,error).size()==1);
    for(int i=0;i<25;++i) check(ks::save_snapshot(ledger,"session:fixture-"+std::to_string(i),{200+i,"fixture"},0,error,true));
    check(ks::recent_capture_sessions(ledger,0,error).size()==20);
    check(ks::prune_snapshots(ledger,200,error)&&!ks::load_snapshot(ledger,"segment:capture-a.pcap",error));
    check(ks::recent_capture_sessions((path/"missing.sqlite").string(),0,error).empty()&&!error.empty());
    check(!fs::exists(path/"missing.sqlite"));
    std::cout << "Capture checkpoint replacement, segment linkage, bounded history and read-only refusal: PASS\n";
    fs::remove_all(path);
    std::cout << "SQLite snapshot persistence, monotonic replacement, retention and write refusal: PASS\n";
}
