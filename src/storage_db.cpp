// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage_db.hpp"
#include <sqlite3.h>
#include <memory>
#include <chrono>
namespace ks {
namespace {
using Db = std::unique_ptr<sqlite3, decltype(&sqlite3_close)>;
using Stmt = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;
Db open(const std::string& path, int flags, std::string& error) {
    sqlite3* raw = nullptr;
    const int rc = sqlite3_open_v2(path.c_str(), &raw, flags | SQLITE_OPEN_NOFOLLOW, nullptr);
    Db db(raw, sqlite3_close);
    if (rc != SQLITE_OK) { error = raw ? sqlite3_errmsg(raw) : "Cannot open SQLite"; return Db(nullptr, sqlite3_close); }
    sqlite3_busy_timeout(raw, 100);
    sqlite3_limit(raw, SQLITE_LIMIT_LENGTH, 4 * 1024 * 1024);
    return db;
}
bool exec(sqlite3* db, const char* sql, std::string& error) {
    if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK) return true;
    error = sqlite3_errmsg(db); return false;
}
Stmt prepare(sqlite3* db, const char* sql, std::string& error) {
    sqlite3_stmt* raw = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &raw, nullptr) != SQLITE_OK) error = sqlite3_errmsg(db);
    return Stmt(raw, sqlite3_finalize);
}
bool bind_text(sqlite3_stmt* s, int i, const std::string& value) {
    return sqlite3_bind_text(s, i, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT) == SQLITE_OK;
}
}
bool save_snapshot(const std::string& path, const std::string& scope, const Snapshot& value,
                   std::int64_t cutoff, std::string& error, bool replace_older) {
    error.clear();
    if (scope.empty() || scope.size() > 1024 || value.data.size() > 2 * 1024 * 1024 || value.time <= 0) { error = "Snapshot exceeds bounds"; return false; }
    auto db = open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, error);
    if (!db) return false;
    if (!exec(db.get(), "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS inventory(scope TEXT PRIMARY KEY, updated INTEGER NOT NULL, snapshot TEXT NOT NULL); BEGIN IMMEDIATE;", error)) return false;
    auto stmt = prepare(db.get(), replace_older ? "INSERT INTO inventory VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET updated=excluded.updated,snapshot=excluded.snapshot" : "INSERT INTO inventory VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET updated=excluded.updated,snapshot=excluded.snapshot WHERE excluded.updated>=inventory.updated", error);
    bool ok = stmt && bind_text(stmt.get(), 1, scope) && sqlite3_bind_int64(stmt.get(), 2, value.time) == SQLITE_OK && bind_text(stmt.get(), 3, value.data) && sqlite3_step(stmt.get()) == SQLITE_DONE;
    stmt.reset();
    if (ok && cutoff > 0) {
        stmt = prepare(db.get(), "DELETE FROM inventory WHERE updated < ?", error);
        ok = stmt && sqlite3_bind_int64(stmt.get(), 1, cutoff) == SQLITE_OK && sqlite3_step(stmt.get()) == SQLITE_DONE;
        stmt.reset();
    }
    if (!ok) { if (error.empty()) error = sqlite3_errmsg(db.get()); return false; }
    return exec(db.get(), "COMMIT", error);
}
std::vector<ScopedSnapshot> explore_inventory(const std::string& path,std::int64_t cutoff,std::int64_t through,bool& partial,std::string& error){
    partial=false;error.clear();std::vector<ScopedSnapshot> rows;auto db=open(path,SQLITE_OPEN_READONLY,error);if(!db)return rows;
    sqlite3_db_config(db.get(),SQLITE_DBCONFIG_DEFENSIVE,1,nullptr);sqlite3_db_config(db.get(),SQLITE_DBCONFIG_TRUSTED_SCHEMA,0,nullptr);
    auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(250);
    sqlite3_progress_handler(db.get(),1000,[](void* ptr){return std::chrono::steady_clock::now()>=*static_cast<std::chrono::steady_clock::time_point*>(ptr)?1:0;},&deadline);
    auto stmt=prepare(db.get(),"SELECT scope,updated,snapshot FROM inventory WHERE updated>=? AND updated<=? ORDER BY updated DESC,scope DESC LIMIT 5",error);
    if(!stmt||sqlite3_bind_int64(stmt.get(),1,cutoff)!=SQLITE_OK||sqlite3_bind_int64(stmt.get(),2,through)!=SQLITE_OK){if(error.empty())error="Inventory query failed";return {};}
    int rc;while((rc=sqlite3_step(stmt.get()))==SQLITE_ROW){
        const auto* scope=sqlite3_column_text(stmt.get(),0);const auto* data=sqlite3_column_text(stmt.get(),2);const auto at=sqlite3_column_int64(stmt.get(),1);
        const auto scope_bytes=sqlite3_column_bytes(stmt.get(),0),data_bytes=sqlite3_column_bytes(stmt.get(),2);
        if(!scope||!data||at<=0||scope_bytes<1||scope_bytes>1024||data_bytes<1||data_bytes>2*1024*1024){error="Invalid inventory snapshot";return {};}
        if(rows.size()==4){partial=true;return rows;}
        rows.push_back({std::string(reinterpret_cast<const char*>(scope),static_cast<std::size_t>(scope_bytes)),{at,std::string(reinterpret_cast<const char*>(data),static_cast<std::size_t>(data_bytes))}});
    }
    if(rc!=SQLITE_DONE){error=sqlite3_errmsg(db.get());return {};}return rows;
}
bool prune_snapshots(const std::string& path, std::int64_t cutoff, std::string& error) {
    error.clear(); if (cutoff <= 0) return true;
    auto db = open(path, SQLITE_OPEN_READWRITE, error); if (!db) return false;
    auto stmt = prepare(db.get(), "DELETE FROM inventory WHERE updated < ?", error);
    if (stmt && sqlite3_bind_int64(stmt.get(), 1, cutoff) == SQLITE_OK && sqlite3_step(stmt.get()) == SQLITE_DONE) return true;
    if (error.empty()) error = sqlite3_errmsg(db.get());
    return false;
}
std::optional<Snapshot> load_snapshot(const std::string& path, const std::string& scope, std::string& error) {
    error.clear();
    if (scope.empty() || scope.size() > 1024) { error = "Invalid scope"; return {}; }
    auto db = open(path, SQLITE_OPEN_READONLY, error);
    if (!db) return {};
    auto stmt = prepare(db.get(), "SELECT updated,snapshot FROM inventory WHERE scope=?", error);
    if (!stmt || !bind_text(stmt.get(), 1, scope)) return {};
    const int rc = sqlite3_step(stmt.get());
    if (rc == SQLITE_DONE) return {};
    if (rc != SQLITE_ROW) { error = sqlite3_errmsg(db.get()); return {}; }
    const int size = sqlite3_column_bytes(stmt.get(), 1);
    const auto* text = sqlite3_column_text(stmt.get(), 1);
    if (!text || size < 0 || size > 2 * 1024 * 1024) { error = "Invalid snapshot"; return {}; }
    return Snapshot{sqlite3_column_int64(stmt.get(), 0), std::string(reinterpret_cast<const char*>(text), static_cast<std::size_t>(size))};
}
std::vector<std::string> segment_scopes_for_session(const std::string& path, const std::string& session_id, std::string& error) {
    error.clear(); std::vector<std::string> rows;
    if (session_id.size() != 36u) { error = "Invalid session identity"; return rows; }
    auto db = open(path, SQLITE_OPEN_READONLY, error); if (!db) return rows;
    sqlite3_db_config(db.get(), SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr); sqlite3_db_config(db.get(), SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
    sqlite3_progress_handler(db.get(), 1000, [](void* ptr) { return std::chrono::steady_clock::now() >= *static_cast<std::chrono::steady_clock::time_point*>(ptr) ? 1 : 0; }, &deadline);
    auto stmt = prepare(db.get(), "SELECT scope FROM inventory WHERE scope LIKE 'segment:%' AND json_valid(snapshot) AND json_extract(snapshot,'$.session_id')=? ORDER BY updated DESC LIMIT 3", error);
    if (!stmt || !bind_text(stmt.get(), 1, session_id)) { if (error.empty()) error = "Provenance query failed"; return {}; }
    int rc; while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW) {
        const auto* scope = sqlite3_column_text(stmt.get(), 0); const auto size = sqlite3_column_bytes(stmt.get(), 0);
        if (!scope || size < 1 || size > 1024) { error = "Invalid inventory scope"; return {}; }
        rows.emplace_back(reinterpret_cast<const char*>(scope), static_cast<std::size_t>(size));
    }
    if (rc != SQLITE_DONE) { error = sqlite3_errmsg(db.get()); return {}; }
    return rows;
}
std::vector<Snapshot> recent_capture_sessions(const std::string& path, std::int64_t cutoff, std::string& error) {
    error.clear(); std::vector<Snapshot> rows;
    auto db = open(path, SQLITE_OPEN_READONLY, error); if (!db) return rows;
    auto stmt = prepare(db.get(), "SELECT updated,snapshot FROM inventory WHERE scope GLOB 'session:*' AND updated>=? ORDER BY updated DESC,scope DESC LIMIT 20", error);
    if (!stmt || sqlite3_bind_int64(stmt.get(), 1, cutoff) != SQLITE_OK) { if (error.empty()) error=sqlite3_errmsg(db.get()); return {}; }
    int rc;
    while ((rc=sqlite3_step(stmt.get())) == SQLITE_ROW) {
        const int size=sqlite3_column_bytes(stmt.get(),1); const auto* text=sqlite3_column_text(stmt.get(),1);
        if (!text || size<1 || size>32768) { error="Invalid capture checkpoint"; return {}; }
        rows.push_back({sqlite3_column_int64(stmt.get(),0),std::string(reinterpret_cast<const char*>(text),static_cast<std::size_t>(size))});
    }
    if (rc!=SQLITE_DONE) { error=sqlite3_errmsg(db.get()); return {}; }
    return rows;
}

}
