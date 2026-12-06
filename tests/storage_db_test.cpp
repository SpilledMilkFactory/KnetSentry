// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage_db.hpp"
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
    fs::remove_all(path);
    std::cout << "SQLite snapshot persistence, monotonic replacement, retention and write refusal: PASS\n";
}
