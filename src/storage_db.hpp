// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <optional>
#include <string>
namespace ks {
struct Snapshot { std::int64_t time{}; std::string data; };
// Each configured directory owns a standalone SQLite shard. No cross-drive WAL.
bool save_snapshot(const std::string& path, const std::string& scope, const Snapshot& value,
                   std::int64_t cutoff, std::string& error);
bool prune_snapshots(const std::string& path, std::int64_t cutoff, std::string& error);
std::optional<Snapshot> load_snapshot(const std::string& path, const std::string& scope, std::string& error);
}
