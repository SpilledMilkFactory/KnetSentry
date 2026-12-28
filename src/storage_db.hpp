// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>
namespace ks {
struct Snapshot { std::int64_t time{}; std::string data; };
// Each configured directory owns a standalone SQLite shard. No cross-drive WAL.
// replace_older is reserved for single-writer session checkpoints whose wall clock may move backwards.
bool save_snapshot(const std::string& path, const std::string& scope, const Snapshot& value,
                   std::int64_t cutoff, std::string& error, bool replace_older = false);
// Most recent capture session checkpoints, not a live-session assertion.
std::vector<Snapshot> recent_capture_sessions(const std::string& path, std::int64_t cutoff, std::string& error);
struct ScopedSnapshot { std::string scope; Snapshot snapshot; };
std::vector<ScopedSnapshot> explore_inventory(const std::string& path,std::int64_t cutoff,std::int64_t through,bool& partial,std::string& error);
bool prune_snapshots(const std::string& path, std::int64_t cutoff, std::string& error);
std::optional<Snapshot> load_snapshot(const std::string& path, const std::string& scope, std::string& error);
// Segment scopes whose retained provenance claim names the session (newest first, at most
// three so ambiguity is detectable). A claim is not verified identity.
std::vector<std::string> segment_scopes_for_session(const std::string& path, const std::string& session_id, std::string& error);
}
