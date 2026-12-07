// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "findings.hpp"
#include <sqlite3.h>
#include <algorithm>
#include <chrono>
#include <memory>
#include <set>
#include <tuple>
namespace ks {
namespace {
using Db = std::unique_ptr<sqlite3, decltype(&sqlite3_close)>;
using Stmt = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;
struct Budget { const std::atomic_bool& stop; std::chrono::steady_clock::time_point deadline; };
struct Group { Finding finding; std::set<std::uint32_t> distinct; };
using Key = std::tuple<FindingKind, Ip, Ip, unsigned, std::int64_t>;
constexpr std::int64_t minute = 60000000;
bool endpoint(Ip ip, const Scope& scope) {
    return ip != scope.network && ip != scope.broadcast && (ip >> 24) != 0 && (ip >> 24) != 127 && (ip >> 24) < 224;
}
}
const char* finding_attack(FindingKind kind) {
    return kind == FindingKind::port_fanout || kind == FindingKind::peer_fanout ? "T1046" : "";
}
const char* finding_title(FindingKind kind) {
    switch (kind) {
    case FindingKind::port_fanout: return "Many TCP destination ports";
    case FindingKind::peer_fanout: return "Many LAN destinations on one TCP port";
    case FindingKind::legacy_port: return "Legacy service-port traffic";
    case FindingKind::external_smb: return "SMB-port traffic across subnet boundary";
    }
    return "Unknown finding";
}
const char* finding_detail(FindingKind kind) {
    switch (kind) {
    case FindingKind::port_fanout: return "At least 12 distinct TCP destination ports on one LAN address within a fixed UTC minute. Could be discovery, normal applications or scanning; connection attempts and success are not established.";
    case FindingKind::peer_fanout: return "At least 8 distinct LAN destinations on one TCP destination port within a fixed UTC minute. Could be administration, normal applications or scanning. Both fan-out rules exclude traffic involving the selected monitor address to reduce self-discovery noise.";
    case FindingKind::legacy_port: return "TCP destination port 21, 23, 110 or 143. These ports commonly carry FTP, Telnet, POP3 or IMAP. Review whether the service is expected and protected; the actual protocol and encryption are unknown.";
    case FindingKind::external_smb: return "TCP destination port 445 with one endpoint outside the selected subnet. Check whether this communication is intended. Outside the subnet does not necessarily mean Internet, and the actual service is not verified.";
    }
    return "No interpretation available.";
}
std::optional<FindingsReport> analyze_findings(const std::string& path, const Scope& scope,
    std::int64_t cutoff_us, const std::atomic_bool& stop, std::string& error) {
    error.clear();
    const auto valid = Scope::create(scope.local, scope.prefix);
    if (!valid || *valid != scope || cutoff_us < 0 || stop.load()) { error = "Invalid or cancelled analysis"; return {}; }
    sqlite3* raw = nullptr;
    const auto rc = sqlite3_open_v2(path.c_str(), &raw, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOFOLLOW, nullptr);
    Db db(raw, sqlite3_close);
    if (rc != SQLITE_OK) { error = raw ? sqlite3_errmsg(raw) : "Cannot open packet index"; return {}; }
    sqlite3_busy_timeout(raw, 250);
    sqlite3_limit(raw, SQLITE_LIMIT_LENGTH, 1024 * 1024);
    Budget budget{stop, std::chrono::steady_clock::now() + std::chrono::seconds(2)};
    sqlite3_progress_handler(raw, 1000, [](void* arg) -> int {
        const auto& b = *static_cast<Budget*>(arg);
        return b.stop.load() || std::chrono::steady_clock::now() >= b.deadline;
    }, &budget);
    const auto fail = [&]() -> std::optional<FindingsReport> { error = sqlite3_errmsg(raw); return {}; };
    if (sqlite3_exec(raw, "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2048; BEGIN", nullptr, nullptr, nullptr) != SQLITE_OK) return fail();
    const auto prepare = [&](const char* sql) { sqlite3_stmt* stmt = nullptr; sqlite3_prepare_v2(raw, sql, -1, &stmt, nullptr); return Stmt(stmt, sqlite3_finalize); };
    FindingsReport report;
    auto latest = prepare("SELECT time_us FROM packets WHERE time_us >= ? ORDER BY time_us DESC LIMIT 1");
    if (!latest || sqlite3_bind_int64(latest.get(), 1, cutoff_us) != SQLITE_OK) return fail();
    const auto latest_rc = sqlite3_step(latest.get());
    if (latest_rc == SQLITE_DONE) return report;
    if (latest_rc != SQLITE_ROW || sqlite3_column_type(latest.get(), 0) != SQLITE_INTEGER) return fail();
    report.end_us = sqlite3_column_int64(latest.get(), 0);
    if (report.end_us < cutoff_us) { error = "Invalid capture timestamp"; return {}; }
    report.has_data = true;
    report.start_us = std::max(cutoff_us, std::max<std::int64_t>(0, report.end_us - 15*minute));
    latest.reset();
    auto rows = prepare("SELECT id,time_us,source,destination,protocol,destination_port FROM packets WHERE time_us >= ? AND time_us <= ? ORDER BY time_us DESC,id DESC LIMIT 20001");
    if (!rows || sqlite3_bind_int64(rows.get(), 1, report.start_us) != SQLITE_OK || sqlite3_bind_int64(rows.get(), 2, report.end_us) != SQLITE_OK) return fail();
    std::map<Key, Group> groups;
    for (;;) {
        if (stop.load() || std::chrono::steady_clock::now() >= budget.deadline) { error = "Analysis cancelled or time budget exceeded"; return {}; }
        const auto state = sqlite3_step(rows.get());
        if (state == SQLITE_DONE) break;
        if (state != SQLITE_ROW) return fail();
        if (report.examined == findings_row_limit) { report.row_limit = true; break; }
        ++report.examined;
        const auto n = [&](int c) { return sqlite3_column_int64(rows.get(), c); };
        bool typed = true;
        for (int c = 0; c < 5; ++c) typed = typed && sqlite3_column_type(rows.get(), c) == SQLITE_INTEGER;
        const auto pt = sqlite3_column_type(rows.get(), 5);
        if (!typed || n(0) <= 0 || n(1) < report.start_us || n(1) > report.end_us || n(2) < 0 || n(2) > UINT32_MAX || n(3) < 0 || n(3) > UINT32_MAX || n(4) < 0 || n(4) > 255 || (pt != SQLITE_NULL && (pt != SQLITE_INTEGER || n(5) < 0 || n(5) > 65535))) {
            error = "Invalid indexed packet row"; return {};
        }
        const auto src = static_cast<Ip>(n(2)), dst = static_cast<Ip>(n(3));
        const auto src_local = scope.contains(src), dst_local = scope.contains(dst);
        if ((!src_local && !dst_local) || !endpoint(src, scope) || !endpoint(dst, scope) || src == dst) continue;
        ++report.scoped;
        if (n(4) != 6 || pt == SQLITE_NULL) continue;
        const auto port = static_cast<unsigned>(n(5));
        const std::int64_t time = n(1), id = n(0);
        const auto add = [&](FindingKind kind, Ip destination, unsigned key_port, std::int64_t bucket, std::optional<std::uint32_t> distinct) {
            auto [it, inserted] = groups.try_emplace(Key{kind, src, destination, key_port, bucket});
            auto& g = it->second;
            if (inserted) g.finding = {kind, src, destination, key_port, 0, time, time, id};
            g.finding.first_us = std::min(g.finding.first_us, time);
            if (distinct) { if (g.distinct.insert(*distinct).second) ++g.finding.count; }
            else ++g.finding.count;
        };
        if (dst_local && src != scope.local && dst != scope.local && port != 0) {
            add(FindingKind::port_fanout, dst, 0, time/minute, port);
            add(FindingKind::peer_fanout, 0, port, time/minute, dst);
        }
        if (port == 21 || port == 23 || port == 110 || port == 143) add(FindingKind::legacy_port, dst, port, 0, {});
        if (port == 445 && src_local != dst_local) add(FindingKind::external_smb, dst, port, 0, {});
    }
    for (const auto& [key, group] : groups) {
        const auto& f = group.finding;
        if ((f.kind == FindingKind::port_fanout && f.count < 12) || (f.kind == FindingKind::peer_fanout && f.count < 8)) continue;
        report.findings.push_back(f);
    }
    std::sort(report.findings.begin(), report.findings.end(), [](const Finding& a, const Finding& b) {
        // Review-level observations before informational legacy-port matches; newest first.
        return std::tuple{a.kind == FindingKind::legacy_port, -a.last_us, a.kind, a.source, a.destination, a.port, a.first_us} <
               std::tuple{b.kind == FindingKind::legacy_port, -b.last_us, b.kind, b.source, b.destination, b.port, b.first_us};
    });
    report.total_findings = report.findings.size();
    if (report.findings.size() > findings_display_limit) report.findings.resize(findings_display_limit);
    return report;
}
}
