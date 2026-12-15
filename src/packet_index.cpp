// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "packet_index.hpp"
#include "traffic_core.hpp"
#include "index_address.hpp"
#include <sqlite3.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <memory>
#include <span>
namespace ks {
namespace {
using Db = std::unique_ptr<sqlite3, decltype(&sqlite3_close)>;
using Stmt = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;
Db open_db(const std::string& path, int flags, std::string& error) {
    sqlite3* raw = nullptr;
    const auto rc = sqlite3_open_v2(path.c_str(), &raw, flags | SQLITE_OPEN_NOFOLLOW, nullptr);
    Db db(raw, sqlite3_close);
    if (rc != SQLITE_OK) { error = raw ? sqlite3_errmsg(raw) : "Cannot open packet index"; return Db(nullptr, sqlite3_close); }
    sqlite3_busy_timeout(raw, 250);
    sqlite3_limit(raw, SQLITE_LIMIT_LENGTH, 1024 * 1024);
    // Keep short-lived SQL sort state in memory rather than create a separate
    // temporary data directory; the page and retention operations are bounded.
    if (sqlite3_exec(raw, "PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2048; PRAGMA trusted_schema=OFF;", nullptr, nullptr, nullptr) != SQLITE_OK) {
        error = sqlite3_errmsg(raw); return Db(nullptr, sqlite3_close);
    }
    return db;
}
bool exec(sqlite3* db, const char* sql, std::string& error) {
    if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK) return true;
    error = sqlite3_errmsg(db); return false;
}
Stmt prepare(sqlite3* db, const char* sql, std::string& error) {
    sqlite3_stmt* s = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &s, nullptr) != SQLITE_OK) error = sqlite3_errmsg(db);
    return Stmt(s, sqlite3_finalize);
}
bool text(sqlite3_stmt* s, int i, const std::string& v) {
    return sqlite3_bind_text(s, i, v.c_str(), static_cast<int>(v.size()), SQLITE_TRANSIENT) == SQLITE_OK;
}
bool number(sqlite3_stmt* s, int i, std::int64_t v) { return sqlite3_bind_int64(s, i, v) == SQLITE_OK; }
bool optional_port(sqlite3_stmt* s, int i, std::optional<unsigned> v) { return v ? number(s, i, *v) : sqlite3_bind_null(s, i) == SQLITE_OK; }
constexpr const char* schema = R"sql(
CREATE TABLE IF NOT EXISTS capture_segments(segment_id INTEGER PRIMARY KEY, segment TEXT UNIQUE NOT NULL, file_bytes INTEGER NOT NULL, indexed INTEGER NOT NULL, skipped INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS packets(id INTEGER PRIMARY KEY AUTOINCREMENT, segment_id INTEGER NOT NULL REFERENCES capture_segments(segment_id), ordinal INTEGER NOT NULL,
 time_us INTEGER NOT NULL, source INTEGER NOT NULL, destination INTEGER NOT NULL, protocol INTEGER NOT NULL,
 source_port INTEGER, destination_port INTEGER, ip_bytes INTEGER NOT NULL, captured_bytes INTEGER NOT NULL, wire_bytes INTEGER NOT NULL, vlan INTEGER NOT NULL DEFAULT 0 CHECK(vlan BETWEEN 0 AND 4094), UNIQUE(segment_id,ordinal));
CREATE INDEX IF NOT EXISTS packets_source ON packets(source,id);
CREATE INDEX IF NOT EXISTS packets_destination ON packets(destination,id);
CREATE INDEX IF NOT EXISTS packets_protocol ON packets(protocol,id);
CREATE INDEX IF NOT EXISTS packets_time ON packets(time_us);
CREATE INDEX IF NOT EXISTS packets_source_port ON packets(source_port,id) WHERE source_port IS NOT NULL;
CREATE INDEX IF NOT EXISTS packets_destination_port ON packets(destination_port,id) WHERE destination_port IS NOT NULL;
)sql";
constexpr const char* view_schema=R"sql(
CREATE VIEW IF NOT EXISTS packet_details AS SELECT p.id,s.segment,p.ordinal,p.time_us,
 strftime('%Y-%m-%d %H:%M:%S',time_us/1000000,'unixepoch') || printf('.%06d',time_us%1000000) AS time_utc,
 CASE WHEN typeof(source)='text' THEN source ELSE printf('%d.%d.%d.%d', (source>>24)&255,(source>>16)&255,(source>>8)&255,source&255) END AS source_ip,
 CASE WHEN typeof(destination)='text' THEN destination ELSE printf('%d.%d.%d.%d', (destination>>24)&255,(destination>>16)&255,(destination>>8)&255,destination&255) END AS destination_ip,
 protocol,source_port,destination_port,ip_bytes,captured_bytes,wire_bytes,p.vlan AS vlan FROM packets p JOIN capture_segments s ON p.segment_id=s.segment_id;
)sql";
bool ensure_view(sqlite3* db,std::string& error) {
    const auto has=has_packet_vlan(db);
    if (!has) { error="Cannot inspect packet index schema"; return false; }
    if (!*has && !exec(db,"ALTER TABLE packets ADD COLUMN vlan INTEGER NOT NULL DEFAULT 0 CHECK(vlan BETWEEN 0 AND 4094)",error)) return false;
    auto query=prepare(db,"SELECT sql FROM sqlite_master WHERE type='view' AND name='packet_details'",error);
    if (!query) return false;
    const auto rc=sqlite3_step(query.get());
    if (rc==SQLITE_ROW) {
        const auto* value=sqlite3_column_text(query.get(),0);
        if (value && std::string_view(reinterpret_cast<const char*>(value)).find("p.vlan AS vlan")!=std::string_view::npos) return true;
        query.reset(); if (!exec(db,"DROP VIEW packet_details",error)) return false;
    } else if (rc!=SQLITE_DONE) return false;
    query.reset(); return exec(db,view_schema,error);
}
SegmentStatus lookup(sqlite3* db, const std::string& segment, std::string& error) {
    auto check = prepare(db, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('packets','capture_segments')", error);
    if (!check || sqlite3_step(check.get()) != SQLITE_ROW) return SegmentStatus::unavailable;
    const auto tables = sqlite3_column_int(check.get(), 0);
    check.reset();
    if (tables == 0) return SegmentStatus::absent;
    if (tables != 2) { error = "Incomplete packet index schema"; return SegmentStatus::unavailable; }
    auto s = prepare(db, "SELECT 1 FROM capture_segments WHERE segment=?", error);
    if (!s || !text(s.get(), 1, segment)) return SegmentStatus::unavailable;
    const auto rc = sqlite3_step(s.get());
    if (rc == SQLITE_ROW) return SegmentStatus::present;
    if (rc == SQLITE_DONE) return SegmentStatus::absent;
    error = sqlite3_errmsg(db); return SegmentStatus::unavailable;
}
bool valid_segment(const std::string& s) {
    if (s.size() != 49 || !s.starts_with("capture-") || !s.ends_with(".pcap")) return false;
    for (std::size_t i = 0; i < 36; ++i) {
        const auto c = s[8+i];
        if (i == 8 || i == 13 || i == 18 || i == 23) { if (c != '-') return false; }
        else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}
std::uint32_t read32(std::span<const std::uint8_t> b, std::size_t at, bool little) {
    std::uint32_t n = 0;
    for (std::size_t i = 0; i < 4; ++i) n = (n << 8) | b[at + (little ? 3-i : i)];
    return n;
}
unsigned read16(std::span<const std::uint8_t> b, std::size_t at, bool little = false) {
    return (static_cast<unsigned>(b[at + (little ? 1 : 0)]) << 8) | b[at + (little ? 0 : 1)];
}
bool read_exact(std::ifstream& f, std::span<std::uint8_t> out) {
    return static_cast<bool>(f.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size())));
}
// The live writer already enforces the approved scope. Older PCAPs contain no
// interface/subnet metadata, so do not infer a scope, direction or service identity.
bool decode(std::span<const std::uint8_t> frame, unsigned wire, IndexedPacket& p) {
    const auto m = ethernet_ipv4(frame, wire);
    if (m) {
        p.source=m->packet.source; p.destination=m->packet.destination;
        p.vlan=m->packet.vlan; p.protocol=m->packet.protocol; p.ip_bytes=m->packet.bytes;
        p.source_port=m->source_port; p.destination_port=m->destination_port;
    } else if (const auto v6=ethernet_ipv6(frame,wire)) {
        p.source=v6->packet.source; p.destination=v6->packet.destination;
        p.vlan=v6->packet.vlan; p.protocol=v6->packet.protocol; p.ip_bytes=v6->packet.bytes;
        p.source_port=v6->source_port; p.destination_port=v6->destination_port;
    } else return false;
    p.wire_bytes = wire; p.captured_bytes = static_cast<unsigned>(frame.size());
    return true;
}
}
SegmentStatus segment_status(const std::string& db, const std::string& segment, std::string& error) {
    error.clear();
    if (!valid_segment(segment)) { error = "Invalid capture name"; return SegmentStatus::unavailable; }
    auto handle = open_db(db, SQLITE_OPEN_READONLY, error);
    if (!handle) return SegmentStatus::unavailable;
    return lookup(handle.get(), segment, error);
}
ImportStatus import_capture(const std::filesystem::path& file, const std::string& segment,
                            const std::string& db_path, std::int64_t cutoff_us,
                            const std::atomic_bool& stop, ImportResult& result, std::string& error) {
    error.clear(); result = {};
    const auto invalid = [&](const char* msg) { error = msg; return ImportStatus::invalid; };
    if (!valid_segment(segment) || file.filename() != std::filesystem::path(segment)) return invalid("Invalid capture name");
    std::error_code ec;
    if (std::filesystem::is_symlink(std::filesystem::symlink_status(file, ec)) || ec || !std::filesystem::is_regular_file(file, ec) || ec) return invalid("Not a regular completed capture");
    const auto size = std::filesystem::file_size(file, ec);
    if (ec || size < 24 || size > 16u * 1024u * 1024u) return invalid("Capture outside 24-byte to 16 MiB segment bounds");
    std::ifstream input(file, std::ios::binary);
    std::array<std::uint8_t, 24> global{};
    if (!read_exact(input, global)) return invalid("Cannot read PCAP header");
    const auto magic = read32(global, 0, false);
    const bool little = magic == 0xd4c3b2a1u || magic == 0x4d3cb2a1u;
    const bool nano = magic == 0x4d3cb2a1u || magic == 0xa1b23c4du;
    if (!little && !nano && magic != 0xa1b2c3d4u) return invalid("Unsupported PCAP magic");
    const auto snap = read32(global, 16, little);
    if (read16(global, 4, little) != 2 || read16(global, 6, little) != 4 || snap == 0 || snap > 65535 || read32(global, 20, little) != 1)
        return invalid("Unsupported PCAP version, snap length or link type");
    if (stop.load()) return ImportStatus::cancelled;
    auto db = open_db(db_path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, error);
    if (!db || !exec(db.get(), "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; BEGIN IMMEDIATE;", error) || !exec(db.get(), schema, error) || !ensure_view(db.get(),error)) return ImportStatus::unavailable;
    // Closing an uncommitted connection rolls back the complete segment on all error paths.
    const auto prior = lookup(db.get(), segment, error);
    if (prior == SegmentStatus::present) return ImportStatus::already;
    if (prior == SegmentStatus::unavailable) return ImportStatus::unavailable;
    auto mark = prepare(db.get(), "INSERT INTO capture_segments(segment,file_bytes,indexed,skipped) VALUES(?,?,0,0)", error);
    if (!mark || !text(mark.get(), 1, segment) || !number(mark.get(), 2, static_cast<std::int64_t>(size)) || sqlite3_step(mark.get()) != SQLITE_DONE) {
        if (error.empty()) error = sqlite3_errmsg(db.get());
        return ImportStatus::unavailable;
    }
    mark.reset();
    const auto segment_id = sqlite3_last_insert_rowid(db.get());
    auto insert = prepare(db.get(), "INSERT INTO packets(segment_id,ordinal,time_us,source,destination,protocol,source_port,destination_port,ip_bytes,captured_bytes,wire_bytes,vlan) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", error);
    if (!insert) return ImportStatus::unavailable;
    std::array<std::uint8_t, 16> header{};
    std::vector<std::uint8_t> frame(snap);
    std::uintmax_t consumed = 24;
    std::int64_t ordinal = 0;
    ImportResult counts;
    while (consumed < size) {
        if (stop.load()) return ImportStatus::cancelled;
        if (size - consumed < header.size() || !read_exact(input, header)) return invalid("Truncated PCAP record header");
        consumed += header.size(); ++ordinal;
        const auto sec = read32(header, 0, little), fraction = read32(header, 4, little);
        const auto cap = read32(header, 8, little), wire = read32(header, 12, little);
        if (fraction >= (nano ? 1000000000u : 1000000u) || cap > snap || cap > wire || cap > size - consumed)
            return invalid("Invalid PCAP record bounds or timestamp");
        auto bytes = std::span(frame).first(cap);
        if (!read_exact(input, bytes)) return invalid("Truncated PCAP frame");
        consumed += cap;
        IndexedPacket p; p.time_us = static_cast<std::int64_t>(sec) * 1000000 + fraction / (nano ? 1000 : 1);
        if (p.time_us < cutoff_us || !decode(bytes, wire, p)) { ++counts.skipped; continue; }
        auto* s = insert.get();
        if (!number(s, 1, segment_id) || !number(s, 2, ordinal) || !number(s, 3, p.time_us) || !bind_address(s, 4, p.source) ||
            !bind_address(s, 5, p.destination) || !number(s, 6, p.protocol) || !optional_port(s, 7, p.source_port) ||
            !optional_port(s, 8, p.destination_port) || !number(s, 9, p.ip_bytes) || !number(s, 10, p.captured_bytes) ||
            !number(s, 11, p.wire_bytes) || !number(s,12,p.vlan) || sqlite3_step(s) != SQLITE_DONE || sqlite3_reset(s) != SQLITE_OK) {
            error = sqlite3_errmsg(db.get()); return ImportStatus::unavailable;
        }
        ++counts.indexed;
    }
    if (input.peek() != std::char_traits<char>::eof() || input.bad() || std::filesystem::file_size(file, ec) != size || ec)
        return invalid("Capture changed during processing");
    insert.reset();
    mark = prepare(db.get(), "UPDATE capture_segments SET indexed=?,skipped=? WHERE segment_id=?", error);
    if (!mark || !number(mark.get(), 1, static_cast<std::int64_t>(counts.indexed)) || !number(mark.get(), 2, static_cast<std::int64_t>(counts.skipped)) || !number(mark.get(), 3, segment_id) || sqlite3_step(mark.get()) != SQLITE_DONE) {
        if (error.empty()) error = sqlite3_errmsg(db.get());
        return ImportStatus::unavailable;
    }
    mark.reset();
    if (stop.load()) return ImportStatus::cancelled;
    if (!exec(db.get(), "COMMIT", error)) return ImportStatus::unavailable;
    result = counts; return ImportStatus::imported;
}
std::optional<std::vector<IndexedPacket>> query_packets(const std::string& path, const PacketQuery& q, std::string& error) {
    error.clear();
    if (q.before <= 0 || q.cutoff_us < 0 || (q.through_us && *q.through_us < q.cutoff_us) || (q.protocol && *q.protocol > 255) || (q.port && *q.port > 65535) || (q.vlan && *q.vlan>4094)) { error = "Invalid packet query"; return {}; }
    auto query_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
    auto db = open_db(path, SQLITE_OPEN_READONLY, error); if (!db) return {};
    sqlite3_progress_handler(db.get(), 1000, [](void* arg) -> int {
        return std::chrono::steady_clock::now() >= *static_cast<std::chrono::steady_clock::time_point*>(arg) ? 1 : 0;
    }, &query_deadline);
    const auto has=has_packet_vlan(db.get()); if (!has) { error="Invalid packet index schema"; return {}; }
    std::string sql = "SELECT p.id,s.segment,p.ordinal,p.time_us,p.source,p.destination,p.protocol,p.source_port,p.destination_port,p.ip_bytes,p.captured_bytes,p.wire_bytes,";
    sql+=*has?"p.vlan":"0";
    sql+=" FROM packets p JOIN capture_segments s ON p.segment_id=s.segment_id WHERE p.id < ? AND p.time_us >= ?";
    if (q.through_us) sql += " AND p.time_us<=?";
    if (q.vlan) { if (*has) sql+=" AND p.vlan=?"; else if (*q.vlan!=0) return std::vector<IndexedPacket>{}; }
    if (q.address) sql += " AND (source=? OR destination=?)";
    if (q.protocol) sql += " AND protocol=?";
    if (q.port) sql += " AND (source_port=? OR destination_port=?)";
    sql += " ORDER BY p.id DESC LIMIT 200";
    auto s = prepare(db.get(), sql.c_str(), error); if (!s) return {};
    int bind = 3;
    if (!number(s.get(), 1, q.before) || !number(s.get(), 2, q.cutoff_us)) return {};
    if (q.through_us && !number(s.get(),bind++,*q.through_us)) return {};
    if (q.vlan && *has && !number(s.get(),bind++,*q.vlan)) return {};
    if (q.address) { if (!bind_address(s.get(), bind++, *q.address) || !bind_address(s.get(), bind++, *q.address)) return {}; }
    if (q.protocol && !number(s.get(), bind++, *q.protocol)) return {};
    if (q.port) { if (!number(s.get(), bind++, *q.port) || !number(s.get(), bind, *q.port)) return {}; }
    std::vector<IndexedPacket> rows;
    for (;;) {
        const auto rc = sqlite3_step(s.get());
        if (rc == SQLITE_DONE) return rows;
        if (rc != SQLITE_ROW) { error = sqlite3_errmsg(db.get()); return {}; }
        const auto n = [&](int col) { return sqlite3_column_int64(s.get(), col); };
        const auto* name = sqlite3_column_text(s.get(), 1);
        const auto source=read_address(s.get(),4), destination=read_address(s.get(),5);
        const auto vlan=read_vlan(s.get(),12);
        if (!vlan || !name || sqlite3_column_bytes(s.get(), 1) != 49 || n(0) <= 0 || n(2) <= 0 || n(3) < 0 || !source || !destination || source->value.index()!=destination->value.index() || n(6) < 0 || n(6) > 255 || n(9) < (source && source->value.index()==1?40:20) || n(9) > (source && source->value.index()==1?65575:65535) || n(10) < (source && source->value.index()==1?54:34) || n(10) > 65535 || n(11) < n(10) || n(11) > UINT32_MAX ||
            (sqlite3_column_type(s.get(), 7) != SQLITE_NULL && (n(7) < 0 || n(7) > 65535)) || (sqlite3_column_type(s.get(), 8) != SQLITE_NULL && (n(8) < 0 || n(8) > 65535))) { error = "Invalid indexed packet row"; return {}; }
        IndexedPacket p; p.id = n(0); p.segment = reinterpret_cast<const char*>(name); p.ordinal = n(2); p.time_us = n(3);
        if (!valid_segment(p.segment)) { error = "Invalid indexed capture name"; return {}; }
        p.vlan=*vlan; p.source = *source; p.destination = *destination; p.protocol = static_cast<unsigned>(n(6));
        if (sqlite3_column_type(s.get(), 7) != SQLITE_NULL) p.source_port = static_cast<unsigned>(n(7));
        if (sqlite3_column_type(s.get(), 8) != SQLITE_NULL) p.destination_port = static_cast<unsigned>(n(8));
        p.ip_bytes = static_cast<unsigned>(n(9)); p.captured_bytes = static_cast<unsigned>(n(10)); p.wire_bytes = static_cast<unsigned>(n(11));
        rows.push_back(std::move(p));
    }
}
bool prune_packets(const std::string& path, std::int64_t cutoff, std::string& error, const std::atomic_bool* stop) {
    error.clear(); if (cutoff <= 0) return true;
    auto db = open_db(path, SQLITE_OPEN_READWRITE, error); if (!db) return false;
    auto s = prepare(db.get(), "DELETE FROM packets WHERE id IN (SELECT id FROM packets WHERE time_us < ? ORDER BY time_us LIMIT 4096)", error);
    if (!s || !number(s.get(), 1, cutoff)) return false;
    while (!stop || !stop->load()) {
        if (sqlite3_step(s.get()) != SQLITE_DONE) { error = sqlite3_errmsg(db.get()); return false; }
        const auto changed = sqlite3_changes(db.get());
        if (sqlite3_reset(s.get()) != SQLITE_OK) { error = sqlite3_errmsg(db.get()); return false; }
        if (changed < 4096) break;
    }
    return true;
}
}
