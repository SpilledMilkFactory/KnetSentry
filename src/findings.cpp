// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "findings.hpp"
#include "index_address.hpp"
#include <sqlite3.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <memory>
#include <set>
#include <tuple>
namespace ks {
namespace {
using Db = std::unique_ptr<sqlite3, decltype(&sqlite3_close)>;
using Stmt = std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>;
struct Budget { const std::atomic_bool& stop; std::chrono::steady_clock::time_point deadline; };
struct Group { Finding finding; std::set<Address> distinct; std::int64_t alternate_id{}; };
using Key = std::tuple<FindingKind, Address, Address, unsigned, std::int64_t, unsigned>;
constexpr std::int64_t minute = 60000000;
}
const char* finding_attack(FindingKind kind) {
    return kind == FindingKind::port_fanout || kind == FindingKind::peer_fanout || kind == FindingKind::discovery_correlation ? "T1046" : "";
}
const char* finding_transport(FindingKind kind) {
    switch (kind) {
    case FindingKind::udp_port_fanout: case FindingKind::udp_peer_fanout:
    case FindingKind::udp_external_fanout: case FindingKind::external_dns_ports: return "UDP";
    default: return "TCP";
    }
}
bool finding_multiple_outside(FindingKind kind) {
    return kind == FindingKind::external_fanout || kind == FindingKind::udp_external_fanout || kind == FindingKind::external_dns_ports;
}
const char* finding_title(FindingKind kind) {
    switch (kind) {
    case FindingKind::port_fanout: return "Many TCP destination ports";
    case FindingKind::peer_fanout: return "Many LAN destinations on one TCP port";
    case FindingKind::legacy_port: return "Legacy service-port traffic";
    case FindingKind::external_smb: return "SMB-port traffic across subnet boundary";
    case FindingKind::external_fanout: return "Many outside-subnet TCP destinations";
    case FindingKind::recurring_external: return "Recurring outside-subnet TCP observations";
    case FindingKind::discovery_correlation: return "Correlated service-discovery patterns";
    case FindingKind::udp_port_fanout: return "Many UDP destination ports";
    case FindingKind::udp_peer_fanout: return "Many LAN destinations on one UDP port";
    case FindingKind::udp_external_fanout: return "Many outside-subnet UDP destinations";
    case FindingKind::external_dns_ports: return "Multiple outside-subnet UDP DNS-port destinations";
    case FindingKind::inbound_admin_port: return "Inbound remote-administration-port traffic";
    }
    return "Unknown finding";
}
const char* finding_detail(FindingKind kind) {
    switch (kind) {
    case FindingKind::port_fanout: return "At least 12 distinct TCP destination ports on one LAN address within a fixed UTC minute. Could be discovery, normal applications or scanning; connection attempts and success are not established.";
    case FindingKind::peer_fanout: return "At least 8 distinct LAN destinations on one TCP destination port within a fixed UTC minute. Could be administration, normal applications or scanning. Both fan-out rules exclude traffic involving the selected monitor address to reduce self-discovery noise.";
    case FindingKind::legacy_port: return "TCP destination port 21, 23, 110 or 143. These ports commonly carry FTP, Telnet, POP3 or IMAP. Review whether the service is expected and protected; the actual protocol and encryption are unknown.";
    case FindingKind::external_smb: return "TCP destination port 445 with one endpoint outside the selected subnet. Check whether this communication is intended. Outside the subnet does not necessarily mean Internet, and the actual service is not verified.";
    case FindingKind::external_fanout: return "At least 12 distinct outside-subnet destination addresses from one LAN source in a fixed UTC minute. Review expected applications and destinations. Outside-subnet does not mean Internet or malicious traffic; monitor source excluded.";
    case FindingKind::recurring_external: return "Same LAN source, outside-subnet destination and TCP destination port observed in at least five distinct UTC minutes in the retained sample. Not proof of periodic beaconing, connection success or command and control; monitor source excluded.";
    case FindingKind::discovery_correlation: return "Both qualified LAN port-diversity and peer-diversity findings share one non-monitor LAN source, with their latest observations at most five minutes apart. Two constituent examples are available. This is overlapping behavioral context, not two independent attacks or proof of compromise.";
    case FindingKind::udp_port_fanout: return "At least 12 distinct UDP destination ports on one LAN address within a fixed UTC minute. Discovery, normal applications or probing can produce this pattern; no delivery or service identity is established. Monitor endpoints excluded.";
    case FindingKind::udp_peer_fanout: return "At least 8 distinct LAN destinations on one UDP destination port within a fixed UTC minute. May reflect legitimate discovery or administration; monitor endpoints excluded.";
    case FindingKind::udp_external_fanout: return "At least 12 distinct outside-subnet UDP destinations from one LAN source within a fixed UTC minute. Normal applications, including media, may produce this pattern. Not evidence of Internet access or malicious activity; monitor source excluded.";
    case FindingKind::external_dns_ports: return "At least 4 distinct outside-subnet UDP destination addresses on port 53 from one LAN source within a fixed UTC minute. Review expected resolver configuration. Port alone does not establish DNS, resolver identity or policy violation; monitor source excluded.";
    case FindingKind::inbound_admin_port: return "Outside-subnet source to a LAN destination on TCP port 3389, 5900, 5985 or 5986. These ports are commonly associated with remote administration. Review expected access; port alone does not establish a service, a successful connection or an attack. Outside-subnet does not mean Internet.";
    }
    return "No interpretation available.";
}
const char* finding_count_unit(FindingKind kind) {
    switch (kind) {
    case FindingKind::udp_port_fanout:
    case FindingKind::port_fanout: return "distinct ports";
    case FindingKind::peer_fanout:
    case FindingKind::udp_peer_fanout:
    case FindingKind::udp_external_fanout:
    case FindingKind::external_dns_ports:
    case FindingKind::external_fanout: return "distinct destinations";
    case FindingKind::recurring_external: return "distinct UTC minutes";
    case FindingKind::discovery_correlation: return "constituent rule types";
    default: return "observed packets";
    }
}
std::optional<FindingsReport> analyze_findings(const std::string& path, const Scope& scope,
    std::int64_t cutoff_us, const std::atomic_bool& stop, std::string& error, const std::vector<Scope6>& scopes6, const std::vector<MonitorPrefix>& extra) {
    error.clear();
    const auto valid = Scope::create(scope.local, scope.prefix);
    if (!valid || *valid != scope || !valid_scopes6(scopes6) || !valid_monitor_prefixes(extra) || cutoff_us < 0 || stop.load()) { error = "Invalid or cancelled analysis"; return {}; }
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
    const auto has=has_packet_vlan(raw); if (!has) return fail();
    const auto sql=std::string("SELECT id,time_us,source,destination,protocol,destination_port,")+(*has?"vlan":"0")+" FROM packets WHERE time_us >= ? AND time_us <= ? ORDER BY time_us DESC,id DESC LIMIT 20001";
    auto rows = prepare(sql.c_str());
    if (!rows || sqlite3_bind_int64(rows.get(), 1, report.start_us) != SQLITE_OK || sqlite3_bind_int64(rows.get(), 2, report.end_us) != SQLITE_OK) return fail();
    const auto contains=[&](const Address& a,unsigned vlan){return monitored_address(scope,scopes6,extra,vlan,a);};
    const auto self=[&](const Address& a,unsigned vlan){if (vlan) return false; if (const auto* ip=std::get_if<Ip>(&a.value)) return *ip==scope.local; return host6(scopes6,std::get<Ip6>(a.value));};
    const auto usable=[&](const Address& a,unsigned vlan){return monitored_endpoint(scope,extra,vlan,a);};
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
        for (int c : {0,1,4}) typed = typed && sqlite3_column_type(rows.get(), c) == SQLITE_INTEGER;
        const auto source=read_address(rows.get(),2), destination=read_address(rows.get(),3);
        const auto pt = sqlite3_column_type(rows.get(), 5);
        const auto vlan=read_vlan(rows.get(),6);
        if (!vlan || !typed || n(0) <= 0 || n(1) < report.start_us || n(1) > report.end_us || !source || !destination || source->value.index()!=destination->value.index() || n(4) < 0 || n(4) > 255 || (pt != SQLITE_NULL && (pt != SQLITE_INTEGER || n(5) < 0 || n(5) > 65535))) {
            error = "Invalid indexed packet row"; return {};
        }
        const auto src = *source, dst = *destination;
        const auto src_local = contains(src,*vlan), dst_local = contains(dst,*vlan);
        if ((!src_local && !dst_local) || !usable(src,*vlan) || !usable(dst,*vlan) || src == dst) continue;
        ++report.scoped;
        if ((n(4) != 6 && n(4) != 17) || pt == SQLITE_NULL) continue;
        const auto port = static_cast<unsigned>(n(5));
        const std::int64_t time = n(1), id = n(0);
        const auto add = [&](FindingKind kind, Address group_destination, unsigned key_port, std::int64_t bucket, std::optional<Address> distinct) {
            auto [it, inserted] = groups.try_emplace(Key{kind, src, group_destination, key_port, bucket,*vlan});
            auto& g = it->second;
            if (inserted) { g.finding = {kind, src, group_destination, key_port, 0, time, time, id}; g.finding.vlan=*vlan; }
            if (!inserted && g.alternate_id == 0) g.alternate_id = id;
            g.finding.first_us = std::min(g.finding.first_us, time);
            if (distinct) { if (g.distinct.insert(*distinct).second) ++g.finding.count; }
            else ++g.finding.count;
        };
        if (n(4) == 17) {
            if (dst_local && !self(src,*vlan) && !self(dst,*vlan) && port != 0) {
                add(FindingKind::udp_port_fanout, dst, 0, time/minute, Address{static_cast<Ip>(port)});
                add(FindingKind::udp_peer_fanout, 0, port, time/minute, dst);
            }
            if (src_local && !dst_local && !self(src,*vlan) && port != 0) {
                add(FindingKind::udp_external_fanout, 0, 0, time/minute, dst);
                if (port == 53) add(FindingKind::external_dns_ports, 0, port, time/minute, dst);
            }
            continue;
        }
        if (!src_local && dst_local && (port == 3389 || port == 5900 || port == 5985 || port == 5986))
            add(FindingKind::inbound_admin_port, dst, port, 0, {});
        if (dst_local && !self(src,*vlan) && !self(dst,*vlan) && port != 0) {
            add(FindingKind::port_fanout, dst, 0, time/minute, Address{static_cast<Ip>(port)});
            add(FindingKind::peer_fanout, 0, port, time/minute, dst);
        }
        if (src_local && !dst_local && !self(src,*vlan) && port != 0) {
            add(FindingKind::external_fanout, 0, 0, time/minute, dst);
            add(FindingKind::recurring_external, dst, port, 0, Address{static_cast<Ip>(time/minute - report.start_us/minute)});
        }
        if (port == 21 || port == 23 || port == 110 || port == 143) add(FindingKind::legacy_port, dst, port, 0, {});
        if (port == 445 && src_local != dst_local) add(FindingKind::external_smb, dst, port, 0, {});
    }
    for (const auto& [key, group] : groups) {
        const auto& f = group.finding;
        if ((f.kind == FindingKind::port_fanout && f.count < 12) || (f.kind == FindingKind::peer_fanout && f.count < 8) ||
            (f.kind == FindingKind::external_fanout && f.count < 12) ||
            (f.kind == FindingKind::recurring_external && f.count < 5) ||
            (f.kind == FindingKind::udp_port_fanout && f.count < 12) ||
            (f.kind == FindingKind::udp_peer_fanout && f.count < 8) ||
            (f.kind == FindingKind::udp_external_fanout && f.count < 12) ||
            (f.kind == FindingKind::external_dns_ports && f.count < 4)) continue;
        report.findings.push_back(f);
    }
    // Correlate qualified groups before applying the display limit. Sort by latest
    // observation, then use only the most recent opposite rule for each source.
    // This is O(n log n), not a Cartesian join across the retained observations.
    struct Candidate { Finding finding; std::int64_t alternate_id; };
    std::vector<Candidate> discovery;
    for (const auto& f : report.findings)
        if (contains(f.source,f.vlan) && (f.kind == FindingKind::port_fanout || f.kind == FindingKind::peer_fanout)) {
            const auto& group = groups.at(Key{f.kind,f.source,f.destination,f.port,f.last_us/minute,f.vlan});
            discovery.push_back({f,group.alternate_id});
        }
    std::sort(discovery.begin(), discovery.end(), [](const Candidate& lhs, const Candidate& rhs) {
        const auto& a=lhs.finding; const auto& b=rhs.finding;
        return std::tuple{a.last_us,a.kind,a.source,a.destination,a.port,a.example_id} <
               std::tuple{b.last_us,b.kind,b.source,b.destination,b.port,b.example_id};
    });
    std::map<std::pair<unsigned,Address>, std::array<std::optional<Candidate>,2>> recent;
    std::map<std::pair<unsigned,Address>, Finding> correlations;
    for (const auto& candidate : discovery) {
        const auto& f=candidate.finding;
        if (stop.load() || std::chrono::steady_clock::now() >= budget.deadline) { error = "Analysis cancelled or time budget exceeded"; return {}; }
        auto& pair = recent[{f.vlan,f.source}];
        const std::size_t slot = f.kind == FindingKind::port_fanout ? 0 : 1;
        const auto& other = pair[1-slot];
        if (other && f.last_us - other->finding.last_us <= 5*minute) {
            correlations[{f.vlan,f.source}] = {FindingKind::discovery_correlation, f.source, 0, 0, 2,
                std::min(f.first_us,other->finding.first_us), f.last_us, f.example_id,
                f.example_id == other->finding.example_id ? other->alternate_id : other->finding.example_id,
                slot == 0 ? f.count : other->finding.count, slot == 1 ? f.count : other->finding.count,f.vlan};
        }
        pair[slot] = candidate;
    }
    report.correlations=correlations.size();
    for (const auto& entry : correlations) report.findings.push_back(entry.second);
    if (stop.load() || std::chrono::steady_clock::now() >= budget.deadline) { error = "Analysis cancelled or time budget exceeded"; return {}; }
    std::sort(report.findings.begin(), report.findings.end(), [](const Finding& a, const Finding& b) {
        // Review-level observations before informational legacy-port matches; newest first.
        return std::tuple{a.kind == FindingKind::legacy_port, -a.last_us, a.kind, a.source, a.destination, a.port, a.first_us, a.vlan, a.example_id} <
               std::tuple{b.kind == FindingKind::legacy_port, -b.last_us, b.kind, b.source, b.destination, b.port, b.first_us, b.vlan, b.example_id};
    });
    if (stop.load() || std::chrono::steady_clock::now() >= budget.deadline) { error = "Analysis cancelled or time budget exceeded"; return {}; }
    report.total_findings = report.findings.size();
    if (report.findings.size() > findings_display_limit) report.findings.resize(findings_display_limit);
    return report;
}
}
