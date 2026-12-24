// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
// Deterministic offline PCAP -> index -> explorer search -> correlation
// pipeline regressions (M10.8). Synthetic classic Ethernet PCAP fixtures are
// built inline from fictional addresses and locally administered MACs, imported
// through the ordinary packet-index workflow, loaded through the ordinary
// explorer search layer, and analyzed with the M10 correlation features.
// No sockets, packet transmission, network access or private data.
#include "event_search.hpp"
#include "event_correlation.hpp"
#include "asset_correlation.hpp"
#include "packet_index.hpp"
#include "asset_history.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
namespace fs = std::filesystem;
using namespace ks;
using Bytes = std::vector<std::uint8_t>;

void check(bool value, const char* message) { if (!value) throw std::runtime_error(message); }

struct Lab {
    fs::path dir;
    Lab() {
        std::string name = "ks-correlation-pipeline-";
        name += std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        dir = fs::temp_directory_path() / name;
        check(fs::create_directory(dir), "lab");
    }
    ~Lab() { std::error_code ec; fs::remove_all(dir, ec); }
};

void le(Bytes& b, std::uint32_t n, unsigned width = 4) {
    for (unsigned i = 0; i < width; ++i) b.push_back(static_cast<std::uint8_t>(n >> (8 * i)));
}
void be(Bytes& b, std::size_t at, std::uint32_t n, unsigned width = 2) {
    for (unsigned i = 0; i < width; ++i) b.at(at + i) = static_cast<std::uint8_t>(n >> (8 * (width - i - 1)));
}
std::uint16_t checksum(const Bytes& b) {
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i < b.size(); i += 2) {
        sum += static_cast<unsigned>(b[i]) << 8;
        if (i + 1 < b.size()) sum += b[i + 1];
    }
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return static_cast<std::uint16_t>(~sum);
}

constexpr Ip lan(unsigned last) { return 0x0a4d0000u + last; } // fictional 10.77.0.0/24
constexpr std::uint32_t base_s = 1767225600u;                  // 2026-01-01 00:00:00 UTC
constexpr std::int64_t base_ms = static_cast<std::int64_t>(base_s) * 1000;

// Ethernet + IPv4 + TCP/UDP frame with optional 802.1Q VLAN tag.
// Locally administered fictional MAC addresses; no captured user data.
Bytes frame(Ip src, Ip dst, unsigned protocol, unsigned port, unsigned vlan = 0) {
    const unsigned length = protocol == 6 ? 20 : 8;
    Bytes ip(20, 0), transport(length, 0), eth(14, 0);
    eth[0] = 2; eth[5] = static_cast<std::uint8_t>(dst); eth[6] = 2; eth[11] = static_cast<std::uint8_t>(src);
    if (vlan) {
        eth.resize(18, 0);                 // 802.1Q tag: TCI + inner ethertype
        be(eth, 12, 0x8100u);          // 802.1Q TPID
        be(eth, 14, vlan & 0xfffu);    // TCI: VLAN ID
        be(eth, 16, 0x0800u);          // inner ethertype: IPv4
    } else be(eth, 12, 0x0800u);
    ip[0] = 0x45; be(ip, 2, 20 + length); ip[8] = 64; ip[9] = static_cast<std::uint8_t>(protocol);
    be(ip, 12, src, 4); be(ip, 16, dst, 4); be(ip, 10, checksum(ip));
    if (protocol == 1) { transport[0] = 8; be(transport, 2, checksum(transport)); }
    else {
        be(transport, 0, 49152); be(transport, 2, port);
        if (protocol == 6) { transport[12] = 0x50; transport[13] = 2; be(transport, 14, 4096); }
        else be(transport, 4, length);
        Bytes pseudo(12, 0); be(pseudo, 0, src, 4); be(pseudo, 4, dst, 4); pseudo[9] = static_cast<std::uint8_t>(protocol); be(pseudo, 10, length);
        pseudo.insert(pseudo.end(), transport.begin(), transport.end());
        auto sum = checksum(pseudo); if (protocol == 17 && sum == 0) sum = 0xffff;
        be(transport, protocol == 6 ? 16 : 6, sum);
    }
    eth.insert(eth.end(), ip.begin(), ip.end()); eth.insert(eth.end(), transport.begin(), transport.end());
    eth.resize(std::max<std::size_t>(60, eth.size()), 0); // Ethernet minimum frame size (no FCS)
    return eth;
}

struct Capture {
    Bytes bytes;
    Capture() {
        le(bytes, 0xa1b2c3d4u); le(bytes, 2, 2); le(bytes, 4, 2); le(bytes, 0); le(bytes, 0); le(bytes, 96); le(bytes, 1);
    }
    void add(const Bytes& b, std::uint32_t sec) {
        le(bytes, sec); le(bytes, 0u); // exact-millisecond timestamps for deterministic assertions
        le(bytes, static_cast<std::uint32_t>(b.size())); le(bytes, static_cast<std::uint32_t>(b.size()));
        bytes.insert(bytes.end(), b.begin(), b.end());
    }
    void write(const fs::path& path) const {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        out.close(); check(out.good(), "write capture");
    }
};

const std::string segment_a = "capture-00000000-0000-4000-8000-000000000001.pcap";
const std::string segment_b = "capture-00000000-0000-4000-8000-000000000002.pcap";

std::string import_segment(const fs::path& dir, const std::string& segment, const Capture& capture, const std::string& db) {
    capture.write(dir / segment);
    std::atomic_bool stop{false}; std::string error; ImportResult result{};
    const auto status = import_capture(dir / segment, segment, db, 0, stop, result, error);
    check(status == ImportStatus::imported && error.empty(), "import segment");
    check(result.indexed > 0, "indexed packets");
    return db;
}

explorer::CorrelationInput correlation_input(const explorer::Search& search) {
    explorer::CorrelationInput input; input.rows = &search.rows;
    for (const auto& c : search.coverage) if (c.source) input.coverage.push_back({c.source, c.partial});
    return input;
}
}

int main() {
    using namespace ks::explorer;
    try {
        Lab lab;
        const auto db1 = (lab.dir / "temporal.sqlite").string();
        const auto db2 = (lab.dir / "cross.sqlite").string();
        const auto asset_db = (lab.dir / "assets.sqlite").string();
        const std::int64_t now_ms = base_ms + 3600000; // one hour after the fixture capture

        // --- Scenario A: temporal correlation over pipeline-indexed packets ---
        // Hub 10.77.0.10 talks to four destinations inside the 5-minute window
        // (the +300 s packet sits exactly on the inclusive boundary), one packet
        // just outside it, one far outside it, one on a different VLAN, one
        // benign single pair, and one self-addressed control.
        Capture capture_a;
        capture_a.add(frame(lan(10), lan(20), 6, 443, 20), base_s);
        capture_a.add(frame(lan(10), lan(21), 6, 443, 20), base_s + 60);
        capture_a.add(frame(lan(10), lan(22), 6, 443, 20), base_s + 120);
        capture_a.add(frame(lan(10), lan(23), 6, 443, 20), base_s + 300); // inclusive boundary
        capture_a.add(frame(lan(10), lan(24), 6, 443, 20), base_s + 301); // new window, alone
        capture_a.add(frame(lan(10), lan(26), 6, 443, 20), base_s + 700); // far outside
        capture_a.add(frame(lan(10), lan(25), 6, 443, 21), base_s + 30);  // VLAN isolation control
        capture_a.add(frame(lan(40), lan(41), 6, 80, 20), base_s + 50);    // benign single pair
        capture_a.add(frame(lan(99), lan(99), 6, 443, 20), base_s + 45);  // self-addressed control
        import_segment(lab.dir, segment_a, capture_a, db1);

        Request request; request.now = now_ms; request.cutoff = 0;
        request.inputs.push_back({Source::saved_packet, db1, "index-a", true});
        std::atomic_bool stop{false};
        const auto search_a = search(request, stop);
        check(!search_a.cancelled, "scenario A not cancelled");
        check(search_a.rows.size() == 9u, "all nine packets projected through the pipeline");
        for (const auto& row : search_a.rows) {
            check(row.origin.source == Source::saved_packet, "pipeline rows are saved packets");
            check(row.time.basis == events::TimeBasis::capture, "pipeline rows use the capture clock");
            check(row.origin.scope == db1, "pipeline row scope is the index store");
        }

        const auto report_a = correlate(correlation_input(search_a));
        check(report_a.events_examined == 9u, "all rows examined");
        check(report_a.groups.size() == 1u, "exactly one temporal group from the pipeline");
        const auto& group = report_a.groups.front();
        check(group.address == lan(10), "group forms on the shared hub address");
        check(group.vlan && *group.vlan == 20u, "group carries the observed VLAN");
        check(group.basis == events::TimeBasis::capture, "group uses the capture clock domain");
        check(group.scope == db1, "group scope is the index store");
        check(group.rows.size() == 4u, "boundary-inclusive window holds four events");
        check(group.first_ms == base_ms && group.last_ms == base_ms + 300000, "window bounds honor the inclusive boundary");
        check(!group.partial && group.note.empty(), "complete coverage produces no limitation note");
        // VLAN isolation: the VLAN 21 packet never joins the VLAN 20 group.
        for (const auto& row_index : group.rows) {
            const auto& row = search_a.rows[row_index];
            const auto f = fields(row);
            check(f.vlan && *f.vlan == 20u, "group constituents share the VLAN");
        }
        // The self-addressed control must not form a group (regression:
        // previously a single self-addressed packet formed a phantom group
        // with duplicate row indices).
        for (const auto& g : report_a.groups) check(!(g.address == lan(99)), "self-addressed control forms no group");
        check(report_a.omitted == 1u, "self-addressed event is omitted from correlation");

        // Determinism: identical re-run produces identical rows, JSON and groups.
        const auto search_a2 = search(request, stop);
        check(search_a2.rows.size() == search_a.rows.size(), "re-run row count stable");
        for (std::size_t i = 0; i < search_a.rows.size(); ++i)
            check(events::json(search_a.rows[i]) == events::json(search_a2.rows[i]), "pipeline JSON export deterministic");
        const auto report_a2 = correlate(correlation_input(search_a2));
        check(report_a2.groups.size() == report_a.groups.size(), "re-run group count stable");
        check(report_a2.groups.front().rows == report_a.groups.front().rows, "re-run group membership stable");

        // Consent/coverage boundary: an unavailable input is reported partial and
        // contributes no rows; a missing store is reported honestly.
        Request boundary = request;
        boundary.inputs.push_back({Source::saved_packet, (lab.dir / "absent.sqlite").string(), "absent", true});
        boundary.inputs.push_back({Source::scoped_asset, (lab.dir / "also-absent.sqlite").string(), "also-absent", false});
        const auto search_boundary = search(boundary, stop);
        check(search_boundary.rows.size() == search_a.rows.size(), "unavailable inputs contribute no rows");
        bool saw_missing = false, saw_unavailable = false;
        for (const auto& c : search_boundary.coverage) {
            if (c.label == "absent") { saw_missing = true; check(c.status.find("Not present") != std::string::npos, "missing store reported honestly"); }
            if (c.label == "also-absent") { saw_unavailable = true; check(c.partial, "unavailable input marked partial"); }
        }
        check(saw_missing && saw_unavailable, "both boundary coverage entries present");
        // Partial source coverage propagates into group limitation notes.
        explorer::CorrelationInput partial_input = correlation_input(search_a);
        partial_input.coverage.push_back({Source::saved_packet, true});
        const auto report_partial = correlate(partial_input);
        check(report_partial.groups.size() == 1u && report_partial.groups.front().partial, "partial coverage flags the group");
        check(report_partial.groups.front().note.find("Partial source coverage") != std::string::npos, "partial coverage note present");

        // --- Scenario B: cross-asset associations over pipeline-indexed packets ---
        // Two packets between distinct endpoints (both directions), one
        // self-addressed control, plus retained scoped identity claims loaded
        // through the ordinary asset-history input.
        Capture capture_b;
        capture_b.add(frame(lan(30), lan(31), 6, 22, 20), base_s + 10);
        capture_b.add(frame(lan(31), lan(30), 6, 22, 20), base_s + 20);
        capture_b.add(frame(lan(50), lan(50), 6, 22, 20), base_s + 30); // self-addressed control
        import_segment(lab.dir, segment_b, capture_b, db2);

        std::string error;
        const assets::Observation claim_a{"D:scope-a", "10.77.0.30", "02:00:00:00:00:30", {}, "lease-a", assets::Kind::neighbor, 0, 0, 0, base_ms, base_ms, 0, 0};
        const assets::Observation claim_b1{"D:scope-a", "10.77.0.31", "02:00:00:00:00:31", {}, "lease-b", assets::Kind::neighbor, 0, 0, 0, base_ms, base_ms, 0, 0};
        const assets::Observation claim_b2{"D:scope-a", "10.77.0.31", "02:00:00:00:00:32", {}, "lease-c", assets::Kind::neighbor, 0, 0, 0, base_ms, base_ms, 0, 0};
        check(assets::append(asset_db, {claim_a, claim_b1, claim_b2}, now_ms, error) && error.empty(), "asset claim fixtures");

        Request request_b; request_b.now = now_ms; request_b.cutoff = 0;
        request_b.inputs.push_back({Source::saved_packet, db2, "index-b", true});
        request_b.inputs.push_back({Source::scoped_asset, asset_db, "assets", true});
        const auto search_b = search(request_b, stop);
        check(search_b.rows.size() == 6u, "three packets plus three claims projected");
        const auto report_b = asset_correlate(correlation_input(search_b));
        check(report_b.associations.size() == 1u, "exactly one cross-asset association from the pipeline");
        const auto& association = report_b.associations.front();
        check(association.a == lan(30) && association.b == lan(31), "canonical A/B pair");
        check(association.vlan && *association.vlan == 20u, "association carries the VLAN");
        check(association.a_status == ClaimStatus::single_claim, "singly-claimed endpoint reported");
        check(association.b_status == ClaimStatus::conflicting_claims, "conflicting claims stay ambiguous");
        check(association.a_claims.size() == 1u && association.b_claims.size() == 2u, "bounded distinct claims preserved");
        check(report_b.ambiguous_addresses >= 1u, "ambiguous address counted");
        for (const auto& item : report_b.associations)
            check(!(item.a == lan(50) || item.b == lan(50)), "self-addressed control forms no association");

        std::cout << "PASS: offline PCAP pipeline temporal correlation, VLAN and window boundaries, self-addressed exclusion, cross-asset claims, coverage boundaries and determinism\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
