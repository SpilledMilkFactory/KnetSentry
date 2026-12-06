// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/service/event_query.hpp>
#include <algorithm>
#include <knetsentry/agent/authentication.hpp>
#include <knetsentry/service/network_intelligence.hpp>
#include <array>
#include <charconv>
#include <limits>
#include <utility>

namespace knetsentry::service {
namespace {
using storage::StoreStatus;
constexpr auto ceiling = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
bool hex(std::string_view s, std::size_t n) {
    return s.size() == n && std::ranges::all_of(s, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
bool number(std::string_view s, std::uint64_t& n) {
    if (s.empty() || s.size() > 19 || (s.size() > 1 && s.front() == '0')) { return false; }
    const auto result = std::from_chars(s.data(), s.data() + s.size(), n);
    return result.ec == std::errc{} && result.ptr == s.data() + s.size() && n <= ceiling;
}
template<std::size_t N> bool fields(std::string_view line, std::array<std::string_view, N>& out) {
    for (std::size_t i = 0; i < N; ++i) {
        const auto end = line.find(' ');
        if ((i + 1 == N) != (end == line.npos)) { return false; }
        out[i] = line.substr(0, end);
        if (out[i].empty()) { return false; }
        if (end != line.npos) { line.remove_prefix(end + 1); }
    }
    return true;
}
bool selection(std::string_view s, int& n) {
    if (s == "-") { n = -1; return true; }
    if (s.size() != 1 || s.front() < '0' || s.front() > '2') { return false; }
    n = s.front() - '0'; return true;
}
std::string encode_hex(std::string_view input) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    for (const char c : input) {
        const auto b = static_cast<unsigned char>(c);
        out += digits[b >> 4U]; out += digits[b & 15U];
    }
    return out;
}
std::optional<std::string> decode_hex(std::string_view input) {
    if (input.empty() || input.size() > 1024 || input.size() % 2 || !hex(input, input.size())) return {};
    const auto nibble = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    std::string out;
    for (std::size_t i = 0; i < input.size(); i += 2)
        out += static_cast<char>(nibble(input[i]) * 16 + nibble(input[i + 1]));
    return out;
}
std::string choice(int n) { return n == -1 ? "-" : std::to_string(n); }
std::optional<agent::OcsfStatus> outcome(int n) {
    switch (n) {
    case 0: return agent::OcsfStatus::Unknown;
    case 1: return agent::OcsfStatus::Success;
    case 2: return agent::OcsfStatus::Failure;
    default: return std::nullopt;
    }
}
std::string code(StoreStatus status) {
    if (status == StoreStatus::Ok) { return "OK"; }
    if (status == StoreStatus::Stale) { return "STALE"; }
    if (status == StoreStatus::IntegrityFailure) { return "INTEGRITY"; }
    return "UNAVAILABLE";
}
std::optional<StoreStatus> parse_code(std::string_view s) {
    if (s == "OK") { return StoreStatus::Ok; }
    if (s == "STALE") { return StoreStatus::Stale; }
    if (s == "INTEGRITY") { return StoreStatus::IntegrityFailure; }
    if (s == "UNAVAILABLE") { return StoreStatus::Unavailable; }
    return std::nullopt;
}
std::optional<agent::MappingResult> mapping(std::uint64_t n) {
    switch (n) {
    case 0: return agent::MappingResult::Classified;
    case 1: return agent::MappingResult::MetadataOnly;
    case 2: return agent::MappingResult::AuditTypeUnmapped;
    case 3: return agent::MappingResult::Redacted;
    case 4: return agent::MappingResult::Unclassified;
    default: return std::nullopt;
    }
}
std::optional<agent::OcsfActivity> activity(std::uint64_t n) {
    switch (n) {
    case 0: return agent::OcsfActivity::Unknown;
    case 1: return agent::OcsfActivity::Logon;
    case 2: return agent::OcsfActivity::Logoff;
    default: return std::nullopt;
    }
}
} // namespace
bool valid_event_query(const EventQuery& q) noexcept {
    return (q.source.empty() || q.source == "audit" || q.source == agent::network_source || agent::valid_journal_unit(q.source)) &&
        ((q.mode >= -1 && q.mode <= 2) || q.mode == 4) && q.outcome >= -1 && q.outcome <= 2 && q.after <= ceiling && q.revision <= ceiling &&
        storage::valid_network_filter({q.network_kind, q.network_address}) &&
        (!(storage::NetworkFilter{q.network_kind, q.network_address}).enabled() || (q.mode == 4 &&
            (q.source.empty() || q.source == agent::network_source))) &&
        (!q.materialized_catalog || (q.mode == 4 && q.outcome == -1 && !q.descending && !q.traffic_window &&
            q.source == agent::network_source && q.network_kind == storage::NetworkKind::Any && q.network_address.empty() &&
            q.after <= network_intelligence::InventoryBuilder::max_assets)) &&
        (!q.traffic_details || q.traffic_window.has_value()) &&
        (!q.traffic_window || (q.mode == 4 && q.outcome == -1 && q.descending && q.network_kind == storage::NetworkKind::Traffic &&
            q.traffic_window->from_ms > 0 && q.traffic_window->through_ms <= ceiling &&
            q.traffic_window->from_ms <= q.traffic_window->through_ms &&
            q.traffic_window->through_ms - q.traffic_window->from_ms < max_traffic_window_ms)) &&
        ((q.after == 0 && q.revision == 0 && q.session.empty()) ||
         (q.after > 0 && q.revision > 0 && hex(q.session, 32)));
}
std::string encode_event_request(const EventQuery& q, std::string_view id) {
    if (!valid_event_query(q) || !hex(id, 16)) { return {}; }
    auto result = "KSIPC/1 EVENTS " + std::string(id) + " " + (q.descending ? "D" : "A") + " " +
        choice(q.mode) + " " + choice(q.outcome) + " " + (q.source.empty() ? "-" : q.source) + " " +
        std::to_string(q.after) + " " + std::to_string(q.revision) + " " + (q.session.empty() ? "-" : q.session);
    if ((storage::NetworkFilter{q.network_kind, q.network_address}).enabled())
        result += " " + std::to_string(static_cast<unsigned>(q.network_kind)) + " " + (q.network_address.empty() ? "-" : q.network_address);
    if (q.traffic_window) result += std::string(q.traffic_details ? " H " : " R ") + std::to_string(q.traffic_window->from_ms) + " " + std::to_string(q.traffic_window->through_ms);
    if (q.materialized_catalog) result += " C";
    return result + "\n";
}
std::optional<EventQuery> decode_event_request(std::string_view payload, std::string_view id) {
    if (!hex(id, 16) || payload.empty() || payload.size() > max_event_request || !payload.ends_with('\n')) { return {}; }
    payload.remove_suffix(1);
    std::array<std::string_view, 10> f{}; EventQuery q;
    if (payload.ends_with(" C")) { q.materialized_catalog = true; payload.remove_suffix(2); }
    if (!fields(payload, f)) {
        std::array<std::string_view, 12> extended{};
        if (!fields(payload, extended)) {
            std::array<std::string_view, 15> rollup{};
            ReceiverWindow window;
            if (!fields(payload, rollup) || (rollup[12] != "R" && rollup[12] != "H") || !number(rollup[13], window.from_ms) ||
                !number(rollup[14], window.through_ms)) return {};
            std::copy_n(rollup.begin(), extended.size(), extended.begin()); q.traffic_window = window; q.traffic_details = rollup[12] == "H";
        }
        if (extended[10].size() != 1 || extended[10].front() < '0' || extended[10].front() > '4') return {};
        std::copy_n(extended.begin(), f.size(), f.begin());
        q.network_kind = static_cast<storage::NetworkKind>(extended[10].front() - '0');
        if (extended[11] != "-") q.network_address = extended[11];
        if (!(storage::NetworkFilter{q.network_kind, q.network_address}).enabled()) return {};
    }
    if (f[0] != "KSIPC/1" || f[1] != "EVENTS" || f[2] != id ||
        (f[3] != "A" && f[3] != "D") || !(f[4] == "4" ? (q.mode = 4, true) : selection(f[4], q.mode)) || !selection(f[5], q.outcome) ||
        !number(f[7], q.after) || !number(f[8], q.revision)) { return {}; }
    q.descending = f[3] == "D";
    if (f[6] != "-") { q.source = f[6]; }
    if (f[9] != "-") { q.session = f[9]; }
    if (!valid_event_query(q)) { return {}; }
    return q;
}
namespace {
template<class Store>
std::string query_events_impl(const Store* store, std::string_view session, const EventQuery& q, std::string_view id) {
    if (!valid_event_query(q) || q.materialized_catalog || !hex(id, 16) || !hex(session, 32)) { return {}; }
    storage::SearchPage page;
    if (!store) { page.status = StoreStatus::Unavailable; }
    else if (!q.session.empty() && q.session != session) { page.status = StoreStatus::Stale; }
    else {
        storage::SearchQuery query;
        query.source_unit = q.source; query.descending = q.descending; query.after = q.after; query.limit = event_page_size;
        if (q.revision) { query.revision = q.revision; }
        if (q.mode >= 0) { query.source_mode = agent::decode_evidence_mode(q.mode); }
        query.status_id = outcome(q.outcome);
        query.network = {q.network_kind, q.network_address};
        if (q.traffic_window) {
            if (!q.traffic_details) query.limit = storage::EventStore::max_page;
            query.received_from_ms = q.traffic_window->from_ms; query.received_through_ms = q.traffic_window->through_ms;
        }
        page = store->search(query);
    }
    const bool ok = page.status == StoreStatus::Ok;
    if (page.events.size() > (q.traffic_window && !q.traffic_details ? storage::EventStore::max_page : event_page_size)) { return {}; }
    std::string result = "KSIPC/1 EVENTS " + std::string(id) + " " + code(page.status) + " " + std::string(session) + " " +
        std::to_string(ok ? page.revision : 0) + " " + (ok && page.more ? "1" : "0") + "\n";
    if (ok && q.traffic_window && !q.traffic_details) {
        // Aggregate exactly one verified bounded store page; continuation
        // uses the ordinary revision/session/global-ID contract. No writes.
        if (std::ranges::any_of(page.events, [&](const auto& e) {
            return e.received_ms < q.traffic_window->from_ms || e.received_ms > q.traffic_window->through_ms ||
                (q.after && e.id >= q.after) || !storage::matches_network_filter({q.network_kind, q.network_address}, e.network);
        })) return {};
        const auto view = network_intelligence::project(page.events, page.more);
        if (!view) return {};
        const auto cursor = page.events.empty() ? 0U : page.events.back().id;
        result += "R " + std::to_string(cursor) + " " + std::to_string(view->records) + " " +
            std::to_string(view->inbound.packets) + " " + std::to_string(view->inbound.bytes) + " " +
            std::to_string(view->outbound.packets) + " " + std::to_string(view->outbound.bytes) + " " +
            std::to_string(view->east_west.packets) + " " + std::to_string(view->east_west.bytes) + "\n";
    } else if (ok) {
        for (const auto& e : page.events) {
            result += std::to_string(e.id) + " " + std::to_string(e.time_ms) + " " + std::to_string(e.received_ms) + " " +
                std::to_string(static_cast<std::uint64_t>(e.class_uid)) + " " + std::to_string(static_cast<std::uint64_t>(e.activity_id)) + " " +
                std::to_string(static_cast<std::uint64_t>(e.status_id)) + " " + std::to_string(static_cast<std::uint64_t>(e.mapping)) + " " +
                std::to_string(static_cast<std::uint64_t>(e.source_mode)) + " " + e.source_unit;
            if (e.source_mode == agent::JournalMode::NetworkObservation) {
                if (!e.network) return {};
                const auto wire = agent::encode_network_evidence(*e.network);
                if (wire.empty()) return {};
                result += " " + encode_hex(wire);
            }
            result += '\n';
        }
    }
    return result.size() <= max_event_response ? result : std::string{};
}
} // namespace
std::string query_events(const storage::EventStore* store, std::string_view session, const EventQuery& q, std::string_view id) {
    return query_events_impl(store, session, q, id);
}
std::string query_events(const storage::SplitStoreOwner& store, std::string_view session, const EventQuery& q, std::string_view id) {
    return query_events_impl(&store, session, q, id);
}
std::string query_catalog(network_intelligence::MaterializedCatalog& catalog, std::string_view session,
    const EventQuery& q, std::string_view id, network_intelligence::MaterializedCatalog::Clock::time_point now, std::uint64_t receiver_ms) {
    if (!valid_event_query(q) || !q.materialized_catalog || !hex(id, 16) || !hex(session, 32)) return {};
    const auto* snapshot = q.session.empty() || q.session == session ? catalog.read(now, q.revision, receiver_ms) : nullptr;
    const auto header = "KSIPC/1 EVENTS " + std::string(id) + " ";
    if (!snapshot) return header + (q.after ? "STALE " : "UNAVAILABLE ") + std::string(session) + " 0 0\n";
    const auto& view = snapshot->view;
    const auto size = view.assets.size();
    if (q.after > size || (q.after != 0 && q.after == size)) return header + "STALE " + std::string(session) + " 0 0\n";
    const auto count = std::min(catalog_page_size, size - static_cast<std::size_t>(q.after));
    auto result = header + "OK " + std::string(session) + " " + std::to_string(snapshot->revision) + " " +
        (q.after + count < size ? "1" : "0") + "\nC " + std::to_string(view.records) + " " +
        std::to_string(snapshot->receiver_ms) + " " + std::to_string(size) + " " + (view.more ? "0" : "1") + "\n";
    auto it = view.assets.begin(); std::advance(it, static_cast<std::ptrdiff_t>(q.after));
    for (std::size_t i = 0; i < count; ++i, ++it) {
        const auto& [key, a] = *it;
        const unsigned flags = (a.source_seen ? 1U : 0U) | (a.target_only ? 2U : 0U) | (a.discovery_seen ? 4U : 0U) |
            (a.neighbor_seen ? 8U : 0U) | (a.mac_conflict ? 16U : 0U);
        if (a.evidence.empty()) return {};
        result += "A " + encode_hex(key.segment) + " " + key.address + " " + (key.local ? "1" : "0") + " " +
            std::to_string(flags) + " " + std::to_string(a.mac) + " " + std::to_string(a.first_ms) + " " +
            std::to_string(a.last_ms) + " " + std::to_string(a.sent.packets) + " " + std::to_string(a.sent.bytes) + " " +
            std::to_string(a.received.packets) + " " + std::to_string(a.received.bytes) + " " +
            std::to_string(a.evidence.front()) + " " + std::to_string(a.services.size()) + " " +
            std::to_string(a.related_addresses.size()) + "\n";
        // Keep full state in the materialization; the summary carries bounded
        // latest service evidence and candidate examples, not a silent truncation.
        std::vector<network_intelligence::Service> services;
        for (const auto& [port, item] : a.services) { (void)port; services.push_back(item); }
        std::ranges::sort(services, std::greater{}, &network_intelligence::Service::id);
        for (std::size_t j = 0; j < std::min(catalog_service_sample, services.size()); ++j) {
            const auto& item = services.at(j);
            result += "S " + std::to_string(item.port) + " " + (item.open ? "1" : "0") + " " +
                std::to_string(static_cast<unsigned>(item.signature)) + " " + std::to_string(item.id) + " " + std::to_string(item.received_ms) + "\n";
        }
        for (std::size_t j = 0; j < std::min(catalog_candidate_sample, a.related_addresses.size()); ++j) {
            const auto& peer = a.related_addresses.at(j);
            result += "L " + encode_hex(peer.segment) + " " + peer.address + "\n";
        }
    }
    return result.size() <= max_event_response ? result : std::string{};
}
std::optional<EventPage> decode_event_page(std::string_view payload, std::string_view id, const EventQuery& q) {
    if (!valid_event_query(q) || !hex(id, 16) || payload.empty() || payload.size() > max_event_response || !payload.ends_with('\n')) { return {}; }
    const auto end = payload.find('\n'); std::array<std::string_view, 7> h{}; EventPage result;
    if (!fields(payload.substr(0, end), h) || h[0] != "KSIPC/1" || h[1] != "EVENTS" || h[2] != id ||
        !hex(h[4], 32) || !number(h[5], result.page.revision) || (h[6] != "0" && h[6] != "1")) { return {}; }
    const auto status = parse_code(h[3]); if (!status) { return {}; }
    result.page.status = *status; result.session = h[4]; result.page.more = h[6] == "1";
    payload.remove_prefix(end + 1);
    if (*status != StoreStatus::Ok) {
        if (!payload.empty() || result.page.revision != 0 || result.page.more) { return {}; }
        return result;
    }
    if (result.page.revision == 0 || (q.revision && (q.revision != result.page.revision || q.session != result.session))) { return {}; }
    if (q.materialized_catalog) {
        CatalogPage c;
        const auto line_end = payload.find('\n'); std::array<std::string_view, 5> f{};
        if (line_end == payload.npos || !fields(payload.substr(0, line_end), f) || f[0] != "C" ||
            !number(f[1], c.records) || !number(f[2], c.receiver_ms) || c.receiver_ms == 0 ||
            !number(f[3], c.total) || c.total > network_intelligence::InventoryBuilder::max_assets || q.after > c.total ||
            (q.after != 0 && q.after == c.total) || (f[4] != "0" && f[4] != "1")) return {};
        c.caught_up = f[4] == "1"; payload.remove_prefix(line_end + 1);
        const auto count = std::min<std::uint64_t>(catalog_page_size, c.total - q.after);
        if (result.page.more != (q.after + count < c.total)) return {};
        while (!payload.empty()) {
            const auto newline = payload.find('\n'); std::array<std::string_view, 15> fields_a{};
            if (newline == payload.npos || c.entries.size() >= count || !fields(payload.substr(0, newline), fields_a) || fields_a[0] != "A") return {};
            const auto domain = decode_hex(fields_a[1]);
            if (!domain || domain->size() > 192 || !std::ranges::all_of(*domain, [](char ch) { return ch >= ' ' && ch <= '~'; }) ||
                fields_a[2].empty() || !storage::valid_network_filter({storage::NetworkKind::Any, fields_a[2]}) ||
                (fields_a[3] != "0" && fields_a[3] != "1")) return {};
            std::array<std::uint64_t, 11> n{};
            for (std::size_t i = 0; i < n.size(); ++i) if (!number(fields_a[i + 4], n[i])) return {};
            const auto traffic_ok = [&](std::uint64_t packets, std::uint64_t bytes) {
                return packets <= c.records && (packets == 0 ? bytes == 0 : bytes / packets >= 20 &&
                    (bytes / packets < 65575U || (bytes / packets == 65575U && bytes % packets == 0)));
            };
            if (n[0] == 0 || n[0] > 31 || n[1] > 0xffffffffffffULL || (n[1] & 0x010000000000ULL) != 0 ||
                ((n[0] & 16U) != 0 && n[1] == 0) || n[2] == 0 || n[2] > n[3] || n[8] == 0 ||
                n[9] > 65535 || n[9] > c.records || n[10] > 15 ||
                (n[10] != 0 && (n[1] == 0 || (n[0] & 16U) != 0 || fields_a[3] != "1")) ||
                !traffic_ok(n[4], n[5]) || !traffic_ok(n[6], n[7])) return {};
            CatalogEntry e;
            e.key = {*domain, std::string(fields_a[2]), fields_a[3] == "1"};
            if (!c.entries.empty() && !(c.entries.back().key < e.key)) return {};
            auto& a = e.asset;
            a.source_seen = (n[0] & 1U) != 0; a.target_only = (n[0] & 2U) != 0;
            a.discovery_seen = (n[0] & 4U) != 0; a.neighbor_seen = (n[0] & 8U) != 0; a.mac_conflict = (n[0] & 16U) != 0;
            a.mac = n[1]; a.first_ms = n[2]; a.last_ms = n[3]; a.sent = {n[4], n[5]}; a.received = {n[6], n[7]};
            a.evidence.push_back(n[8]); e.service_count = n[9]; e.candidate_count = n[10]; payload.remove_prefix(newline + 1);
            std::uint64_t last_service{};
            for (std::uint64_t j = 0; j < std::min<std::uint64_t>(catalog_service_sample, e.service_count); ++j) {
                const auto end_s = payload.find('\n'); std::array<std::string_view, 6> f_s{}; std::array<std::uint64_t, 5> v{};
                if (end_s == payload.npos || !fields(payload.substr(0, end_s), f_s) || f_s[0] != "S") return {};
                for (std::size_t k = 0; k < v.size(); ++k) if (!number(f_s[k + 1], v[k])) return {};
                if (v[0] == 0 || v[0] > 65535 || v[1] > 1 || v[2] > 9 || (!v[1] && v[2]) ||
                    v[3] == 0 || v[3] > n[8] || (last_service && v[3] >= last_service) || v[4] < a.first_ms || v[4] > a.last_ms) return {};
                const auto port = static_cast<std::uint16_t>(v[0]);
                if (!a.services.emplace(port, network_intelligence::Service{port, v[1] != 0,
                    static_cast<agent::live_packet::ServiceSignature>(v[2]), v[3], v[4]}).second) return {};
                last_service = v[3]; payload.remove_prefix(end_s + 1);
            }
            for (std::uint64_t j = 0; j < std::min<std::uint64_t>(catalog_candidate_sample, e.candidate_count); ++j) {
                const auto end_l = payload.find('\n'); std::array<std::string_view, 3> f_l{};
                if (end_l == payload.npos || !fields(payload.substr(0, end_l), f_l) || f_l[0] != "L" ||
                    !storage::valid_network_filter({storage::NetworkKind::Any, f_l[2]})) return {};
                const auto link = decode_hex(f_l[1]);
                if (!link || link->size() > 192 || !std::ranges::all_of(*link, [](char ch) { return ch >= ' ' && ch <= '~'; })) return {};
                network_intelligence::AddressKey peer{*link, std::string(f_l[2]), true};
                if (peer == e.key || (!a.related_addresses.empty() && !(a.related_addresses.back() < peer))) return {};
                a.related_addresses.push_back(std::move(peer)); payload.remove_prefix(end_l + 1);
            }
            c.entries.push_back(std::move(e));
        }
        if (c.entries.size() != count || (c.total != 0 && c.records == 0)) return {};
        result.catalog = std::move(c); return result;
    }
    if (q.traffic_window && !q.traffic_details) {
        std::array<std::string_view, 9> f{}; TrafficRollupPage r;
        if (payload.empty() || !payload.ends_with('\n')) return {};
        payload.remove_suffix(1);
        if (!fields(payload, f) || f[0] != "R" || !number(f[1], r.cursor) || !number(f[2], r.records) ||
            !number(f[3], r.inbound_packets) || !number(f[4], r.inbound_bytes) || !number(f[5], r.outbound_packets) ||
            !number(f[6], r.outbound_bytes) || !number(f[7], r.local_packets) || !number(f[8], r.local_bytes)) return {};
        const auto valid_total = [&](std::uint64_t packets, std::uint64_t bytes) {
            return packets <= r.records && bytes >= packets * 20U && bytes <= packets * 65575U;
        };
        if (r.records > storage::EventStore::max_page || (r.records == 0) != (r.cursor == 0) ||
            (r.cursor && q.after && r.cursor >= q.after) || (result.page.more && r.records != storage::EventStore::max_page) ||
            !valid_total(r.inbound_packets, r.inbound_bytes) || !valid_total(r.outbound_packets, r.outbound_bytes) ||
            !valid_total(r.local_packets, r.local_bytes) || r.inbound_packets + r.outbound_packets + r.local_packets != r.records) return {};
        result.traffic = r; return result;
    }
    auto previous = q.after;
    while (!payload.empty()) {
        const auto newline = payload.find('\n'); std::array<std::string_view, 9> f{}; std::array<std::uint64_t, 8> n{};
        if (result.page.events.size() == event_page_size || newline == payload.npos) { return {}; }
        auto line = payload.substr(0, newline);
        std::string_view metadata;
        if (std::ranges::count(line, ' ') == 9) {
            const auto last = line.rfind(' '); metadata = line.substr(last + 1); line = line.substr(0, last);
            if (metadata.empty()) return {};
        }
        if (!fields(line, f)) return {};
        for (std::size_t i = 0; i < n.size(); ++i) { if (!number(f[i], n[i])) { return {}; } }
        const auto m = mapping(n[6]); const auto a = activity(n[4]);
        if (n[0] == 0 || (previous && (q.descending ? n[0] >= previous : n[0] <= previous)) || n[2] == 0 ||
            (n[3] != 0 && n[3] != 3002) || !a || n[5] > 2 || !m || (n[7] > 2 && n[7] != 4) ||
            (n[7] == 4 ? f[8] != agent::network_source :
                (n[7] == 2 ? f[8] != "audit" : !agent::valid_journal_unit(f[8]))) ||
            (!q.source.empty() && q.source != f[8]) || (q.mode >= 0 && static_cast<std::uint64_t>(q.mode) != n[7]) ||
            (q.outcome >= 0 && static_cast<std::uint64_t>(q.outcome) != n[5])) { return {}; }
        if (((n[7] == 0 || n[7] == 4) && *m != agent::MappingResult::MetadataOnly) ||
            (n[7] == 2 && *m != agent::MappingResult::AuditTypeUnmapped) ||
            (n[7] == 1 && (!agent::valid_auth_unit(f[8]) || *m == agent::MappingResult::MetadataOnly || *m == agent::MappingResult::AuditTypeUnmapped))) { return {}; }
        if ((n[3] == 3002) != (*m == agent::MappingResult::Classified) ||
            (n[3] == 0 && (n[4] != 0 || n[5] != 0))) { return {}; }
        storage::EventSummary e;
        e.id = n[0]; e.time_ms = n[1]; e.received_ms = n[2];
        e.class_uid = n[3] == 0 ? agent::OcsfClass::Base : agent::OcsfClass::Authentication;
        e.category = n[3] == 0 ? agent::OcsfCategory::Unknown : agent::OcsfCategory::IdentityAndAccessManagement;
        e.activity_id = *a; e.status_id = *outcome(static_cast<int>(n[5])); e.mapping = *m;
        e.source_mode = agent::decode_evidence_mode(static_cast<std::int64_t>(n[7])); e.source_unit = f[8];
        if (n[7] == 4) {
            const auto wire = decode_hex(metadata);
            if (!wire) return {};
            e.network = agent::parse_network_evidence(*wire);
            if (!e.network || e.network->packet.observed_ms != e.time_ms) return {};
        } else if (!metadata.empty()) return {};
        if (!storage::matches_network_filter({q.network_kind, q.network_address}, e.network) ||
            (q.traffic_window && (e.received_ms < q.traffic_window->from_ms || e.received_ms > q.traffic_window->through_ms))) return {};
        result.page.events.push_back(std::move(e)); previous = n[0]; payload.remove_prefix(newline + 1);
    }
    if (result.page.more && result.page.events.size() != event_page_size) { return {}; }
    return result;
}
} // namespace knetsentry::service
