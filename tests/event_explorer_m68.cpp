// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/service/event_query.hpp>
#include <knetsentry/service/health_client.hpp>
#include <knetsentry/service/local_ipc.hpp>
#include <knetsentry/service/network_intelligence.hpp>
#include <knetsentry/service/manager_network.hpp>
#include <algorithm>
#include <knetsentry/storage/sqlite_event_store.hpp>
#include <knetsentry/storage/split_event_store.hpp>
#include <type_traits>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <utility>
#include <unistd.h>
#include <sys/stat.h>

namespace {
using namespace knetsentry::service;
using namespace knetsentry::storage;
using namespace knetsentry::agent;
constexpr std::string_view request_id = "0123456789abcdef";
constexpr std::string_view session = "0123456789abcdef0123456789abcdef";
void require(bool ok, const char* message) { if (!ok) { throw std::runtime_error(message); } }
class Fixture final {
public:
    Fixture() {
        char name[] = "/var/tmp/ks-m68-XXXXXX";
        const auto* path = mkdtemp(name); require(path != nullptr, "fixture directory"); directory = path;
    }
    ~Fixture() { std::error_code error; std::filesystem::remove_all(directory, error); }
    Fixture(const Fixture&) = delete;
    Fixture& operator=(const Fixture&) = delete;
    std::string directory;
};
template<class Store>
void populate(Store& store, std::uint64_t count = 21, bool leave_pending = true,
              std::uint64_t pending_count = 1) {
    const std::string binding(96, 'a');
    for (std::uint64_t i = 1; i <= count; ++i) {
        const bool success = i % 2 == 1;
        const std::string unit = success ? "sshd.service" : "ssh.service";
        const auto wire = "fixture-cursor-" + std::to_string(i) + '\t' + std::to_string(1795000000000000ULL + i * 1000U) + "\t42\t" +
            std::string(32, 'c') + '\t' + std::string(32, 'd') + '\t' + unit + (success ? "\tssh-accepted\n" : "\tssh-failed\n");
        const auto result = store.append({binding, unit, wire, JournalMode::Authentication, 1795000000000ULL + i});
        require(result.status == StoreStatus::Ok && result.id == i, "admission");
        if (!leave_pending || i <= count - pending_count) { require(store.index(i).status == StoreStatus::Ok, "index"); }
    }
}
template<class Store>
std::string response_for(const Store& store, const EventQuery& q) {
    if constexpr (std::is_same_v<Store, SplitEventStore>) return query_events(store, session, q, request_id);
    else return query_events(&store, session, q, request_id);
}
template<class Store>
EventPage fetch(const Store& store, const EventQuery& q) {
    const auto request = encode_event_request(q, request_id);
    const auto decoded = decode_event_request(request, request_id);
    require(decoded.has_value(), "request roundtrip");
    const auto response = response_for(store, *decoded);
    require(response.find("fixture-cursor") == response.npos && response.find(std::string(96, 'a')) == response.npos, "private evidence leaked");
    auto page = decode_event_page(response, request_id, q); require(page.has_value(), "response roundtrip");
    return std::move(*page);
}
template<class Store>
void verify(Store& store) {
    EventQuery q;
    const auto first = fetch(store, q);
    require(first.page.events.size() == 8 && first.page.events.front().id == 1 && first.page.events.back().id == 8 && first.page.more, "first page");
    q.after = 8; q.revision = first.page.revision; q.session = first.session;
    const auto next = fetch(store, q);
    require(next.page.events.size() == 8 && next.page.events.front().id == 9 && next.page.events.back().id == 16 && next.page.more, "next page");
    q.after = 16; const auto last = fetch(store, q);
    require(last.page.events.size() == 4 && last.page.events.back().id == 20 && !last.page.more, "last page");
    q = {}; q.descending = true; q.source = "ssh.service"; q.mode = 1; q.outcome = 2;
    const auto reverse = fetch(store, q);
    require(reverse.page.events.size() == 8 && reverse.page.events.front().id == 20 && reverse.page.events.back().id == 6 && reverse.page.more, "global descending filter");
    q.after = 6; q.revision = reverse.page.revision; q.session = reverse.session;
    const auto rest = fetch(store, q);
    require(rest.page.events.size() == 2 && rest.page.events.front().id == 4 && rest.page.events.back().id == 2 && !rest.page.more, "descending continuation");
    q.session = std::string(32, 'b'); require(fetch(store, q).page.status == StoreStatus::Stale, "instance mismatch");
    q.session = reverse.session; require(store.index(21).status == StoreStatus::Ok, "mutation");
    require(fetch(store, q).page.status == StoreStatus::Stale, "revision mismatch");
    q = {}; q.mode = 2; const auto empty = fetch(store, q); require(empty.page.status == StoreStatus::Ok && empty.page.events.empty(), "empty filter");
    q.source = "*.service"; require(encode_event_request(q, request_id).empty(), "wildcard");
    require(!decode_event_request("KSIPC/1 EVENTS 0123456789abcdef A - - - 0 0 - extra\n", request_id), "extra field");
    q = {}; const auto good = response_for(store, q);
    require(!decode_event_page(good + "extra\n", request_id, q), "trailing data");
    require(!decode_event_page(good, "ffffffffffffffff", q), "wrong request id");
    require(!decode_event_page(good.substr(0, good.size() - 1), request_id, q), "truncation");
    auto wrong = good; const auto pos = wrong.find("sshd.service"); require(pos != wrong.npos, "fixture source");
    wrong.replace(pos, 12, "<b>service</b>"); require(!decode_event_page(wrong, request_id, q), "untrusted source text");
    q.outcome = 2; require(!decode_event_page(good, request_id, q), "response filter mismatch");
    require(!authorize_local_peer(1001, 1000, 1000, 1000, IpcAction::Events) &&
        !authorize_local_peer(1000, 1001, 1000, 1000, IpcAction::Events) &&
        authorize_local_peer(1000, 1000, 1000, 1000, IpcAction::Events), "peer authorization");
}
void live8_query_contract() {
    MemoryEventStore store;
    const knetsentry::core::live_lan::Binding binding{"eth0", 7, 0xc0a8010aU, 0xffffff00U};
    const auto wire = encode_network_evidence(1, binding, "KSNET/1 P 100 7 3232235796 3232235806 17 41001 443 80 3 0\n");
    require(!wire.empty() && !parse_delivery_row(wire, network_source, JournalMode::NetworkObservation) &&
        decode_journal_mode(4) == JournalMode::Unsupported, "LIVE8 ingress domain separation");
    require(store.append({std::string(96, 'a'), network_source, wire, JournalMode::NetworkObservation, 100}).id == 1 &&
        store.index(1).status == StoreStatus::Ok, "LIVE8 query fixture");
    EventQuery query; query.source = network_source; query.mode = 4;
    const auto page = fetch(store, query);
    require(page.page.events.size() == 1 && page.page.events.front().network == parse_network_evidence(wire), "LIVE8 typed IPC projection");
    const auto mirror = encode_network_evidence(2, binding, "KSNET/1 P 100 7 3232235796 3232235806 17 41001 443 80 3 0\n", true);
    const auto mirror_metadata = parse_network_evidence(mirror);
    require(mirror_metadata && mirror_metadata->addressless && encode_network_evidence(*mirror_metadata) == mirror,
        "LIVE9 addressless envelope canonical round trip");
    require(store.append({std::string(96, 'a'), network_source, mirror, JournalMode::NetworkObservation, 100}).id == 2 &&
        store.index(2).status == StoreStatus::Ok, "LIVE9 mirror query fixture");
    const auto mixed = fetch(store, query);
    require(mixed.page.events.size() == 2 && mixed.page.events.back().network == mirror_metadata &&
        mixed.page.events.front().network == parse_network_evidence(wire), "LIVE9 mixed provenance IPC");
    const auto arp = encode_network_evidence(3, binding, "KSNET/1 A 100 7 3232235796 3232235806 2199023255559 0 1 1\n");
    const auto arp_metadata = parse_network_evidence(arp);
    require(arp.starts_with("KSNE/3 ") && arp_metadata && encode_network_evidence(*arp_metadata) == arp &&
        store.append({std::string(96, 'a'), network_source, arp, JournalMode::NetworkObservation, 100}).id == 3 &&
        store.index(3).status == StoreStatus::Ok, "LIVE9 ARP query fixture");
    const auto arp_page = fetch(store, query);
    require(arp_page.page.events.size() == 3 && arp_page.page.events.back().network == arp_metadata,
        "LIVE9 ARP historical query round trip");
    const auto discovery = encode_network_evidence(4, binding, "KSNET/1 D 100 7 3232235796 443 2\n");
    const auto discovery_metadata = parse_network_evidence(discovery);
    require(discovery.starts_with("KSNE/5 ") && discovery_metadata && encode_network_evidence(*discovery_metadata) == discovery &&
        store.append({std::string(96, 'a'), network_source, discovery, JournalMode::NetworkObservation, 100}).id == 4 &&
        store.index(4).status == StoreStatus::Ok, "LIVE9 discovery query fixture");
    const auto discovery_page = fetch(store, query);
    require(discovery_page.page.events.size() == 4 && discovery_page.page.events.back().network == discovery_metadata,
        "LIVE9 discovery historical query round trip");
    const auto ipv6 = encode_network_evidence(5, binding, "KSNET/1 V 100 7 4244635648 0 0 20 4244635648 0 0 30 17 41007 443 60 3 0\n", true, "fd00::/64");
    const auto ipv6_metadata = parse_network_evidence(ipv6);
    require(ipv6.starts_with("KSNE/7 ") && ipv6_metadata && encode_network_evidence(*ipv6_metadata) == ipv6 &&
        store.append({std::string(96, 'a'), network_source, ipv6, JournalMode::NetworkObservation, 100}).id == 5 &&
        store.index(5).status == StoreStatus::Ok, "LIVE9 IPv6 query fixture");
    const auto ipv6_page = fetch(store, query);
    require(ipv6_page.page.events.size() == 5 && ipv6_page.page.events.back().network == ipv6_metadata,
        "LIVE9 IPv6 historical query round trip");
    const auto vlan = encode_network_evidence(6, binding, "KSNET/2 V 100 7 4244635648 0 0 20 4244635648 0 0 30 17 41007 443 60 3 0 34984 42\n", true, "fd00::/64");
    const auto vlan_metadata = parse_network_evidence(vlan);
    require(vlan_metadata && vlan_metadata->packet.vlan == live_packet::VlanTag{34984, 42} &&
        encode_network_evidence(*vlan_metadata) == vlan &&
        store.append({std::string(96, 'a'), network_source, vlan, JournalMode::NetworkObservation, 100}).id == 6 &&
        store.index(6).status == StoreStatus::Ok, "LIVE9 VLAN query fixture");
    const auto vlan_page = fetch(store, query);
    require(vlan_page.page.events.size() == 6 && vlan_page.page.events.back().network == vlan_metadata, "LIVE9 VLAN query round trip");
    const auto ndp = encode_network_evidence(7, binding, "KSNET/1 N 100 7 4244635648 0 0 20 4278321152 0 1 4278190110 4244635648 0 0 30 135 64 2\n", true, "fd00::/64");
    const auto service = encode_network_evidence(8, binding, "KSNET/2 E 100 7 4244635648 0 0 10 4244635648 0 0 20 22 1 1\n", false, "fd00::/64");
    require(!ndp.empty() && !service.empty() && store.append({std::string(96, 'a'), network_source, ndp, JournalMode::NetworkObservation, 100}).id == 7 &&
        store.append({std::string(96, 'a'), network_source, service, JournalMode::NetworkObservation, 100}).id == 8 &&
        store.index(7).status == StoreStatus::Ok && store.index(8).status == StoreStatus::Ok, "LIVE9 NDP and IPv6 service fixtures");
    const auto richer = fetch(store, query);
    require(richer.page.events.size() == 8 && richer.page.events.at(6).network == parse_network_evidence(ndp) &&
        richer.page.events.at(7).network == parse_network_evidence(service), "LIVE9 richer historical query");
    auto rows = richer.page.events;
    std::ranges::reverse(rows);
    namespace ni = network_intelligence;
    const auto view = ni::project(rows, false);
    require(view && view->records == 8 && view->east_west.packets == 4 && view->east_west.bytes == 280 &&
        view->inbound.packets == 0 && view->outbound.packets == 0 && view->conversations.size() == 4 &&
        view->protocols.at(17).bytes == 280 && view->minutes.size() == 1, "LIVE10 scoped traffic projection");
    require(std::ranges::count_if(view->assets, [](const auto& entry) { return entry.first.address == "fd00::14"; }) == 3,
        "LIVE10 distinct interface/VLAN provenance");
    require(std::ranges::none_of(view->assets, [](const auto& entry) { return entry.first.address.starts_with("ff02:"); }),
        "LIVE10 multicast is not an asset");
    require(std::ranges::any_of(view->assets, [](const auto& entry) {
        const auto& a = entry.second;
        return a.services.contains(22) && a.services.at(22).signature == live_packet::ServiceSignature::Ssh2;
    }), "LIVE10 service evidence attribution");
    rows.push_back(rows.back()); require(!ni::project(rows, false), "LIVE10 duplicate evidence refusal");
    rows.pop_back(); rows.front().network.reset(); require(!ni::project(rows, false), "LIVE10 missing metadata refusal");
    require(!ni::project(std::vector<EventSummary>(ni::max_records + 1), false), "LIVE10 bound refusal");
    auto filtered = query; filtered.network_kind = NetworkKind::Discovery; filtered.network_address = "fd00::14";
    const auto services = fetch(store, filtered);
    require(services.page.events.size() == 1 && services.page.events.front().id == 8, "LIVE10 discovery address filter");
    filtered.network_address = "192.168.1.20";
    require(fetch(store, filtered).page.events.size() == 1 && fetch(store, filtered).page.events.front().id == 4,
        "LIVE10 IPv4 discovery filter");
    require(!decode_event_page(response_for(store, query), request_id, filtered), "LIVE10 wrong filter response refusal");
    filtered.mode = -1; require(encode_event_request(filtered, request_id).empty(), "LIVE10 non-network filter refusal");
    filtered.mode = 4; filtered.network_address = "example.invalid";
    require(encode_event_request(filtered, request_id).empty(), "LIVE10 hostname refusal");
    using R = NetworkRead;
    require(decode_network_accounting("KSIPC/1 NETWORK 0123456789abcdef ACTIVE 1 5 2 2 1 6 1 2 2\n", request_id, R::Capture).has_value() &&
        !decode_network_accounting("KSIPC/1 NETWORK 0123456789abcdef ACTIVE 1 5 2 2 0 6 1 2 2\n", request_id, R::Capture) &&
        decode_network_accounting("KSIPC/1 DISCOVERY 0123456789abcdef COMPLETE 4 4 1 1 2 0 2\n", request_id, R::Ports).has_value() &&
        decode_network_accounting("KSIPC/1 DISCOVERY_HOSTS 0123456789abcdef COMPLETE 4 2 1 1 0 1 0\n", request_id, R::Hosts).has_value() &&
        !decode_network_accounting("KSIPC/1 DISCOVERY_HOSTS 0123456789abcdef COMPLETE 4 2 1 1 1 1 0\n", request_id, R::Hosts),
        "LIVE10 typed accounting validation");
    std::cout << "LIVE10 bounded scoped topology, service history and accounting validation: PASS\n";
    // A burst of packet metadata must not displace older discovery/resolution
    // from the independently queried retained inventory evidence.
    for (std::uint64_t i = 9; i <= 82; ++i) {
        const auto busy = encode_network_evidence(i, binding, "KSNET/1 P 100 7 3232235796 3232235806 17 41001 443 80 3 0\n");
        const auto pushed = store.append({std::string(96, 'a'), network_source, busy, JournalMode::NetworkObservation, 200});
        require(pushed.status == StoreStatus::Ok && store.index(pushed.id).status == StoreStatus::Ok, "LIVE10 busy inventory fixture");
    }
    auto inventory = query; inventory.descending = true; inventory.network_kind = NetworkKind::Inventory;
    const auto catalog = fetch(store, inventory);
    require(catalog.page.events.size() == 4 && !catalog.page.more && catalog.page.events.front().id == 8 && catalog.page.events.back().id == 3,
        "LIVE10 independent inventory evidence under packet pressure");
    ni::InventoryBuilder builder;
    auto all = query; all.descending = true;
    for (;;) {
        const auto batch = fetch(store, all);
        require(builder.append(batch.page.events, batch.page.more), "LIVE10 catalog retained page accumulation");
        if (!batch.page.more) break;
        all.after = batch.page.events.back().id; all.revision = batch.page.revision; all.session = batch.session;
    }
    const auto complete = builder.snapshot();
    require(complete && complete->records == 82 && !complete->more && complete->east_west.packets == 78 &&
        complete->east_west.bytes == 6200 && std::ranges::any_of(complete->assets, [](const auto& entry) {
            return entry.second.services.contains(22) && entry.second.services.at(22).signature == live_packet::ServiceSignature::Ssh2;
        }) && std::ranges::all_of(complete->assets, [](const auto& entry) {
            return entry.second.evidence.size() <= ni::InventoryBuilder::evidence_per_asset;
        }), "LIVE10 complete catalog beyond recent packet volume");
    require(!builder.append(catalog.page.events, false) && !builder.snapshot(), "LIVE10 catalog replay after completion refusal");
    ni::InventoryBuilder duplicate;
    require(duplicate.append(catalog.page.events, true) && !duplicate.append(catalog.page.events, false) && !duplicate.snapshot(),
        "LIVE10 duplicate catalog cursor refusal");
    auto rollup = query; rollup.descending = true; rollup.network_kind = NetworkKind::Traffic;
    rollup.traffic_window = ReceiverWindow{200, 200};
    auto part = fetch(store, rollup);
    require(part.traffic && part.traffic->records == 32 && part.traffic->local_bytes == 2560 && part.page.more && part.page.events.empty(),
        "LIVE10 receiver-time aggregate first page");
    rollup.after = part.traffic->cursor; rollup.revision = part.page.revision; rollup.session = part.session;
    part = fetch(store, rollup);
    require(part.traffic && part.traffic->records == 32 && part.page.more, "LIVE10 aggregate second page");
    rollup.after = part.traffic->cursor;
    part = fetch(store, rollup);
    require(part.traffic && part.traffic->records == 10 && part.traffic->local_bytes == 800 && !part.page.more, "LIVE10 aggregate final page");
    rollup = query; rollup.descending = true; rollup.network_kind = NetworkKind::Traffic; rollup.traffic_window = ReceiverWindow{101, 199};
    require(fetch(store, rollup).traffic->records == 0, "LIVE10 empty receiver window not source clock");
    rollup.traffic_window = ReceiverWindow{100, 100}; rollup.network_address = "192.168.1.20";
    require(fetch(store, rollup).traffic->local_bytes == 160, "LIVE10 exact address receiver aggregate");
    require(!decode_event_page("KSIPC/1 EVENTS 0123456789abcdef OK 0123456789abcdef0123456789abcdef 1 0\nR 1 1 0 1 0 0 1 80\n", request_id, rollup),
        "LIVE10 malformed aggregate refusal");
    auto detail = query; detail.descending = true; detail.network_kind = NetworkKind::Traffic;
    detail.traffic_window = ReceiverWindow{100, 200}; detail.traffic_details = true;
    ni::InventoryBuilder history(true);
    for (;;) {
        const auto batch = fetch(store, detail);
        require(!batch.traffic && history.append(batch.page.events, batch.page.more), "LIVE10 detailed receiver window page");
        if (!batch.page.more) break;
        detail.after = batch.page.events.back().id; detail.revision = batch.page.revision; detail.session = batch.session;
    }
    const auto full_history = history.snapshot();
    require(full_history && full_history->records == 78 && full_history->east_west.bytes == 6200 &&
        full_history->protocols.at(17).packets == 78 && full_history->minutes.at(0).bytes == 6200 &&
        full_history->conversations.size() == 4 && std::ranges::any_of(full_history->conversations, [](const auto& entry) {
            return entry.second.packets == 75 && entry.second.bytes == 6000;
        }), "LIVE10 detailed cumulative conversation/protocol/port/minute totals");
    detail.after = 0; detail.revision = 0; detail.session.clear(); detail.traffic_window = ReceiverWindow{200, 200};
    auto wrong_window = detail; wrong_window.traffic_window = ReceiverWindow{100, 100};
    require(!decode_event_page(response_for(store, detail), request_id, wrong_window), "LIVE10 detailed receiver window refusal");
    detail.traffic_window.reset(); require(encode_event_request(detail, request_id).empty(), "LIVE10 detailed window required");
    ni::InventoryBuilder incremental(false, true);
    require(incremental.append(richer.page.events, false) && incremental.snapshot()->records == 8, "LIVE10 initial materialization");
    auto newer = query; newer.after = 8; newer.revision = fetch(store, query).page.revision; newer.session = session;
    const auto later = fetch(store, newer);
    require(incremental.append(later.page.events, later.page.more) && incremental.snapshot()->records == 16 &&
        !incremental.append(later.page.events, false) && !incremental.snapshot(), "LIVE10 incremental admission and replay refusal");
    std::cout << "LIVE10 detailed retained traffic and incremental catalog contracts: PASS\n";
    struct DeltaFixture final : SplitStoreOwner {
        std::vector<EventSummary> rows;
        mutable EventId requested{};
        std::uint64_t epoch{};
        bool waiting{};
        bool failed{};
        ReadResult<SplitCapacity> capacity() const override { return {}; }
        AppendResult append(const RawInput&) override { return {}; }
        IndexResult index(EventId) override { return {}; }
        SearchPage search(const SearchQuery&) const override { return {}; }
        PendingPage pending(EventId, std::optional<std::uint64_t>, std::size_t) const override { return {}; }
        CatalogDelta catalog_delta(EventId after) const override {
            requested = after;
            CatalogDelta result;
            result.expired_indexes = epoch;
            result.pending = waiting;
            result.page.status = failed ? StoreStatus::Unavailable : waiting ? StoreStatus::IndexPending : StoreStatus::Ok;
            if (!waiting && !failed) {
                for (const auto& row : rows) if (row.id > after) result.page.events.push_back(row);
            }
            return result;
        }
    } source;
    source.rows = richer.page.events;
    ni::MaterializedCatalog materialized;
    const auto now = ni::MaterializedCatalog::Clock::time_point{std::chrono::seconds(100)};
    materialized.step(source, now);
    const auto* published = materialized.read(now, 0, 100);
    require(published && published->view.records == 8 && source.requested == 0, "LIVE10 initial catalog publication");
    const auto rev = published->revision;
    source.rows.push_back(later.page.events.front());
    materialized.step(source, now + std::chrono::seconds(1));
    published = materialized.read(now + std::chrono::seconds(1), rev, 101);
    require(source.requested == 8 && published && published->view.records == 8, "LIVE10 stable publication during new admissions");
    const auto next = now + std::chrono::seconds(31);
    materialized.step(source, next);
    require(!materialized.read(next, rev, 131), "LIVE10 expired publication refusal");
    published = materialized.read(next, 0, 131);
    require(published && published->view.records == 9 && published->revision != rev && source.requested == 9, "LIVE10 next publication includes admission");
    source.waiting = true; materialized.step(source, next);
    require(!materialized.read(next, 0, 131), "LIVE10 pending index publication refusal");
    source.waiting = false; source.epoch = 1; source.rows.erase(source.rows.begin());
    materialized.step(source, next);
    require(!materialized.read(next, 0, 131), "LIVE10 index expiry invalidates publication");
    materialized.step(source, next);
    published = materialized.read(next, 0, 131);
    require(source.requested == 0 && published && published->view.records == 8, "LIVE10 catalog rebuild after expiry");
    source.failed = true; materialized.step(source, next);
    require(!materialized.read(next, 0, 131), "LIVE10 unavailable owner invalidates catalog");
    std::cout << "LIVE10 materialized catalog publication and expiry invalidation: PASS\n";

    rollup.traffic_window = ReceiverWindow{100, 86400100};
    require(encode_event_request(rollup, request_id).empty(), "LIVE10 oversized receiver window refusal");
    ni::RollingTraffic rate; rate.start(100);
    auto p = parse_network_evidence(wire)->packet;
    require(rate.note(p, 100) && !rate.snapshot(101) && rate.note(p, 101) && rate.note(p, 102), "LIVE10 rate startup");
    auto sample = rate.snapshot(102);
    require(sample && sample->seconds == 1 && sample->totals.east_west.packets == 1 && sample->totals.east_west.bytes == p.ip_bytes,
        "LIVE10 complete-second rate excludes current and startup");
    require(rate.note(p, 161) && rate.snapshot(161)->seconds == 60 && rate.snapshot(161)->totals.east_west.packets == 2,
        "LIVE10 rolling current-slot separation");
    require(rate.snapshot(162)->totals.east_west.packets == 2 && rate.snapshot(223)->totals.east_west.packets == 0 && !rate.note(p, 160),
        "LIVE10 bucket expiry and clock rollback refusal");
    require(decode_network_accounting("KSIPC/1 NETWORK_RATES 0123456789abcdef ACTIVE 60 0 0 0 0 2 160\n", request_id, R::Rates).has_value() &&
        !decode_network_accounting("KSIPC/1 NETWORK_RATES 0123456789abcdef STARTING 0 0 0 0 0 1 80\n", request_id, R::Rates) &&
        !decode_network_accounting("KSIPC/1 NETWORK_RATES 0123456789abcdef ACTIVE 61 0 0 0 0 0 0\n", request_id, R::Rates), "LIVE10 rate wire validation");
    std::cout << "LIVE10 independent inventory, receiver rollup and rolling rate contracts: PASS\n";
    std::cout << "LIVE10 retained catalog cumulative reconstruction and cursor refusal: PASS\n";
    auto response = response_for(store, query);
    const auto end = response.rfind(' ');
    require(end != response.npos && !decode_event_page(response.substr(0, end) + '\n', request_id, query), "LIVE8 missing metadata refusal");
    response[end + 1] = 'z';
    require(!decode_event_page(response, request_id, query), "LIVE8 malformed metadata refusal");
    std::cout << "LIVE8 typed historical event IPC and journal domain refusal: PASS\n";
    std::cout << "LIVE9 addressless provenance IPC round trip: PASS\n";
    std::cout << "LIVE9 ARP historical IPC round trip: PASS\n";
    std::cout << "LIVE9 discovery historical IPC round trip: PASS\n";
    std::cout << "LIVE9 IPv6 historical IPC round trip: PASS\n";
    std::cout << "LIVE9 VLAN historical IPC round trip: PASS\n";
    std::cout << "LIVE9 NDP and IPv6 service historical IPC round trip: PASS\n";
}
EventPage client_page(std::string_view dir, const EventQuery& q) {
    HealthClient client; client.begin_events(dir, request_id, q);
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (client.state() == HealthQueryState::Pending && std::chrono::steady_clock::now() < end) {
        client.advance(); std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    require(client.state() == HealthQueryState::Available && client.events().has_value(), "live client");
    return *client.events();
}
// Synthetic persistent typed records, no capture, probing or privileged setup.
void seed_network_volume(const std::string& base) {
    const auto raw = base + "/raw", index = base + "/index", manifest = base + "/manifest";
    for (const auto& path : {raw, index, manifest})
        require(std::filesystem::is_directory(path) && std::filesystem::is_empty(path), "new empty network fixture roots required");
    VolumeEventStore store(manifest, {raw}, {index}, true, {}, 1024 * 1024, true);
    const knetsentry::core::live_lan::Binding binding{"eth0", 7, 0xc0a8010aU, 0xffffff00U};
    const std::string_view lines[]{
        "KSNET/1 P 100 7 3232235796 3232235806 17 41001 443 80 3 0\n",
        "KSNET/1 A 100 7 3232235796 3232235806 2199023255559 0 1 1\n",
        "KSNET/1 D 100 7 3232235796 443 2\n",
        "KSNET/1 V 100 7 4244635648 0 0 20 4244635648 0 0 30 17 41007 443 60 3 0\n",
        "KSNET/2 P 100 7 3232235796 3232235806 17 41008 443 80 3 0 33024 42\n",
        "KSNET/1 N 100 7 4244635648 0 0 20 4278321152 0 1 4278190110 4244635648 0 0 30 135 64 2\n",
        "KSNET/2 E 100 7 4244635648 0 0 10 4244635648 0 0 20 22 1 1\n",
        "KSNET/1 H 100 7 3232235796 2199023255559\n",
        "KSNET/1 I 100 7 4244635648 0 0 10 4244635648 0 0 20 2199023255559\n"};
    for (std::uint64_t id = 1; id <= 9; ++id) {
        const auto kind = static_cast<std::size_t>(id - 1);
        const auto wire = encode_network_evidence(id, binding, lines[kind], kind == 3 || kind == 4 || kind == 5,
            kind == 3 || kind == 5 || kind == 6 || kind == 8 ? "fd00::/64" : "");
        require(!wire.empty(), "typed network fixture wire");
        const auto receipt = store.append({std::string(96, 'a'), network_source, wire, JournalMode::NetworkObservation, 100});
        require(receipt.status == StoreStatus::Ok && receipt.id == id && receipt.durability == Durability::Durable &&
            store.index(id).durability == Durability::Durable, "typed network fixture admission");
    }
}
// Test-only owner with explicit development-overlay support. The manager's
// production filesystem policy remains unchanged. Exercise its exact IPC
// server, volume search, audit and native client implementations.
void serve_network_volume(const std::string& base, std::string_view ipc_dir, std::string_view audit_dir) {
    require(geteuid() != 0, "network fixture must run as ordinary user");
    sigset_t signals{};
    require(sigemptyset(&signals) == 0 && sigaddset(&signals, SIGINT) == 0 &&
        sigaddset(&signals, SIGTERM) == 0 && sigprocmask(SIG_BLOCK, &signals, nullptr) == 0,
        "network fixture signal mask");
    VolumeEventStore store(base + "/manifest", {base + "/raw"}, {base + "/index"}, false, {}, 1024 * 1024, true);
    AuditLog audit; knetsentry::service::Lifecycle lifecycle; HealthTracker health(false); ManagerNetwork network; LocalIpcServer ipc;
    require(audit.open(audit_dir) && lifecycle.begin_start() && audit.record(AuditEvent::Starting) &&
        ipc.set_split_event_store(store) && ipc.enable_split_index(store) && ipc.open(ipc_dir, signals) && ipc.set_network(network) && lifecycle.mark_ready() &&
        audit.record(AuditEvent::Ready), "network fixture startup");
    require(ipc.serve(lifecycle, health, audit) && lifecycle.request_stop() && audit.record(AuditEvent::Stopping) &&
        lifecycle.complete_stop() && audit.record(AuditEvent::Stopped), "network fixture shutdown");
}
void client_network_check(std::string_view dir) {
    EventQuery q; q.source = network_source; q.mode = 4;
    const auto first = client_page(dir, q);
    require(first.page.status == StoreStatus::Ok && first.page.events.size() == 8 && first.page.more,
        "typed network live first page");
    for (std::size_t i = 0; i < first.page.events.size(); ++i) {
        const auto& row = first.page.events.at(i);
        require(row.id == i + 1 && row.network && row.network->sequence == i + 1 &&
            row.source_mode == JournalMode::NetworkObservation && row.source_unit == network_source, "typed network live identity");
    }
    require(first.page.events.at(4).network->packet.vlan == live_packet::VlanTag{33024, 42} &&
        first.page.events.at(5).network->packet.protocol == live_packet::LanProtocol::Ndp &&
        first.page.events.at(6).network->packet.service_signature == live_packet::ServiceSignature::Ssh2 &&
        first.page.events.at(7).network->packet.protocol == live_packet::LanProtocol::DiscoveryNeighbor, "richer typed network live metadata");
    q.after = 8; q.revision = first.page.revision; q.session = first.session;
    const auto next = client_page(dir, q);
    require(next.page.status == StoreStatus::Ok && next.page.events.size() == 1 && !next.page.more &&
        next.page.events.front().id == 9 && next.page.events.front().network &&
        next.page.events.front().network->sequence == 9, "typed network live continuation");
    q.session = std::string(32, 'f');
    require(client_page(dir, q).page.status == StoreStatus::Stale, "typed network live stale session refusal");
    q = {}; q.mode = 4; q.source = network_source; q.descending = true;
    q.network_kind = NetworkKind::Discovery; q.network_address = "fd00::14";
    const auto discovery = client_page(dir, q);
    require(discovery.page.events.size() == 2 && discovery.page.events.front().id == 9 && discovery.page.events.back().id == 7,
        "LIVE10 actual indexed discovery query");
    const auto projected = network_intelligence::project(discovery.page.events, discovery.page.more);
    require(projected && projected->assets.size() == 1 && projected->conversations.empty() &&
        projected->assets.begin()->second.neighbor_seen, "LIVE10 actual discovery projection");
    q.network_kind = NetworkKind::Inventory; q.network_address.clear();
    const auto inventory = client_page(dir, q);
    const auto catalog = network_intelligence::project(inventory.page.events, inventory.page.more);
    require(catalog && catalog->records == 6 && std::ranges::any_of(catalog->assets, [](const auto& entry) {
        return entry.first.address == "fd00::14" && std::ranges::any_of(entry.second.related_addresses, [](const auto& peer) { return peer.address == "192.168.1.20"; });
    }), "LIVE10 same-link dual-stack candidate through actual index");
    q.network_kind = NetworkKind::Traffic; q.traffic_window = ReceiverWindow{100, 100};
    const auto rollup = client_page(dir, q);
    require(rollup.traffic && rollup.traffic->records == 3 && rollup.traffic->local_bytes == 220 && !rollup.page.more && rollup.page.events.empty(),
        "LIVE10 actual receiver-time traffic rollup");
    q = {}; q.mode = 4; q.source = network_source; q.materialized_catalog = true;
    auto materialized = client_page(dir, q);
    const auto catalog_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!materialized.catalog && std::chrono::steady_clock::now() < catalog_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100)); materialized = client_page(dir, q);
    }
    require(materialized.catalog && materialized.catalog->caught_up && materialized.catalog->records == 9 &&
        materialized.catalog->total >= materialized.catalog->entries.size(), "LIVE10 actual manager materialized catalog");
    const auto total_assets = materialized.catalog->total;
    std::size_t seen = materialized.catalog->entries.size();
    bool service_seen = std::ranges::any_of(materialized.catalog->entries, [](const auto& e) { return std::ranges::any_of(e.asset.services, [](const auto& svc) { return svc.second.signature == live_packet::ServiceSignature::Ssh2; }); });
    bool candidate_seen = std::ranges::any_of(materialized.catalog->entries, [](const auto& e) { return !e.asset.related_addresses.empty(); });
    while (materialized.page.more) {
        q.after = seen; q.revision = materialized.page.revision; q.session = materialized.session;
        materialized = client_page(dir, q);
        require(materialized.catalog && materialized.catalog->records == 9 && materialized.catalog->total == total_assets, "LIVE10 materialized publication continuation");
        seen += materialized.catalog->entries.size();
        service_seen |= std::ranges::any_of(materialized.catalog->entries, [](const auto& e) { return std::ranges::any_of(e.asset.services, [](const auto& svc) { return svc.second.signature == live_packet::ServiceSignature::Ssh2; }); });
        candidate_seen |= std::ranges::any_of(materialized.catalog->entries, [](const auto& e) { return !e.asset.related_addresses.empty(); });
    }
    require(seen == total_assets && service_seen && candidate_seen, "LIVE10 complete materialized catalog and service counts");
    q.after = 1; q.revision = materialized.page.revision; q.session = std::string(32, 'f');
    require(client_page(dir, q).page.status == StoreStatus::Stale, "LIVE10 catalog stale session refusal");
    q = {}; q.mode = 4; q.source = network_source; q.descending = true; q.network_kind = NetworkKind::Traffic;
    q.traffic_window = ReceiverWindow{100, 100}; q.traffic_details = true;
    const auto detail = client_page(dir, q);
    require(detail.page.events.size() == 3 && !detail.traffic && !detail.page.more, "LIVE10 actual detailed history IPC");
    std::cout << "LIVE10 actual manager catalog and detailed history IPC: PASS\n";
    for (const auto kind : {NetworkRead::Capture, NetworkRead::Ports, NetworkRead::Hosts, NetworkRead::Rates}) {
        HealthClient client; client.begin_network(dir, request_id, kind);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (client.state() == HealthQueryState::Pending && std::chrono::steady_clock::now() < deadline) {
            client.advance(); std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        require(client.state() == HealthQueryState::Available && client.network() &&
            client.network()->kind == kind && client.network()->state == NetworkReadState::Inactive,
            "LIVE10 actual audited accounting response");
    }
    std::cout << "LIVE10 actual indexed network query and accounting IPC: PASS\n";
    std::cout << "LIVE10 actual inventory attribution, rollup and rate IPC: PASS\n";
    std::cout << "LIVE9 actual typed network IPC transport and native client: PASS\n";
}
void client_check(std::string_view dir) {
    EventQuery q; q.descending = true; q.outcome = 2;
    const auto first = client_page(dir, q);
    require(first.page.status == StoreStatus::Ok && first.page.events.size() == 8 && first.page.events.front().id == 20 && first.page.events.back().id == 6 && first.page.more, "live first");
    q.after = 6; q.revision = first.page.revision; q.session = first.session;
    const auto next = client_page(dir, q);
    require(next.page.status == StoreStatus::Ok && next.page.events.size() == 2 && next.page.events.front().id == 4 && next.page.events.back().id == 2 && !next.page.more, "live next");
    q.session = std::string(32, 'f'); require(client_page(dir, q).page.status == StoreStatus::Stale, "live stale instance");
}
} // namespace
int main(int argc, char** argv) try {
    if (argc == 2 && std::string_view(argv[1]) == "--live8-selftest") { live8_query_contract(); return 0; }
    ::umask(0077);
    if (argc == 3 && std::string_view(argv[1]) == "--seed") {
        // Test-only, never populate an existing database or a nonempty directory.
        require(std::filesystem::is_empty(argv[2]), "fixture requires a new empty private directory");
        SqliteEventStore store(argv[2]); populate(store);
        std::cout << "M6.8 synthetic persistent fixture: PASS\n"; return 0;
    }
    if (argc == 3 && std::string_view(argv[1]) == "--seed-index") {
        require(std::filesystem::is_empty(argv[2]), "index fixture requires an empty private directory");
        SqliteEventStore store(argv[2]); populate(store, 3, true, 3);
        std::cout << "LIVE6D.4.1 pending evidence fixture: PASS\n"; return 0;
    }
    if (argc == 3 && std::string_view(argv[1]) == "--seed-performance") {
        // Full current development capacity, not the future W-05 production store.
        static_assert(StoragePolicy::record_ceiling == 128);
        require(std::filesystem::is_empty(argv[2]), "performance fixture requires an empty private directory");
        SqliteEventStore store(argv[2]); populate(store, 128, false);
        std::cout << "M8.9 full-capacity indexed fixture: PASS\n"; return 0;
    }
    if (argc == 5 && std::string_view(argv[1]) == "--serve-network-volume") { serve_network_volume(argv[2], argv[3], argv[4]); return 0; }
    if (argc == 3 && std::string_view(argv[1]) == "--seed-network-volume") { seed_network_volume(argv[2]); return 0; }
    if (argc == 3 && std::string_view(argv[1]) == "--client-network") { client_network_check(argv[2]); return 0; }
    if (argc == 3 && std::string_view(argv[1]) == "--client") { client_check(argv[2]); return 0; }
    require(argc == 1, "arguments");
    MemoryEventStore memory; populate(memory); verify(memory); live8_query_contract();
    Fixture fixture;
    bool refused = false;
    try { SqliteEventStore missing(fixture.directory, LegacyIntegrityPolicy::Reject, {}, StorageOpenMode::ExistingV4); }
    catch (const std::runtime_error&) { refused = true; }
    require(refused && std::filesystem::is_empty(fixture.directory), "inspection created a database");
    { SqliteEventStore store(fixture.directory); populate(store); }
    { SqliteEventStore store(fixture.directory, LegacyIntegrityPolicy::Reject, {}, StorageOpenMode::ExistingV4); verify(store); }
    Fixture split;
    const auto raw = split.directory + "/raw", index = split.directory + "/index";
    require(mkdir(raw.c_str(), 0700) == 0 && mkdir(index.c_str(), 0700) == 0, "split directories");
    const SplitStorageConfig config{inspect_storage_location(raw, true), inspect_storage_location(index, true)};
    { SplitEventStore store(config, SplitOpenMode::CreateNew); populate(store); }
    {
        SplitEventStore store(config, SplitOpenMode::Existing); verify(store);
        // The index is independently required; never substitute pending raw rows.
        std::filesystem::rename(index, index + "-saved");
        require(mkdir(index.c_str(), 0700) == 0, "replacement index");
        const auto unavailable = fetch(store, {});
        require(unavailable.page.status != StoreStatus::Ok && unavailable.page.events.empty(), "unavailable index exposed rows");
        require(std::filesystem::is_empty(index), "query created fallback index");
        std::filesystem::remove(index); std::filesystem::rename(index + "-saved", index);
    }
    {
        SplitEventStore store(config, SplitOpenMode::Existing);
        require(fetch(store, {}).page.events.size() == 8, "split reopen query");
    }
    std::cout << "UX12 split event protocol, pagination, pending exclusion and unavailable index refusal: PASS\n";
    std::cout << "M6.8 bounded explorer protocol, global ordering, filter parity and continuation: PASS\n";
    return 0;
} catch (const std::exception& e) { std::cerr << "M6.8 test failure: " << e.what() << '\n'; return 1; }
