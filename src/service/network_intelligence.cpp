// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/service/network_intelligence.hpp>
#include <knetsentry/core/live_lan.hpp>
#include <algorithm>
#include <limits>
#include <set>

namespace knetsentry::service::network_intelligence {
namespace {
namespace lan = core::live_lan;
using agent::live_packet::LanProtocol;
using agent::live_packet::LanScope;
using agent::NetworkEvidence;
std::string segment(const NetworkEvidence& n) {
    const auto& p = n.packet;
    // Deliberately do not merge observations across interfaces, mirror
    // provenance, address families, or VLAN IDs. Unknown tag is not VLAN 0.
    return n.approved.interface + " #" + std::to_string(n.approved.index) +
        (n.addressless ? " mirror " : " addressed ") +
        (p.ipv6 ? n.ipv6_prefix : lan::address_text(n.approved.address & n.approved.mask) + "/" +
            std::to_string(lan::prefix_length(n.approved.mask))) +
        (p.vlan ? " VLAN " + std::to_string(p.vlan->tpid) + ":" + std::to_string(p.vlan->tci & 0xfffU) : " tag unknown");
}
std::string link_domain(const NetworkEvidence& n) {
    const auto& p = n.packet;
    return n.approved.interface + " #" + std::to_string(n.approved.index) +
        (n.addressless ? " mirror " : " addressed ") + lan::address_text(n.approved.address & n.approved.mask) + "/" +
        std::to_string(lan::prefix_length(n.approved.mask)) +
        (p.vlan ? " VLAN " + std::to_string(p.vlan->tpid) + ":" + std::to_string(p.vlan->tci & 0xfffU) : " tag unknown");
}
void mac_claim(Asset& asset, std::uint64_t mac, const NetworkEvidence& n) {
    if (mac == 0 || (mac & 0x010000000000ULL) != 0) return;
    if (asset.mac == 0) { asset.mac = mac; asset.link_domain = link_domain(n); }
    else if (asset.mac != mac || asset.link_domain != link_domain(n)) {
        asset.mac_conflict = true;
        const auto domain = link_domain(n);
        if (std::ranges::find(asset.conflicting_domains, domain) == asset.conflicting_domains.end()) asset.conflicting_domains.push_back(domain);
    }
}
Asset& touch(Projection& out, const AddressKey& key, const storage::EventSummary& row) {
    auto& a = out.assets[key];
    if (a.evidence.empty()) a.first_ms = a.last_ms = row.received_ms;
    else { a.first_ms = std::min(a.first_ms, row.received_ms); a.last_ms = std::max(a.last_ms, row.received_ms); }
    if (a.evidence.empty() || a.evidence.back() != row.id) a.evidence.push_back(row.id);
    return a;
}
bool add_traffic(Traffic& into, const Traffic& from) noexcept {
    if (from.packets > UINT64_MAX - into.packets || from.bytes > UINT64_MAX - into.bytes) return false;
    into.packets += from.packets; into.bytes += from.bytes; return true;
}
void associate(Projection& out) {
    for (auto& [key, asset] : out.assets) {
        (void)key; asset.related_addresses.clear();
    }
    // Candidate associations only: no automatic merge, authentication, or
    // cross-interface/VLAN inference. A conflicted claim blocks the group.
    using Claim = std::pair<std::string, std::uint64_t>;
    std::map<Claim, std::vector<AddressKey>> candidates;
    std::set<std::string> conflicted_domains;
    for (const auto& [key, asset] : out.assets) {
        if (!key.local || !asset.mac) continue;
        Claim claim{asset.link_domain, asset.mac};
        if (asset.mac_conflict) {
            conflicted_domains.insert(asset.link_domain);
            conflicted_domains.insert(asset.conflicting_domains.begin(), asset.conflicting_domains.end());
        }
        else candidates[claim].push_back(key);
    }
    for (const auto& [claim, keys] : candidates) {
        if (conflicted_domains.contains(claim.first) || keys.size() < 2 || keys.size() > 16) continue;
        for (const auto& key : keys) for (const auto& peer : keys)
            if (key != peer) out.assets.at(key).related_addresses.push_back(peer);
    }
}
} // namespace
void RollingTraffic::start(std::uint64_t second) noexcept {
    buckets_ = {}; last_second_ = second; first_full_second_ = second == UINT64_MAX ? second : second + 1U;
    started_ = second != UINT64_MAX;
}
bool RollingTraffic::note(const agent::live_packet::LanObservation& p, std::uint64_t second) noexcept {
    if (!started_ || second < last_second_) return false;
    last_second_ = second;
    if (p.protocol != LanProtocol::Tcp && p.protocol != LanProtocol::Udp && p.protocol != LanProtocol::Icmp && p.protocol != LanProtocol::Icmpv6) return true;
    if (p.ip_bytes < 20U || p.ip_bytes > 65575U || p.scope == LanScope::NeighborTargetLocal) return false;
    if (second < first_full_second_) return true;
    auto& b = buckets_.at(second % buckets_.size());
    if (b.second != second) b = {second, {}};
    auto& total = p.scope == LanScope::SourceLocal ? b.totals.outbound :
        p.scope == LanScope::DestinationLocal ? b.totals.inbound : b.totals.east_west;
    return add_traffic(total, {1, p.ip_bytes});
}
std::optional<LiveRateSnapshot> RollingTraffic::snapshot(std::uint64_t second) const noexcept {
    if (!started_ || second < last_second_ || second <= first_full_second_) return {};
    LiveRateSnapshot out;
    // The extra ring slot is reserved for the partial current second.
    out.seconds = std::min(window_seconds, second - first_full_second_);
    const auto first = second - out.seconds;
    for (const auto& b : buckets_) {
        if (b.second < first || b.second >= second) continue;
        if (!add_traffic(out.totals.inbound, b.totals.inbound) || !add_traffic(out.totals.outbound, b.totals.outbound) ||
            !add_traffic(out.totals.east_west, b.totals.east_west)) return {};
    }
    return out;
}
std::optional<Projection> project(std::span<const storage::EventSummary> rows, bool more) {
    if (rows.size() > max_records || (rows.empty() && more)) return std::nullopt;
    Projection out; out.records = rows.size(); out.more = more;
    std::uint64_t previous{};
    for (const auto& row : rows) {
        if (row.id == 0 || row.received_ms == 0 || row.received_ms > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) || (previous != 0 && row.id >= previous) || !row.network ||
            row.source_mode != agent::JournalMode::NetworkObservation || row.source_unit != agent::network_source) return std::nullopt;
        if (previous == 0) out.first_ms = out.last_ms = row.received_ms;
        else { out.first_ms = std::min(out.first_ms, row.received_ms); out.last_ms = std::max(out.last_ms, row.received_ms); }
        previous = row.id;
        const auto& n = *row.network;
        // Revalidate the typed representation before projecting it. Do not
        // create a second parser or permit producer-domain substitutions.
        const auto wire = agent::encode_network_evidence(n);
        if (wire.empty() || n.packet.observed_ms != row.time_ms || agent::parse_network_evidence(wire) != row.network) return std::nullopt;
        const auto& p = n.packet;
        const auto domain = segment(n);
        const auto key = [&](bool source, bool local) {
            return AddressKey{domain, p.ipv6 ? lan::ipv6_text(source ? p.source6 : p.destination6) :
                lan::address_text(source ? p.source : p.destination), local};
        };
        if (p.protocol == LanProtocol::DiscoveryTcp || p.protocol == LanProtocol::DiscoveryNeighbor) {
            auto& a = touch(out, key(false, true), row);
            if (p.protocol == LanProtocol::DiscoveryNeighbor) { a.neighbor_seen = true; mac_claim(a, p.target_mac, n); }
            else {
                a.discovery_seen = true;
                // Descending global IDs: first outcome is the latest admission.
                a.services.try_emplace(p.destination_port, Service{p.destination_port, p.discovery_result == 1,
                    p.service_signature, row.id, row.received_ms});
            }
            continue;
        }
        if (p.protocol == LanProtocol::Arp) {
            if (p.source != 0) { auto& a = touch(out, key(true, true), row); a.source_seen = true; mac_claim(a, p.sender_mac, n); }
            // Request target is only an address of interest, not a response.
            touch(out, key(false, true), row).target_only = true;
            continue;
        }
        if (p.protocol == LanProtocol::Ndp) {
            auto& a = touch(out, {domain, lan::ipv6_text(p.ndp_target6), true}, row);
            a.target_only = true;
            if (p.ndp_type == 136 && p.source6 == p.ndp_target6) a.source_seen = true;
            // Avoid turning solicited-node multicast into device inventory.
            if (lan::ipv6_unicast(p.source6)) {
                const auto prefix = lan::parse_ipv6_prefix(n.ipv6_prefix);
                if (prefix && lan::ipv6_contains(*prefix, p.source6)) touch(out, key(true, true), row).source_seen = true;
            }
            continue;
        }
        if (p.protocol != LanProtocol::Tcp && p.protocol != LanProtocol::Udp &&
            p.protocol != LanProtocol::Icmp && p.protocol != LanProtocol::Icmpv6) return std::nullopt;
        const bool source_local = p.scope != LanScope::DestinationLocal;
        const bool destination_local = p.scope != LanScope::SourceLocal;
        if (p.scope == LanScope::NeighborTargetLocal) return std::nullopt;
        const auto source = key(true, source_local), destination = key(false, destination_local);
        auto& from = touch(out, source, row); auto& to = touch(out, destination, row);
        from.source_seen = true; to.target_only = true;
        from.sent.add(p.ip_bytes); to.received.add(p.ip_bytes);
        const auto minute = row.received_ms / 60000U;
        from.minutes[minute].add(p.ip_bytes);
        if (source != destination) to.minutes[minute].add(p.ip_bytes);
        auto& direction = source_local && destination_local ? out.east_west : source_local ? out.outbound : out.inbound;
        direction.add(p.ip_bytes);
        const auto protocol = static_cast<std::uint16_t>(p.protocol);
        out.protocols[protocol].add(p.ip_bytes); out.minutes[minute].add(p.ip_bytes);
        out.conversations[{source, destination, protocol, p.source_port, p.destination_port}].add(p.ip_bytes);
    }
    associate(out);
    return out;
}
bool InventoryBuilder::append(std::span<const storage::EventSummary> rows, bool more) {
    if (!valid_ || (!incremental_ && complete_) || (last_id_ != 0 && !rows.empty() &&
        (incremental_ ? rows.front().id <= last_id_ : rows.front().id >= last_id_))) {
        valid_ = false; return false;
    }
    // Reuse the strict typed projection in newest-first order. An incremental
    // consumer accepts only ascending unique global IDs, even across pages.
    std::vector<storage::EventSummary> reversed;
    if (incremental_) {
        if (rows.size() > max_records) { valid_ = false; return false; }
        reversed.assign(rows.rbegin(), rows.rend());
    }
    const auto page = project(incremental_ ? std::span<const storage::EventSummary>(reversed) : rows, more);
    if (!page || page->records > std::numeric_limits<std::size_t>::max() - view_.records) {
        valid_ = false; return false;
    }
    for (const auto& [key, source] : page->assets) {
        if (!view_.assets.contains(key) && view_.assets.size() == max_assets) { valid_ = false; return false; }
        auto& dest = view_.assets[key];
        if (dest.evidence.empty()) { dest.first_ms = source.first_ms; dest.last_ms = source.last_ms; }
        else { dest.first_ms = std::min(dest.first_ms, source.first_ms); dest.last_ms = std::max(dest.last_ms, source.last_ms); }
        dest.source_seen |= source.source_seen; dest.target_only |= source.target_only;
        dest.discovery_seen |= source.discovery_seen; dest.neighbor_seen |= source.neighbor_seen;
        dest.mac_conflict |= source.mac_conflict;
        if (source.mac != 0) {
            if (dest.mac == 0) { dest.mac = source.mac; dest.link_domain = source.link_domain; }
            else if (dest.mac != source.mac || dest.link_domain != source.link_domain) {
                dest.mac_conflict = true;
                if (std::ranges::find(dest.conflicting_domains, source.link_domain) == dest.conflicting_domains.end()) {
                    if (dest.conflicting_domains.size() == 16) { valid_ = false; return false; }
                    dest.conflicting_domains.push_back(source.link_domain);
                }
            }
            for (const auto& domain : source.conflicting_domains) {
                if (std::ranges::find(dest.conflicting_domains, domain) != dest.conflicting_domains.end()) continue;
                if (dest.conflicting_domains.size() == 16) { valid_ = false; return false; }
                dest.conflicting_domains.push_back(domain);
            }
        }
        for (const auto& [port, service] : source.services) {
            if (const auto existing = dest.services.find(port); existing != dest.services.end()) {
                if (service.id > existing->second.id) existing->second = service;
                continue; // Newest admission wins in either scan direction.
            }
            if (services_ == max_services) { valid_ = false; return false; }
            dest.services.emplace(port, service); ++services_;
        }
        if (incremental_) {
            dest.evidence.insert(dest.evidence.begin(), source.evidence.begin(), source.evidence.end());
            if (dest.evidence.size() > evidence_per_asset) dest.evidence.resize(evidence_per_asset);
        } else for (const auto id : source.evidence) {
            if (dest.evidence.size() == evidence_per_asset) break;
            dest.evidence.push_back(id);
        }
        if (!add_traffic(dest.sent, source.sent) || !add_traffic(dest.received, source.received)) { valid_ = false; return false; }
        if (detailed_) for (const auto& [minute, total] : source.minutes) {
            if (!dest.minutes.contains(minute)) {
                if (asset_minutes_ == max_asset_minutes) { valid_ = false; return false; }
                ++asset_minutes_;
            }
            if (!add_traffic(dest.minutes[minute], total)) { valid_ = false; return false; }
        }
    }
    if (detailed_) {
        const auto merge = [](auto& into, const auto& from, std::size_t bound) {
            for (const auto& [key, total] : from) {
                if (!into.contains(key) && into.size() == bound) return false;
                if (!add_traffic(into[key], total)) return false;
            }
            return true;
        };
        if (!merge(view_.conversations, page->conversations, max_conversations) ||
            !merge(view_.protocols, page->protocols, 4) || !merge(view_.minutes, page->minutes, max_minutes)) {
            valid_ = false; return false;
        }
    }
    if (!add_traffic(view_.inbound, page->inbound) || !add_traffic(view_.outbound, page->outbound) ||
        !add_traffic(view_.east_west, page->east_west)) { valid_ = false; return false; }
    if (!rows.empty()) {
        if (view_.records == 0) { view_.first_ms = page->first_ms; view_.last_ms = page->last_ms; }
        else { view_.first_ms = std::min(view_.first_ms, page->first_ms); view_.last_ms = std::max(view_.last_ms, page->last_ms); }
        last_id_ = rows.back().id;
    }
    view_.records += page->records; view_.more = more; complete_ = !more;
    return true;
}
std::optional<Projection> InventoryBuilder::snapshot() const {
    if (!valid_ || (view_.records == 0 && !complete_)) return {};
    auto copy = view_; associate(copy); return copy;
}
void MaterializedCatalog::invalidate() noexcept {
    builder_ = InventoryBuilder(false, true); published_.reset(); epoch_.reset();
    verified_until_ = {}; after_ = 0; available_ = false; blocked_ = false;
}
void MaterializedCatalog::step(const storage::SplitStoreOwner& store, Clock::time_point now) {
    const auto delta = store.catalog_delta(after_);
    if (delta.page.status != storage::StoreStatus::Ok && delta.page.status != storage::StoreStatus::IndexPending) {
        invalidate(); return;
    }
    if (epoch_ && *epoch_ != delta.expired_indexes) {
        invalidate(); epoch_ = delta.expired_indexes; return; // Restart at zero, never reuse old rows.
    }
    epoch_ = delta.expired_indexes;
    if (delta.pending || delta.page.status == storage::StoreStatus::IndexPending) {
        published_.reset(); available_ = false; return;
    }
    if (blocked_) return;
    if (!builder_.append(delta.page.events, delta.page.more)) {
        published_.reset(); available_ = false; blocked_ = true; return;
    }
    if (!delta.page.events.empty()) after_ = delta.page.events.back().id;
    available_ = true; verified_until_ = now + std::chrono::seconds(5);
}
const MaterializedCatalog::Publication* MaterializedCatalog::read(Clock::time_point now, std::uint64_t revision, std::uint64_t receiver_ms) {
    if (!available_ || now >= verified_until_ || receiver_ms == 0) return nullptr;
    if (published_ && now < published_->until) {
        return revision == 0 || revision == published_->revision ? &*published_ : nullptr;
    }
    if (revision != 0 || publication_revision_ == static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) return nullptr;
    auto view = builder_.snapshot();
    if (!view) return nullptr;
    published_ = Publication{std::move(*view), ++publication_revision_, receiver_ms, now + std::chrono::seconds(30)};
    return &*published_;
}
} // namespace knetsentry::service::network_intelligence
