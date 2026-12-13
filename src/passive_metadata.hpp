// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "traffic_core.hpp"
#include "continuous_detection.hpp"
#include <memory>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>
#include <deque>
#include <mutex>

namespace ks {
struct DnsAddressAnswer {
    std::string owner;
    Address address;
    std::uint32_t ttl{};
};
struct DnsMetadata {
    std::string question;
    unsigned transaction{}, type{}, rcode{};
    bool response{};
    std::optional<DnsAddressAnswer> first_address;
};
struct ApplicationMetadata {
    std::string protocol, summary;
    std::optional<DnsMetadata> dns{};
};
// DNS on port 53 (UDP or one exactly framed TCP segment), HTTP start-line
// hints and TLS record-envelope hints on conventional ports. No stream assembly.
// An empty result means unsupported, malformed, incomplete or outside policy.
std::optional<ApplicationMetadata> parse_application(unsigned protocol, unsigned source_port,
    unsigned destination_port, std::span<const std::uint8_t> payload);
inline bool application_candidate(unsigned protocol, unsigned source, unsigned destination) {
    const auto has=[&](unsigned port){return source==port || destination==port;};
    return (protocol==17u && has(53)) || (protocol==6u && (has(53)||has(80)||has(8080)||has(443)||has(8443)));
}
struct ApplicationObservation {
    std::uint64_t id{}, elapsed_ms{};
    Address source, destination;
    unsigned vlan{}, transport{}, source_port{}, destination_port{};
    ApplicationMetadata metadata;
};
struct ApplicationCounters {
    std::uint64_t candidates{}, observed{}, unavailable{}, evicted{}, cleared{}, revision{};
    std::size_t retained{};
    bool active{}, enabled{};
};
struct ApplicationSnapshot { ApplicationCounters counters; std::vector<ApplicationObservation> rows; };
// Opt-in session-local observations. Only accepted frames may be submitted.
// Disabling clears retained names immediately; aggregate counts remain.
class PassiveMetadata final {
public:
    static constexpr std::size_t capacity=1024, page_size=200;
    void set_detection(std::shared_ptr<ContinuousDetection> detection) {
        std::lock_guard lock(mutex_); detection_=std::move(detection);
    }
    std::uint64_t consent_generation() const { return consent_.load(); }
    bool enabled() const { return (consent_generation()&1u)!=0u; }
    void set_enabled(bool value) {
        std::lock_guard lock(mutex_);
        if (enabled()==value) return;
        counters_.enabled=value;
        if (!value) { counters_.cleared+=rows_.size(); rows_.clear(); counters_.retained=0; if (detection_) detection_->clear_dns(); }
        consent_.fetch_add(1); ++counters_.revision;
    }
    void begin_session() {
        std::lock_guard lock(mutex_); rows_.clear();
        const auto revision=counters_.revision+1;
        counters_={}; counters_.revision=revision; counters_.active=true; counters_.enabled=enabled();
    }
    void end_session() {
        std::lock_guard lock(mutex_);
        if (counters_.active) { counters_.active=false; ++counters_.revision; }
    }
    template<class Metadata>
    void observe(const Metadata& packet, std::span<const std::uint8_t> frame,
                 std::optional<TransportSlice> slice, std::uint64_t now, std::optional<std::uint64_t> generation={}) {
        const auto admitted_generation=generation.value_or(consent_generation());
        if ((admitted_generation&1u)==0u || !packet.source_port || !packet.destination_port) return;
        const auto& p=packet.packet;
        const auto source=*packet.source_port, destination=*packet.destination_port;
        if (p.vlan>4094u || source>65535u || destination>65535u || !application_candidate(p.protocol,source,destination)) return;
        if (slice && slice->length==0u && p.protocol==6u) return; // empty ACK etc.
        std::lock_guard lock(mutex_);
        if (!counters_.active || !counters_.enabled || consent_generation()!=admitted_generation) return;
        ++counters_.candidates; ++counters_.revision;
        std::optional<ApplicationMetadata> result;
        if (slice && slice->offset<=frame.size() && slice->length<=frame.size()-slice->offset)
            result=parse_application(p.protocol,source,destination,frame.subspan(slice->offset,slice->length));
        if (!result) { ++counters_.unavailable; return; }
        rows_.push_front({counters_.observed+1,now,p.source,p.destination,p.vlan,p.protocol,source,destination,std::move(*result)});
        ++counters_.observed;
        if (detection_) detection_->observe_dns(rows_.front());
        if (rows_.size()>capacity) { rows_.pop_back(); ++counters_.evicted; }
        counters_.retained=rows_.size();
    }
    ApplicationCounters counters() const { std::lock_guard lock(mutex_); return counters_; }
    std::optional<ApplicationSnapshot> snapshot(std::optional<std::uint64_t> known={}) const {
        std::lock_guard lock(mutex_);
        if (known && *known==counters_.revision) return {};
        ApplicationSnapshot result{counters_,{}};
        const auto count=std::min(page_size,rows_.size());
        result.rows.assign(rows_.begin(),rows_.begin()+static_cast<std::ptrdiff_t>(count));
        return result;
    }
private:
    std::shared_ptr<ContinuousDetection> detection_;
    std::atomic_uint64_t consent_{0};
    mutable std::mutex mutex_;
    ApplicationCounters counters_;
    std::deque<ApplicationObservation> rows_;
};
}
