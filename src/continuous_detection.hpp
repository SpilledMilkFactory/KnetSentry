// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "traffic_core.hpp"
#include "rule_registry.hpp"
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <tuple>
#include <string>

namespace ks {
struct ApplicationObservation;
enum class LiveRule { tcp_ports, tcp_peers, udp_ports, udp_peers, tcp_outside, udp_outside,
    dns_ports, admin, legacy, smb, recurring, tcp_correlation, udp_correlation, dns_rcode };
inline constexpr RuleId rule_id(LiveRule rule){return static_cast<RuleId>(rule);}
static_assert(static_cast<unsigned>(LiveRule::dns_rcode)==static_cast<unsigned>(RuleId::dns_rcode));
const char* live_rule_title(LiveRule rule);
struct LiveEvidence {
    std::uint64_t observation{}, elapsed_ms{};
    Address source, destination;
    unsigned vlan{}, transport{}, port{};
    bool application{}; // true: application observation ID; false: accepted packet ordinal
};
struct LiveAlert {
    std::uint64_t id{};
    LiveRule rule{};
    unsigned count{}, rcode{};
    LiveEvidence first, last;
    std::uint64_t constituent_a{}, constituent_b{};
};
struct HistoryEvent { std::string session; std::int64_t started_ms{}; LiveAlert alert; };
struct HistoryQueueStats { std::uint64_t admitted{}, refused{}, committed{}; std::size_t pending{}; };
struct DetectionCounters {
    std::uint64_t accepted{}, evaluated{}, dns_evaluated{}, emitted{}, evicted{}, cleared{}, group_refused{}, correlation_refused{}, revision{}, epoch{};
    std::size_t retained{}, groups{}, correlations{};
    std::uint64_t history_admitted{}, history_refused{}, history_committed{};
    bool history_enabled{};
    bool active{};
};
struct DetectionSnapshot { DetectionCounters counters; std::vector<LiveAlert> rows; };
// Only the authorized capture worker submits observations. No packet payloads,
// database writes, active probes, or persisted rule state. All state is session-local.
class ContinuousDetection final {
public:
    static constexpr std::size_t group_limit=1024, recurring_limit=512, dns_limit=256,
        correlation_limit=512, alert_limit=256;
    void begin_session(const Scope& primary, const std::vector<Scope6>& ipv6={}, const std::vector<MonitorPrefix>& extra={});
    void end_session();
    bool configure_policy(const RulePolicy& policy); // next session only; refused while active
    RulePolicy session_policy() const;
    // GUI configures the next session before starting its acquisition worker.
    void configure_history(std::string session, std::int64_t started_ms);
    std::vector<HistoryEvent> history_batch() const;
    void acknowledge_history(std::size_t count); // single GUI consumer, after commit
    HistoryQueueStats history_stats() const;
    static constexpr std::size_t history_limit=512, history_batch_limit=32;
    void clear_dns();
    template<class Metadata> void observe(const Metadata& meta,std::uint64_t now) {
        const auto& packet=meta.packet;
        observe_packet(packet.source,packet.destination,packet.vlan,packet.protocol,meta.destination_port,now);
    }
    // Called under the metadata collector's consent lock, never from an unconsented path.
    void observe_dns(const ApplicationObservation& row);
    DetectionCounters counters() const;
    DetectionSnapshot snapshot() const;
private:
    using Key=std::tuple<LiveRule,unsigned,Address,Address,unsigned>;
    struct Group { std::set<Address> values; LiveEvidence first; bool emitted{}; };
    struct DnsGroup { std::set<std::string> names; LiveEvidence first; bool emitted{}; };
    struct Pair { std::optional<LiveAlert> ports, peers; bool emitted{}; };
    using Groups=std::map<Key,Group>;
    using CorrelationKey=std::tuple<unsigned,unsigned,Address>;
    void observe_packet(Address source,Address destination,unsigned vlan,unsigned transport,std::optional<unsigned> port,std::uint64_t now);
    bool local(const Address& address,unsigned vlan) const;
    bool self(const Address& address,unsigned vlan) const;
    bool usable(const LiveEvidence& evidence) const;
    void advance(std::uint64_t now);
    void add(Groups& groups,std::size_t cap,LiveRule rule,const LiveEvidence& evidence,Address destination,unsigned port,Address distinct);
    LiveAlert publish_alert(LiveAlert alert);
    void correlate(const LiveAlert& alert);
    void clear_groups();
    void update_sizes();
    mutable std::mutex mutex_;
    RulePolicy policy_, next_policy_;
    std::optional<Scope> primary_;
    std::vector<Scope6> ipv6_;
    std::vector<MonitorPrefix> extra_;
    Groups minute_groups_, recurring_groups_;
    std::map<Key,DnsGroup> dns_groups_;
    std::map<CorrelationKey,Pair> correlations_;
    std::deque<LiveAlert> alerts_;
    DetectionCounters counters_;
    std::string history_session_, next_history_session_;
    std::int64_t history_started_ms_{}, next_history_started_ms_{};
    std::deque<HistoryEvent> history_;
    HistoryQueueStats history_stats_;
    std::uint64_t last_ms_{}, minute_{}, recurring_bucket_{}, correlation_bucket_{};
};
}
