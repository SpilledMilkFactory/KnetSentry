// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "continuous_detection.hpp"
#include "passive_metadata.hpp"
#include <algorithm>
namespace ks {
const char* live_rule_title(LiveRule rule) {
    switch (rule) {
    case LiveRule::tcp_ports: return "Many TCP destination ports";
    case LiveRule::tcp_peers: return "Many LAN destinations on one TCP port";
    case LiveRule::udp_ports: return "Many UDP destination ports";
    case LiveRule::udp_peers: return "Many LAN destinations on one UDP port";
    case LiveRule::tcp_outside: return "Many outside-subnet TCP destinations";
    case LiveRule::udp_outside: return "Many outside-subnet UDP destinations";
    case LiveRule::dns_ports: return "Multiple outside-subnet UDP DNS-port destinations";
    case LiveRule::admin: return "Inbound remote-administration-port traffic";
    case LiveRule::legacy: return "Legacy service-port traffic";
    case LiveRule::smb: return "SMB-port subnet-boundary traffic";
    case LiveRule::recurring: return "Recurring outside-subnet TCP observations";
    case LiveRule::tcp_correlation: return "Correlated TCP discovery patterns";
    case LiveRule::udp_correlation: return "Correlated UDP discovery patterns";
    case LiveRule::dns_rcode: return "Reported DNS response-code pattern";
    }
    return "Unknown rule";
}
void ContinuousDetection::clear_groups() {
    minute_groups_.clear(); recurring_groups_.clear(); dns_groups_.clear(); correlations_.clear(); update_sizes();
}
void ContinuousDetection::update_sizes() {
    counters_.groups=minute_groups_.size()+recurring_groups_.size()+dns_groups_.size();
    counters_.correlations=correlations_.size(); counters_.retained=alerts_.size();
}
void ContinuousDetection::begin_session(const Scope& primary,const std::vector<Scope6>& ipv6,const std::vector<MonitorPrefix>& extra) {
    std::lock_guard lock(mutex_);
    const auto revision=counters_.revision+1, epoch=counters_.epoch+1;
    counters_={}; counters_.revision=revision; counters_.epoch=epoch; alerts_.clear(); clear_groups(); primary_.reset(); ipv6_.clear(); extra_.clear();
    last_ms_=minute_=recurring_bucket_=correlation_bucket_=0;
    const auto valid=Scope::create(primary.local,primary.prefix);
    if (!valid || *valid!=primary || !valid_scopes6(ipv6) || !valid_monitor_prefixes(extra)) return;
    primary_=primary; ipv6_=ipv6; extra_=extra;
    history_session_=std::move(next_history_session_); next_history_session_.clear();
    history_started_ms_=next_history_started_ms_; next_history_started_ms_=0;
    counters_.active=true; counters_.history_enabled=!history_session_.empty();
}
void ContinuousDetection::configure_history(std::string session,std::int64_t started_ms) {
    std::lock_guard lock(mutex_);
    if (counters_.active) return;
    next_history_session_=session.size()==36u && started_ms>0 ? std::move(session) : std::string{};
    next_history_started_ms_=started_ms;
}
std::vector<HistoryEvent> ContinuousDetection::history_batch() const {
    std::lock_guard lock(mutex_);
    return {history_.begin(),history_.begin()+static_cast<std::ptrdiff_t>(std::min(history_.size(),history_batch_limit))};
}
void ContinuousDetection::acknowledge_history(std::size_t count) {
    std::lock_guard lock(mutex_);
    if (count>history_.size()) return;
    while (count--) {
        if (history_.front().session==history_session_ && counters_.history_enabled) ++counters_.history_committed;
        history_.pop_front(); ++history_stats_.committed;
    }
}
HistoryQueueStats ContinuousDetection::history_stats() const {
    std::lock_guard lock(mutex_);
    auto result=history_stats_; result.pending=history_.size(); return result;
}
void ContinuousDetection::end_session() {
    std::lock_guard lock(mutex_);
    if (!counters_.active) return;
    counters_.active=false; clear_groups(); ++counters_.revision;
}
void ContinuousDetection::clear_dns() {
    std::lock_guard lock(mutex_);
    dns_groups_.clear();
    const auto removed=std::erase_if(alerts_,[](const LiveAlert& alert){return alert.rule==LiveRule::dns_rcode;});
    counters_.cleared+=removed; update_sizes(); ++counters_.revision;
}
bool ContinuousDetection::local(const Address& address,unsigned vlan) const {
    return primary_ && monitored_address(*primary_,ipv6_,extra_,vlan,address);
}
bool ContinuousDetection::self(const Address& address,unsigned vlan) const {
    if (!primary_ || vlan) return false;
    if (const auto* ip=std::get_if<Ip>(&address.value)) return *ip==primary_->local;
    return host6(ipv6_,std::get<Ip6>(address.value));
}
bool ContinuousDetection::usable(const LiveEvidence& evidence) const {
    return primary_ && evidence.vlan<=4094u && evidence.source.value.index()==evidence.destination.value.index() &&
        evidence.source!=evidence.destination && (local(evidence.source,evidence.vlan)||local(evidence.destination,evidence.vlan)) &&
        monitored_endpoint(*primary_,extra_,evidence.vlan,evidence.source) && monitored_endpoint(*primary_,extra_,evidence.vlan,evidence.destination);
}
void ContinuousDetection::advance(std::uint64_t now) {
    last_ms_=now;
    if (now/60000u!=minute_) { minute_=now/60000u; minute_groups_.clear(); dns_groups_.clear(); }
    if (now/900000u!=recurring_bucket_) { recurring_bucket_=now/900000u; recurring_groups_.clear(); }
    if (now/300000u!=correlation_bucket_) { correlation_bucket_=now/300000u; correlations_.clear(); }
}
LiveAlert ContinuousDetection::publish_alert(LiveAlert alert) {
    alert.id=++counters_.emitted;
    if (counters_.history_enabled && alert.rule!=LiveRule::dns_rcode) {
        if (history_.size()>=history_limit) { ++history_stats_.refused; ++counters_.history_refused; }
        else { history_.push_back({history_session_,history_started_ms_,alert}); ++history_stats_.admitted; ++counters_.history_admitted; }
    }
    alerts_.push_front(alert);
    if (alerts_.size()>alert_limit) { alerts_.pop_back(); ++counters_.evicted; }
    return alert;
}
void ContinuousDetection::correlate(const LiveAlert& alert) {
    const bool is_port_diversity=alert.rule==LiveRule::tcp_ports || alert.rule==LiveRule::udp_ports;
    if (!is_port_diversity && alert.rule!=LiveRule::tcp_peers && alert.rule!=LiveRule::udp_peers) return;
    const auto& evidence=alert.last;
    if (!local(evidence.source,evidence.vlan)) return;
    const CorrelationKey key{evidence.vlan,evidence.transport,evidence.source};
    auto it=correlations_.find(key);
    if (it==correlations_.end()) {
        if (correlations_.size()>=correlation_limit) { ++counters_.correlation_refused; return; }
        it=correlations_.try_emplace(key).first;
    }
    auto& pair=it->second;
    if (pair.emitted) return;
    (is_port_diversity?pair.ports:pair.peers)=alert;
    if (!pair.ports || !pair.peers) return;
    const auto& a=*pair.ports; const auto& b=*pair.peers;
    auto first=a.last;
    auto last=b.last;
    if (first.observation==last.observation) first=a.first;
    // Each threshold requires distinct packets; preserve two different examples
    // even if both rules crossed on the same accepted observation.
    if (first.observation==last.observation) return;
    auto first_id=a.id, last_id=b.id;
    if (std::tie(first.elapsed_ms,first.observation)>std::tie(last.elapsed_ms,last.observation)) { std::swap(first,last); std::swap(first_id,last_id); }
    publish_alert({0,evidence.transport==6u?LiveRule::tcp_correlation:LiveRule::udp_correlation,2,0,first,last,first_id,last_id});
    pair.emitted=true;
}
void ContinuousDetection::add(Groups& groups,std::size_t cap,LiveRule rule,const LiveEvidence& evidence,Address destination,unsigned port,Address distinct,unsigned threshold) {
    const Key key{rule,evidence.vlan,evidence.source,destination,port};
    auto it=groups.find(key);
    if (it==groups.end()) {
        if (groups.size()>=cap) { ++counters_.group_refused; return; }
        it=groups.try_emplace(key).first; it->second.first=evidence;
    }
    auto& group=it->second;
    if (group.emitted) return;
    group.values.insert(distinct);
    if (group.values.size()<threshold) return;
    group.emitted=true; group.values.clear();
    const auto alert=publish_alert({0,rule,threshold,0,group.first,evidence,0,0});
    correlate(alert);
}
void ContinuousDetection::observe_packet(Address source,Address destination,unsigned vlan,unsigned transport,std::optional<unsigned> port,std::uint64_t now) {
    std::lock_guard lock(mutex_);
    if (!counters_.active) return;
    ++counters_.accepted; ++counters_.revision;
    if (now<last_ms_) return;
    advance(now);
    const LiveEvidence evidence{counters_.accepted,now,source,destination,vlan,transport,port.value_or(0),false};
    if (usable(evidence) && (transport==6u || transport==17u) && port && *port>0u && *port<=65535u) {
        ++counters_.evaluated;
        const bool src_local=local(source,vlan), dst_local=local(destination,vlan);
        const bool src_self=self(source,vlan), dst_self=self(destination,vlan), tcp=transport==6u;
        const auto record=[&](LiveRule rule,Address dest,unsigned key_port,Address distinct,unsigned threshold) {
            add(minute_groups_,group_limit,rule,evidence,dest,key_port,distinct,threshold);
        };
        if (dst_local && !src_self && !dst_self) {
            record(tcp?LiveRule::tcp_ports:LiveRule::udp_ports,destination,0,Address{static_cast<Ip>(*port)},12);
            record(tcp?LiveRule::tcp_peers:LiveRule::udp_peers,{},*port,destination,8);
        }
        if (src_local && !dst_local && !src_self) {
            record(tcp?LiveRule::tcp_outside:LiveRule::udp_outside,{},0,destination,12);
            if (tcp) add(recurring_groups_,recurring_limit,LiveRule::recurring,evidence,destination,*port,Address{static_cast<Ip>(minute_%15u)},5);
            else if (*port==53u) record(LiveRule::dns_ports,{},53,destination,4);
        }
        if (tcp) {
            if (!src_local && dst_local && (*port==3389u || *port==5900u || *port==5985u || *port==5986u)) record(LiveRule::admin,destination,*port,{},1);
            if (*port==21u || *port==23u || *port==110u || *port==143u) record(LiveRule::legacy,destination,*port,{},1);
            if (*port==445u && src_local!=dst_local) record(LiveRule::smb,destination,*port,{},1);
        }
    }
    update_sizes();
}
void ContinuousDetection::observe_dns(const ApplicationObservation& row) {
    std::lock_guard lock(mutex_);
    if (!counters_.active || !row.id || row.elapsed_ms<last_ms_ || !row.metadata.dns || row.source_port!=53u ||
        row.destination_port==0u || row.destination_port==53u || row.destination_port>65535u || (row.transport!=6u && row.transport!=17u)) return;
    const auto& dns=*row.metadata.dns;
    if (!dns.response || (dns.rcode!=2u && dns.rcode!=3u && dns.rcode!=5u) || dns.question.empty() || dns.question=="." || dns.question.size()>253u) return;
    const LiveEvidence evidence{row.id,row.elapsed_ms,row.source,row.destination,row.vlan,row.transport,row.destination_port,true};
    if (!usable(evidence)) return;
    auto name=dns.question;
    for (auto& ch:name) {
        if (ch>='A' && ch<='Z') ch=static_cast<char>(ch-'A'+'a');
        if (!((ch>='a' && ch<='z') || (ch>='0' && ch<='9') || ch=='.' || ch=='-' || ch=='_')) return;
    }
    advance(row.elapsed_ms); ++counters_.dns_evaluated; ++counters_.revision;
    const Key key{LiveRule::dns_rcode,row.vlan,row.source,row.destination,dns.rcode*256u+row.transport};
    auto it=dns_groups_.find(key);
    if (it==dns_groups_.end()) {
        if (dns_groups_.size()>=dns_limit) { ++counters_.group_refused; update_sizes(); return; }
        it=dns_groups_.try_emplace(key).first; it->second.first=evidence;
    }
    auto& group=it->second;
    const unsigned threshold=dns.rcode==3u?8u:5u;
    if (!group.emitted) {
        group.names.insert(std::move(name));
        if (group.names.size()>=threshold) {
            group.emitted=true; group.names.clear(); publish_alert({0,LiveRule::dns_rcode,threshold,dns.rcode,group.first,evidence,0,0});
        }
    }
    update_sizes();
}
DetectionCounters ContinuousDetection::counters() const { std::lock_guard lock(mutex_); return counters_; }
DetectionSnapshot ContinuousDetection::snapshot() const {
    std::lock_guard lock(mutex_); return {counters_,{alerts_.begin(),alerts_.end()}};
}
}
