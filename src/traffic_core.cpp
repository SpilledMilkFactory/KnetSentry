// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "traffic_core.hpp"
#include <algorithm>

namespace ks {
namespace {
struct Ethernet { std::size_t offset; unsigned type, vlan; };
std::optional<Ethernet> ethernet(std::span<const std::uint8_t> f, std::size_t wire) {
    if (f.size()<14 || f.size()>wire) return {};
    const auto word=[&](std::size_t i){return (static_cast<unsigned>(f[i])<<8)|f[i+1];};
    const auto type=word(12);
    if (type!=0x8100u) return Ethernet{14,type,0};
    if (f.size()<18) return {};
    const auto vlan=word(14)&0xfffu;
    if (vlan==0 || vlan==4095) return {};
    return Ethernet{18,word(16),vlan};
}
// Caller has validated IP boundaries; require complete transport payload and
// exclude IP fragmentation before interpreting application bytes.
std::optional<TransportSlice> transport_slice(std::span<const std::uint8_t> frame,
        std::size_t offset, std::size_t length, unsigned protocol) {
    if (offset > frame.size() || length > frame.size()-offset) return {};
    const auto transport=frame.subspan(offset,length);
    std::size_t header=0;
    if (protocol==17u) {
        if (length<8u || ((static_cast<std::size_t>(transport[4])<<8)|transport[5])!=length) return {};
        header=8;
    } else if (protocol==6u) {
        if (length<20u) return {};
        header=static_cast<std::size_t>(transport[12]>>4)*4;
        if (header<20u || header>length) return {};
    } else return {};
    return TransportSlice{offset+header,length-header};
}
Ip mask4(unsigned prefix) { return 0xffffffffu << (32-prefix); }
bool private4(Ip ip) { return (ip&0xff000000u)==0x0a000000u || (ip&0xfff00000u)==0xac100000u || (ip&0xffff0000u)==0xc0a80000u; }
bool unicast(Ip address, const Scope& scope) {
    const auto first = address >> 24;
    return first != 0 && first != 127 && first < 224 && address != scope.network && address != scope.broadcast;
}
bool scoped(const Packet& packet, const Scope& scope) {
    return packet.vlan == 0 && packet.source != packet.destination && packet.bytes >= 20 &&
        unicast(packet.source, scope) && unicast(packet.destination, scope) &&
        (scope.contains(packet.source) || scope.contains(packet.destination));
}
}
bool MonitorPrefix::valid() const {
    if (vlan>4094) return false;
    if (const auto* ip=std::get_if<Ip>(&network.value)) {
        if (prefix<8 || prefix>30) return false;
        const auto mask=mask4(prefix);
        return (*ip&mask)==*ip && private4(*ip) && private4(*ip|~mask) &&
            ((*ip>>24)==10u || ((*ip>>24)==172u && prefix>=12) || ((*ip>>24)==192u && prefix>=16));
    }
    const Scope6 s{std::get<Ip6>(network.value),prefix};
    return s.valid() && s.network()==s.local;
}
bool MonitorPrefix::contains(const Address& address) const {
    if (!valid() || address.value.index()!=network.value.index()) return false;
    if (const auto* ip=std::get_if<Ip>(&address.value)) {
        const auto net=std::get<Ip>(network.value), mask=mask4(prefix);
        return (*ip&mask)==net && *ip!=net && *ip!=(net|~mask);
    }
    return Scope6{std::get<Ip6>(network.value),prefix}.contains(std::get<Ip6>(address.value));
}
bool MonitorPrefix::boundary(Ip address) const {
    const auto* ip=std::get_if<Ip>(&network.value);
    return ip && valid() && (address==*ip || address==(*ip|~mask4(prefix)));
}
bool valid_monitor_prefixes(const std::vector<MonitorPrefix>& prefixes) {
    if (prefixes.size()>max_monitor_prefixes) return false;
    for (auto it=prefixes.begin();it!=prefixes.end();++it)
        if (!it->valid() || std::find(prefixes.begin(),it,*it)!=it) return false;
    return true;
}
std::optional<std::vector<MonitorPrefix>> parse_monitor_prefixes(std::string_view text) {
    std::vector<MonitorPrefix> result;
    if (text.size()>1024) return {};
    while (!text.empty()) {
        const auto sep=text.find(';'); const auto item=text.substr(0,sep);
        const auto at=item.find('@'), slash=item.find('/');
        if (at==std::string_view::npos || slash==std::string_view::npos || at>=slash || result.size()>=max_monitor_prefixes) return {};
        unsigned vlan=0,prefix=0;
        const auto number=[](std::string_view s,unsigned& v){const auto r=std::from_chars(s.data(),s.data()+s.size(),v); return r.ec==std::errc{} && r.ptr==s.data()+s.size();};
        const auto ip=parse_address(item.substr(at+1,slash-at-1));
        if (!number(item.substr(0,at),vlan) || !number(item.substr(slash+1),prefix) || !ip) return {};
        const MonitorPrefix p{vlan,*ip,prefix};
        if (!p.valid() || std::find(result.begin(),result.end(),p)!=result.end()) return {};
        result.push_back(p);
        if (sep==std::string_view::npos) break;
        text.remove_prefix(sep+1); if (text.empty()) return {};
    }
    return result;
}
std::string monitor_prefixes_text(const std::vector<MonitorPrefix>& prefixes) {
    std::string out;
    for (const auto& p:prefixes) { if (!out.empty()) out+=';'; out+=std::to_string(p.vlan)+"@"+address_text(p.network)+"/"+std::to_string(p.prefix); }
    return out;
}
bool monitored_address(const Scope& primary,const std::vector<Scope6>& ipv6_scopes,const std::vector<MonitorPrefix>& extra,unsigned vlan,const Address& address) {
    if (vlan==0) {
        if (const auto* ip=std::get_if<Ip>(&address.value)) { if (primary.contains(*ip)) return true; }
        else if (local6(ipv6_scopes,std::get<Ip6>(address.value))) return true;
    }
    return std::any_of(extra.begin(),extra.end(),[&](const auto& p){return p.vlan==vlan && p.contains(address);});
}
bool monitored_endpoint(const Scope& primary,const std::vector<MonitorPrefix>& extra,unsigned vlan,const Address& address) {
    if (const auto* ip=std::get_if<Ip>(&address.value)) {
        const auto first=*ip>>24;
        if (first==0 || first==127 || first>=224 || (vlan==0 && (*ip==primary.network || *ip==primary.broadcast))) return false;
        return std::none_of(extra.begin(),extra.end(),[&](const auto& p){return p.vlan==vlan && p.boundary(*ip);});
    }
    return unicast6(std::get<Ip6>(address.value));
}
std::optional<PacketMetadata> ethernet_ipv4(std::span<const std::uint8_t> frame, std::size_t wire_bytes, std::optional<TransportSlice>* payload) {
    if (payload) payload->reset();
    const auto link=ethernet(frame,wire_bytes);
    if (!link || link->type!=0x0800 || frame.size()<link->offset+20) return {};
    const auto ip = frame.subspan(link->offset);
    const auto ihl = static_cast<std::size_t>(ip[0] & 15u) * 4;
    const auto length = static_cast<std::uint16_t>((static_cast<unsigned>(ip[2]) << 8) | ip[3]);
    if ((ip[0] >> 4) != 4 || ihl < 20 || ihl > ip.size() || ihl > length || length > wire_bytes - link->offset) return {};
    const auto address = [&](std::size_t offset) {
        Ip value = 0;
        for (std::size_t n = 0; n < 4; ++n) value = (value << 8) | ip[offset + n];
        return value;
    };
    PacketMetadata result{{address(12), address(16), length, ip[9],link->vlan}, {}, {}, {}};
    const auto be16 = [&](std::size_t offset) { return (static_cast<unsigned>(ip[offset]) << 8) | ip[offset + 1]; };
    if ((result.packet.protocol == 6 || result.packet.protocol == 17) && (be16(6) & 0x1fffu) == 0 && ip.size() >= ihl + 4 && length >= ihl + 4) {
        result.source_port = be16(ihl); result.destination_port = be16(ihl + 2);
        if (result.packet.protocol == 6 && ip.size() >= ihl + 20 && length >= ihl + 20) {
            const auto tcp_length = static_cast<std::size_t>(ip[ihl+12] >> 4) * 4;
            if (tcp_length >= 20 && tcp_length <= ip.size()-ihl && tcp_length <= length-ihl)
                result.tcp_flags = ip[ihl+13];
        }
    }
    if (payload && (be16(6)&0xbfffu)==0u)
        *payload=transport_slice(frame,link->offset+ihl,length-ihl,result.packet.protocol);
    return result;
}
std::optional<Packet> ipv4_packet(std::span<const std::uint8_t> frame, std::size_t wire_bytes, const Scope& scope) {
    const auto metadata = ethernet_ipv4(frame, wire_bytes);
    if (!metadata || !scoped(metadata->packet, scope)) return {};
    return metadata->packet;
}
std::optional<PacketMetadata6> ethernet_ipv6(std::span<const std::uint8_t> frame, std::size_t wire_bytes, std::optional<TransportSlice>* slice) {
    if (slice) slice->reset();
    constexpr std::size_t base=40;
    const auto link=ethernet(frame,wire_bytes);
    if (!link || link->type!=0x86dd || frame.size()<link->offset+base) return {};
    const auto ip=frame.subspan(link->offset);
    const unsigned payload=(static_cast<unsigned>(ip[4])<<8)|ip[5];
    const unsigned length=base+payload;
    if ((ip[0]>>4)!=6 || length>wire_bytes-link->offset || (payload==0 && ip[6]!=59)) return {};
    PacketMetadata6 result{}; auto& p=result.packet;
    std::copy_n(ip.begin()+8,16,p.source.begin()); std::copy_n(ip.begin()+24,16,p.destination.begin());
    p.bytes=length; p.protocol=ip[6]; p.vlan=link->vlan;
    std::size_t offset=base; bool fragment=false, noninitial=false;
    const auto available=[&](std::size_t n){return offset<=length && n<=length-offset && offset<=ip.size() && n<=ip.size()-offset;};
    for (unsigned extensions=0; ; ++extensions) {
        const auto next=p.protocol;
        if (next!=0 && next!=43 && next!=44 && next!=51 && next!=60) break;
        if (extensions>=8 || !available(2) || (next==0 && offset!=base)) return {};
        const auto following=ip[offset]; std::size_t size=0;
        if (next==44) {
            if (fragment || !available(8) || ip[offset+1]!=0 || (ip[offset+3]&6)!=0) return {};
            fragment=true; noninitial=(ip[offset+2]!=0 || (ip[offset+3]&0xf8)!=0); size=8;
        } else if (next==51) { size=(static_cast<std::size_t>(ip[offset+1])+2)*4; if (size<12) return {}; }
        else size=(static_cast<std::size_t>(ip[offset+1])+1)*8;
        if (!available(size)) return {};
        offset+=size; p.protocol=following;
        if (noninitial) break; // no transport parsing of noninitial fragments
    }
    if (!noninitial && (p.protocol==6 || p.protocol==17) && available(4)) {
        result.source_port=(static_cast<unsigned>(ip[offset])<<8)|ip[offset+1];
        result.destination_port=(static_cast<unsigned>(ip[offset+2])<<8)|ip[offset+3];
        if (p.protocol == 6 && available(20)) {
            const auto tcp_length = static_cast<std::size_t>(ip[offset+12] >> 4) * 4;
            if (tcp_length >= 20 && available(tcp_length)) result.tcp_flags = ip[offset+13];
        }
    }
    if (slice && !fragment && offset<=length)
        *slice=transport_slice(frame,link->offset+offset,length-offset,p.protocol);
    return result;
}
std::string capture_filter(const Scope& scope, const std::vector<Scope6>& ipv6_scopes, const std::vector<MonitorPrefix>& extra) {
    const auto checked = Scope::create(scope.local, scope.prefix);
    if (!checked || *checked != scope || !valid_scopes6(ipv6_scopes) || !valid_monitor_prefixes(extra)) return {};
    auto filter="ip and net " + ipv4(scope.network) + "/" + std::to_string(scope.prefix);
    for (const auto& s:ipv6_scopes) filter+=" or (ip6 and net "+ipv6(s.network())+"/"+std::to_string(s.prefix)+")";
    std::string tagged;
    for (const auto& p:extra) {
        const auto term=std::string(p.network.value.index()==0?"ip and net ":"ip6 and net ")+address_text(p.network)+"/"+std::to_string(p.prefix);
        if (p.vlan==0) filter+=" or ("+term+")";
        else { if (!tagged.empty()) tagged+=" or "; tagged+="("+term+")"; }
    }
    // Single VLAN primitive: prefix prefilter only. Software checks VID+prefix
    // before counting or recording, including offload-restored tags.
    if (!tagged.empty()) filter="("+filter+") or (vlan and ("+tagged+"))";
    return filter;
}
void Traffic::reset(const Scope& scope, const std::vector<Scope6>& ipv6_scopes, const std::vector<MonitorPrefix>& extra) {
    scope_ = Scope::create(scope.local, scope.prefix);
    if (scope_ != scope || !valid_scopes6(ipv6_scopes) || !valid_monitor_prefixes(extra)) scope_.reset();
    scopes6_=scope_?ipv6_scopes:std::vector<Scope6>{}; ipv6_total={}; tagged_total={}; extra_=scope_?extra:std::vector<MonitorPrefix>{};
    addresses_.clear(); links_.clear(); inbound = {}; outbound = {}; local = {}; protocols = {}; omitted_link_packets = 0; non_host_packets = non_host_inbound = non_host_outbound = 0;
}
bool Traffic::observe6(const Packet6& packet) {
    if (!scope_ || packet.bytes<40 || packet.bytes>65575 || packet.source==packet.destination || !unicast6(packet.source) || !unicast6(packet.destination)) return false;
    const bool source=monitored_address(*scope_,scopes6_,extra_,packet.vlan,packet.source), destination=monitored_address(*scope_,scopes6_,extra_,packet.vlan,packet.destination);
    if (!source && !destination) return false;
    ipv6_total.add(packet.bytes);
    if (packet.vlan) tagged_total.add(packet.bytes);
    if (packet.vlan || (!host6(scopes6_,packet.source) && !host6(scopes6_,packet.destination))) {
        ++non_host_packets; if (source&&!destination) ++non_host_outbound; if (!source&&destination) ++non_host_inbound;
    }
    protocols[packet.protocol==6?0:packet.protocol==17?1:packet.protocol==58?2:3].add(packet.bytes);
    if (source&&destination) local.add(packet.bytes); else if (source) outbound.add(packet.bytes); else inbound.add(packet.bytes);
    return true;
}
void Traffic::expire_links(std::uint64_t elapsed_ms) {
    std::erase_if(links_, [elapsed_ms](const auto& entry) {
        return elapsed_ms >= entry.second.last_ms && elapsed_ms - entry.second.last_ms > 10000;
    });
}
bool Traffic::observe(const Packet& packet, std::uint64_t elapsed_ms) {
    if (!scope_ || packet.source==packet.destination || packet.bytes<20 ||
        !monitored_endpoint(*scope_,extra_,packet.vlan,packet.source) || !monitored_endpoint(*scope_,extra_,packet.vlan,packet.destination)) return false;
    const bool source=monitored_address(*scope_,scopes6_,extra_,packet.vlan,packet.source), destination=monitored_address(*scope_,scopes6_,extra_,packet.vlan,packet.destination);
    if (!source && !destination) return false;
    if (packet.vlan) tagged_total.add(packet.bytes);
    if (packet.vlan || (packet.source != scope_->local && packet.destination != scope_->local)) {
        ++non_host_packets;
        if (source && !destination) ++non_host_outbound;
        if (!source && destination) ++non_host_inbound;
    }
    const std::size_t protocol_index = packet.protocol == 6 ? 0 : packet.protocol == 17 ? 1 : packet.protocol == 1 ? 2 : 3;
    protocols[protocol_index].add(packet.bytes);
    const bool map_source=packet.vlan==0 && scope_->contains(packet.source), map_destination=packet.vlan==0 && scope_->contains(packet.destination);
    if (map_source) addresses_[packet.source].sent.add(packet.bytes);
    if (map_destination) addresses_[packet.destination].received.add(packet.bytes);
    if (source && destination) {
        local.add(packet.bytes);
        if (!map_source || !map_destination) return true;
        const Link key{std::min(packet.source, packet.destination), std::max(packet.source, packet.destination)};
        auto it = links_.find(key);
        if (it == links_.end()) {
            if (links_.size() >= max_links) { ++omitted_link_packets; return true; }
            it = links_.try_emplace(key).first;
        }
        it->second.count.add(packet.bytes); it->second.last_ms = elapsed_ms;
    } else if (source) outbound.add(packet.bytes);
    else inbound.add(packet.bytes);
    return true;
}
}
