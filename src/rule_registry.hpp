// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <string_view>
namespace ks {
enum class RuleId : unsigned { tcp_ports, tcp_peers, udp_ports, udp_peers, tcp_outside, udp_outside,
    dns_ports, admin, legacy, smb, recurring, tcp_correlation, udp_correlation, dns_rcode,
    log_auth_failure, log_privilege, log_integrity, count };
struct RuleDefinition { RuleId id; const char* key; const char* title; const char* evidence; unsigned threshold; unsigned minimum; const char* window; const char* attack; const char* level; };
inline constexpr unsigned rule_version=1;
inline constexpr std::array<RuleDefinition,static_cast<std::size_t>(RuleId::count)> rule_registry{{
 {RuleId::tcp_ports,"net.tcp.ports","Many TCP destination ports","Packet metadata",12,2,"Fixed minute; UTC saved / session live","T1046","Review"},
 {RuleId::tcp_peers,"net.tcp.peers","Many LAN destinations on one TCP port","Packet metadata",8,2,"Fixed minute; UTC saved / session live","T1046","Review"},
 {RuleId::udp_ports,"net.udp.ports","Many UDP destination ports","Packet metadata",12,2,"Fixed minute; UTC saved / session live","","Review"},
 {RuleId::udp_peers,"net.udp.peers","Many LAN destinations on one UDP port","Packet metadata",8,2,"Fixed minute; UTC saved / session live","","Review"},
 {RuleId::tcp_outside,"net.tcp.outside","Many outside-subnet TCP destinations","Packet metadata",12,2,"Fixed minute; UTC saved / session live","","Review"},
 {RuleId::udp_outside,"net.udp.outside","Many outside-subnet UDP destinations","Packet metadata",12,2,"Fixed minute; UTC saved / session live","","Review"},
 {RuleId::dns_ports,"net.udp.dns_ports","Multiple outside-subnet UDP DNS-port destinations","Packet metadata",4,2,"Fixed minute; UTC saved / session live","","Review"},
 {RuleId::admin,"net.tcp.admin","Inbound remote-administration-port traffic","Packet metadata",1,1,"Saved sample / live minute","","Review"},
 {RuleId::legacy,"net.tcp.legacy","Legacy service-port traffic","Packet metadata",1,1,"Saved sample / live minute","","Information"},
 {RuleId::smb,"net.tcp.smb","SMB-port subnet-boundary traffic","Packet metadata",1,1,"Saved sample / live minute","","Review"},
 {RuleId::recurring,"net.tcp.recurring","Recurring outside-subnet TCP observations","Packet metadata",5,2,"Distinct minutes; saved sample / live 15-minute bucket","","Review"},
 {RuleId::tcp_correlation,"net.tcp.correlation","Correlated TCP discovery patterns","Two qualified constituents",2,2,"Saved 5-minute separation / live fixed 5-minute bucket","T1046","Review"},
 {RuleId::udp_correlation,"net.udp.correlation","Correlated UDP discovery patterns","Two qualified constituents (live only)",2,2,"Live fixed 5-minute bucket","","Review"},
 {RuleId::dns_rcode,"net.dns.rcode","Reported DNS response-code pattern","Consented DNS metadata",5,2,"Fixed session minute; default 8 for RCODE 3, 5 for 2/5","","Review"},
 {RuleId::log_auth_failure,"log.auth.failure","Reported authentication failure","Retained endpoint TSV claim",1,1,"One retained record","","Review"},
 {RuleId::log_privilege,"log.privilege.outcome","Reported privilege outcome","Retained endpoint TSV claim",1,1,"One retained record","","Review"},
 {RuleId::log_integrity,"log.integrity.change","Reported integrity change","Retained endpoint TSV claim",1,1,"One retained record","","Review"}
}};
inline constexpr bool known_rule(RuleId id){return static_cast<std::size_t>(id)<rule_registry.size();}
inline constexpr const RuleDefinition& definition(RuleId id){return rule_registry[static_cast<std::size_t>(id)];} // known IDs only
class RulePolicy {
public:
    bool enabled(RuleId id) const {return known_rule(id)&&!disabled_[static_cast<std::size_t>(id)];}
    unsigned threshold(RuleId id,unsigned rcode=0) const {
        if(!known_rule(id))return 0;
        const auto n=overrides_[static_cast<std::size_t>(id)];
        return n?n:(id==RuleId::dns_rcode&&rcode==3u?8u:definition(id).threshold);
    }
    unsigned override_value(RuleId id) const {return known_rule(id)?overrides_[static_cast<std::size_t>(id)]:0;}
    unsigned disabled_count() const {unsigned count=0;for(bool value:disabled_)if(value)++count;return count;}
    unsigned override_count() const {unsigned count=0;for(unsigned value:overrides_)if(value)++count;return count;}
    bool set(RuleId id,bool on,unsigned value=0){
        if(!known_rule(id))return false;
        const auto& d=definition(id);
        if(value&&(value<d.minimum||value>d.threshold))return false;
        disabled_[static_cast<std::size_t>(id)]=!on;overrides_[static_cast<std::size_t>(id)]=value;return true;
    }
private:
    std::array<bool,rule_registry.size()> disabled_{};
    std::array<unsigned,rule_registry.size()> overrides_{};
};
}
