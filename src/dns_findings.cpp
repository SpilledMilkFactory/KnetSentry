// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "dns_findings.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>
namespace ks {
DnsFindingsReport review_dns(const ApplicationSnapshot& snapshot,const RulePolicy& policy) {
    DnsFindingsReport report;
    if (!snapshot.counters.enabled || !policy.enabled(RuleId::dns_rcode)) return report;
    using Key=std::tuple<unsigned,unsigned,Address,Address,unsigned,std::uint64_t>;
    struct Group { DnsFinding finding; std::set<std::string> names; };
    std::map<Key,Group> groups;
    const auto count=std::min(snapshot.rows.size(),PassiveMetadata::page_size);
    for (std::size_t i=0;i<count;++i) {
        const auto& row=snapshot.rows[i]; ++report.examined;
        if (!row.id || row.vlan>4094u || (row.transport!=6u && row.transport!=17u) ||
            row.source_port!=53u || row.destination_port==0u || row.destination_port==53u || row.destination_port>65535u ||
            row.source.value.index()!=row.destination.value.index() || row.source==row.destination || !row.metadata.dns) continue;
        const auto& dns=*row.metadata.dns;
        if (!dns.response || (dns.rcode!=2u && dns.rcode!=3u && dns.rcode!=5u) ||
            dns.question.empty() || dns.question=="." || dns.question.size()>253u) continue;
        // The parser permits ASCII LDH/underscore labels; ASCII case folding
        // avoids counting case variants as distinct questions. Never emit names.
        auto name=dns.question;
        bool valid=true;
        for (auto& ch:name) {
            if (ch>='A' && ch<='Z') ch=static_cast<char>(ch-'A'+'a');
            if (!((ch>='a' && ch<='z') || (ch>='0' && ch<='9') || ch=='.' || ch=='-' || ch=='_')) valid=false;
        }
        if (!valid) continue;
        ++report.eligible;
        const auto minute=row.elapsed_ms/60000u;
        auto& group=groups[Key{row.vlan,row.transport,row.source,row.destination,dns.rcode,minute}];
        auto& f=group.finding;
        if (!f.example_id || std::tie(row.elapsed_ms,row.id)>std::tie(f.last_ms,f.example_id))
            f={row.source,row.destination,row.vlan,row.transport,dns.rcode,minute,row.id,row.elapsed_ms,0};
        group.names.insert(std::move(name));
    }
    for (auto& entry:groups) {
        auto& group=entry.second;
        auto& f=group.finding;
        f.distinct_names=group.names.size();
        if (f.distinct_names >= policy.threshold(RuleId::dns_rcode,f.base_rcode)) report.findings.push_back(f);
    }
    std::sort(report.findings.begin(),report.findings.end(),[](const DnsFinding& a,const DnsFinding& b){
        return std::tie(a.last_ms,a.example_id,a.vlan,a.transport,a.responder,a.recipient,a.base_rcode)>
               std::tie(b.last_ms,b.example_id,b.vlan,b.transport,b.responder,b.recipient,b.base_rcode);
    });
    report.total=report.findings.size();
    if (report.findings.size()>dns_findings_display_limit) report.findings.resize(dns_findings_display_limit);
    return report;
}
}
