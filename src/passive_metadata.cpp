// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "passive_metadata.hpp"
#include <algorithm>
#include <array>
#include <string_view>

namespace ks {
namespace {
using Bytes=std::span<const std::uint8_t>;
unsigned word(Bytes bytes,std::size_t at) { return (static_cast<unsigned>(bytes[at])<<8)|bytes[at+1]; }
// Only printable LDH/underscore labels are retained. Backward compression
// pointers, expanded name length and total jumps are bounded independently.
std::optional<std::string> name(Bytes bytes,std::size_t& cursor,std::array<bool,4096>& boundaries) {
    std::string result;
    std::size_t pos=cursor, expanded=1;
    unsigned jumps=0;
    bool jumped=false;
    while (pos<bytes.size()) {
        const auto label=pos;
        const unsigned count=bytes[pos++];
        if ((count&0xc0u)==0xc0u) {
            if (pos>=bytes.size() || ++jumps>16u) return {};
            const auto target=static_cast<std::size_t>(((count&0x3fu)<<8)|bytes[pos++]);
            if (target<12u || target>=label || !boundaries[target]) return {};
            boundaries[label]=true;
            if (!jumped) cursor=pos;
            jumped=true; pos=target; continue;
        }
        boundaries[label]=true;
        if (count==0u) { if (!jumped) cursor=pos; return result.empty()?std::string("."):result; }
        if (count>63u || count>bytes.size()-pos || expanded+count+1u>255u) return {};
        expanded+=count+1u;
        if (!result.empty()) result+='.';
        for (unsigned i=0;i<count;++i) {
            const auto ch=bytes[pos++];
            if (!((ch>='a' && ch<='z') || (ch>='A' && ch<='Z') || (ch>='0' && ch<='9') || ch=='-' || ch=='_')) return {};
            result+=static_cast<char>(ch);
        }
    }
    return {};
}
std::optional<ApplicationMetadata> dns(Bytes bytes,bool tcp) {
    if (tcp) { if (bytes.size()<2u || word(bytes,0)!=bytes.size()-2u) return {}; bytes=bytes.subspan(2); }
    if (bytes.size()<12u || bytes.size()>4096u) return {};
    const auto flags=word(bytes,2), answers=word(bytes,6), authority=word(bytes,8), additional=word(bytes,10);
    if ((flags&0x7a40u)!=0u || word(bytes,4)!=1u || answers+authority+additional>32u) return {}; // standard, non-TC, single question
    const bool response=(flags&0x8000u)!=0u;
    if (!response && (answers!=0u || authority!=0u || (flags&15u)!=0u)) return {};
    std::array<bool,4096> boundaries{};
    std::size_t cursor=12;
    const auto question=name(bytes,cursor,boundaries);
    if (!question || bytes.size()-cursor<4u || word(bytes,cursor+2)!=1u) return {};
    const auto qtype=word(bytes,cursor); cursor+=4;
    DnsMetadata details{*question,word(bytes,0),qtype,flags&15u,response,{}};
    std::string answer;
    for (unsigned i=0;i<answers+authority+additional;++i) {
        const auto owner=name(bytes,cursor,boundaries);
        if (!owner || bytes.size()-cursor<10u) return {};
        const auto type=word(bytes,cursor), rrclass=word(bytes,cursor+2), rdlength=word(bytes,cursor+8);
        cursor+=10;
        if (rdlength>bytes.size()-cursor) return {};
        if (rrclass==1u && (type==1u || type==28u)) {
            if ((type==1u && rdlength!=4u) || (type==28u && rdlength!=16u)) return {};
            if (response && i<answers && !details.first_address) {
                Address address;
                if (type==1u) { Ip ip=0; for (unsigned j=0;j<4u;++j) ip=(ip<<8)|bytes[cursor+j]; address=Address{ip}; }
                else { Ip6 ip{}; std::copy_n(bytes.begin()+static_cast<std::ptrdiff_t>(cursor),16,ip.begin()); address=Address{ip}; }
                std::uint32_t ttl=0;
                for (std::size_t j=0;j<4u;++j) ttl=(ttl<<8)|bytes[cursor-6u+j];
                details.first_address=DnsAddressAnswer{*owner,address,ttl};
                answer="; first address RR: "+*owner+" = "+address_text(address)+"; TTL "+std::to_string(ttl);
            }
        }
        if (rrclass==1u && (type==2u || type==5u || type==12u)) {
            auto end=cursor;
            if (!name(bytes,end,boundaries) || end!=cursor+rdlength) return {};
        }
        cursor+=rdlength; // other RDATA is opaque, never retained
    }
    if (cursor!=bytes.size()) return {};
    return ApplicationMetadata{tcp?"DNS/TCP segment hint":"DNS/UDP",
        std::string(response?"Response":"Query")+" ID "+std::to_string(word(bytes,0))+"; "+*question+
        "; QTYPE "+std::to_string(qtype)+(response?"; RCODE "+std::to_string(flags&15u):std::string{})+answer,std::move(details)};
}
std::optional<ApplicationMetadata> http(Bytes bytes) {
    const auto bounded=bytes.first(std::min<std::size_t>(bytes.size(),1024));
    if (bounded.size()<12u) return {};
    const std::string_view text(reinterpret_cast<const char*>(bounded.data()),bounded.size());
    const auto end=text.find("\r\n");
    if (end==std::string_view::npos) return {};
    const auto line=text.substr(0,end);
    for (const unsigned char ch:line) if (ch<0x20u || ch>0x7eu) return {};
    for (const std::string_view version:{"HTTP/1.0","HTTP/1.1"}) {
        if (line.starts_with(version) && line.size()>=13u && line[8]==' ' && line[12]==' ' &&
            line[9]>='1' && line[9]<='5' && line[10]>='0' && line[10]<='9' && line[11]>='0' && line[11]<='9')
            return ApplicationMetadata{"HTTP segment hint",std::string(version)+" status "+std::string(line.substr(9,3))};
        for (const std::string_view method:{"GET","HEAD","POST","PUT","DELETE","OPTIONS","PATCH","CONNECT","TRACE"}) {
            if (!line.starts_with(method) || line.size()<=method.size()+version.size()+2u || line[method.size()]!=' ' || !line.ends_with(version)) continue;
            const auto version_start=line.size()-version.size();
            if (line[version_start-1]!=' ' || line.substr(method.size()+1,version_start-method.size()-2).find(' ')!=std::string_view::npos) continue;
            return ApplicationMetadata{"HTTP segment hint",std::string(method)+" "+std::string(version)};
        }
    }
    return {};
}
}
std::optional<ApplicationMetadata> parse_application(unsigned protocol,unsigned source_port,unsigned destination_port,Bytes payload) {
    if (!application_candidate(protocol,source_port,destination_port)) return {};
    const auto has=[&](unsigned port){return source_port==port || destination_port==port;};
    if (has(53)) return dns(payload,protocol==6u);
    if (has(443)||has(8443)) {
        if (payload.size()<5u || payload[0]<20u || payload[0]>23u || payload[1]!=3u || payload[2]<1u || payload[2]>3u) return {};
        const auto length=word(payload,3);
        if (length==0u || length>18432u || length>payload.size()-5u) return {};
        return ApplicationMetadata{"TLS record hint","Content type "+std::to_string(payload[0])+"; legacy record version 3."+std::to_string(payload[2])+"; record bytes "+std::to_string(length)+"; contents unknown"};
    }
    return http(payload);
}
}
