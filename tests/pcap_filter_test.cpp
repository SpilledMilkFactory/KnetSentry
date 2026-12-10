// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "traffic_core.hpp"
#include <pcap.h>
#include <array>
#include <algorithm>
#include <utility>
#include <cstdlib>
#include <iostream>

int main() {
    const auto scope = *ks::Scope::create(*ks::parse_ipv4("192.168.1.2"), 24);
    auto* handle = pcap_open_dead(DLT_EN10MB, 96);
    if (!handle) return 1;
    bpf_program program{};
    if (pcap_compile(handle, &program, ks::capture_filter(scope).c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
        pcap_close(handle); return 1;
    }
    std::array<std::uint8_t, 54> frame{};
    frame[12] = 8; frame[14] = 0x45; frame[17] = 40; frame[23] = 6;
    frame[26] = 192; frame[27] = 168; frame[28] = 1; frame[29] = 2;
    frame[30] = 203; frame[31] = 0; frame[32] = 113; frame[33] = 7;
    pcap_pkthdr header{}; header.caplen = header.len = static_cast<bpf_u_int32>(frame.size());
    const bool allowed = pcap_offline_filter(&program, &header, frame.data()) != 0;
    frame[29] = 3; // another LAN host, not the management IP
    const bool mirrored_out = pcap_offline_filter(&program, &header, frame.data()) != 0;
    for (std::size_t i = 0; i < 4; ++i) std::swap(frame[26+i],frame[30+i]);
    const bool mirrored_in = pcap_offline_filter(&program, &header, frame.data()) != 0;
    for (std::size_t i = 0; i < 4; ++i) std::swap(frame[26+i],frame[30+i]);
    frame[28] = 2;
    const bool unrelated = pcap_offline_filter(&program, &header, frame.data()) == 0;
    frame[28] = 1; frame[12] = 0x86; frame[13] = 0xdd;
    const bool non_ipv4 = pcap_offline_filter(&program, &header, frame.data()) == 0;
    pcap_freecode(&program);
    const ks::Scope6 scope6{*ks::parse_ipv6("fd77::2"),64};
    if (pcap_compile(handle,&program,ks::capture_filter(scope,{scope6}).c_str(),1,PCAP_NETMASK_UNKNOWN)!=0) { pcap_close(handle); return 1; }
    std::array<std::uint8_t,74> six{}; six[12]=0x86; six[13]=0xdd; six[14]=0x60; six[19]=20; six[20]=6;
    auto peer=*ks::parse_ipv6("fd77::3"), remote=*ks::parse_ipv6("2001:db8::1");
    std::copy(peer.begin(),peer.end(),six.begin()+22); std::copy(remote.begin(),remote.end(),six.begin()+38);
    header.caplen=header.len=static_cast<bpf_u_int32>(six.size());
    const bool v6_out=pcap_offline_filter(&program,&header,six.data())!=0;
    std::swap_ranges(six.begin()+22,six.begin()+38,six.begin()+38);
    const bool v6_in=pcap_offline_filter(&program,&header,six.data())!=0;
    six[38]=0x20; const bool v6_refused=pcap_offline_filter(&program,&header,six.data())==0;
    pcap_freecode(&program);
    const auto extra=ks::parse_monitor_prefixes("0@10.20.0.0/24;30@192.168.1.0/24;30@fd77::/64");
    if (!extra || pcap_compile(handle,&program,ks::capture_filter(scope,{scope6},*extra).c_str(),1,PCAP_NETMASK_UNKNOWN)!=0) { pcap_close(handle); return 1; }
    frame[12]=8; frame[13]=0; frame[28]=1;
    const auto tag=[](const auto& input){std::vector<std::uint8_t> out(input.begin(),input.begin()+12); out.insert(out.end(),{0x81,0,0,30}); out.insert(out.end(),input.begin()+12,input.end()); return out;};
    auto vlan4=tag(frame); header.caplen=header.len=static_cast<bpf_u_int32>(vlan4.size());
    const bool tag4_ok=pcap_offline_filter(&program,&header,vlan4.data())!=0;
    vlan4[32]=9; const bool unrelated4=pcap_offline_filter(&program,&header,vlan4.data())==0;
    six[38]=0xfd; six[39]=0x77;
    auto vlan6=tag(six); header.caplen=header.len=static_cast<bpf_u_int32>(vlan6.size());
    const bool tag6_ok=pcap_offline_filter(&program,&header,vlan6.data())!=0;
    vlan6[42]=0xfd; vlan6[43]=0x88; const bool unrelated6=pcap_offline_filter(&program,&header,vlan6.data())==0;
    frame[26]=10; frame[27]=20; frame[28]=0; header.caplen=header.len=static_cast<bpf_u_int32>(frame.size());
    const bool extra_ok=pcap_offline_filter(&program,&header,frame.data())!=0;
    pcap_freecode(&program); pcap_close(handle);
    if (!tag4_ok || !unrelated4 || !tag6_ok || !unrelated6 || !extra_ok) return 1;
    std::cout << "Actual libpcap tagged dual-stack and additional untagged prefix prefilter: PASS\n";
    if (!v6_out || !v6_in || !v6_refused) return 1;
    std::cout << "Actual libpcap dual-stack filter and unrelated IPv6 refusal: PASS\n";
    if (!allowed || !mirrored_out || !mirrored_in || !unrelated || !non_ipv4) return 1;
    std::cout << "Actual libpcap compiled filter, authorized IPv4 and unrelated refusal: PASS\n";
}
