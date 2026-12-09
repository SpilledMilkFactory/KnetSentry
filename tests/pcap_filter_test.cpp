// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "traffic_core.hpp"
#include <pcap.h>
#include <array>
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
    pcap_freecode(&program); pcap_close(handle);
    if (!allowed || !mirrored_out || !mirrored_in || !unrelated || !non_ipv4) return 1;
    std::cout << "Actual libpcap compiled filter, authorized IPv4 and unrelated refusal: PASS\n";
}
