// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/agent/live_packet.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <linux/audit.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/seccomp.h>
#include <limits>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>

namespace knetsentry::agent::live_packet {
std::vector<sock_filter> header_filter(const core::live_lan::Binding& binding) {
    if (!core::live_lan::valid(binding)) { return {}; }
    // Every reject jump targets instruction 25. LEN verifies that the declared
    // IP length was actually present before the kernel truncates the packet.
    return {
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),                         // 0
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x45, 0, 23),             // 1
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 6),                        // 2
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0xbfff, 21, 0),           // 3
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 12),                       // 4
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, binding.address, 2, 0),    // 5
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 16),                       // 6
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, binding.address, 0, 17),   // 7
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),                        // 8
        BPF_STMT(BPF_MISC | BPF_TAX, 0),                              // 9
        BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0),                        // 10
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_X, 0, 0, 13),                // 11
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),                        // 12
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6, 2, 0),                 // 13
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 4, 0),                // 14
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 6, 9),                 // 15
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),                        // 16
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 40, 0, 7),                // 17
        BPF_STMT(BPF_RET | BPF_K, 24),                               // 18
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),                        // 19
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 28, 0, 4),                // 20
        BPF_STMT(BPF_RET | BPF_K, 24),                               // 21
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),                        // 22
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 28, 0, 1),                // 23
        BPF_STMT(BPF_RET | BPF_K, 20),                               // 24
        BPF_STMT(BPF_RET | BPF_K, 0)                                 // 25
    };
}

bool lock_header_filter(int descriptor, const core::live_lan::Binding& binding, bool packet_socket) {
    auto instructions = header_filter(binding);
    if (instructions.empty()) { return false; }
    if (packet_socket) {
        // ETH_P_ALL is required for outgoing packet taps; reject non-IPv4 and
        // non-host/non-outgoing link observations before the IP filter.
        const sock_filter prefix[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<unsigned>(SKF_AD_OFF + SKF_AD_PROTOCOL)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IP, 0, 3),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<unsigned>(SKF_AD_OFF + SKF_AD_PKTTYPE)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_HOST, 2, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_OUTGOING, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, 0)
        };
        instructions.insert(instructions.begin(), std::begin(prefix), std::end(prefix));
    }
    const sock_fprog program{static_cast<unsigned short>(instructions.size()), instructions.data()};
    const int lock = 1;
    return ::setsockopt(descriptor, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program)) == 0 &&
        ::setsockopt(descriptor, SOL_SOCKET, SO_LOCK_FILTER, &lock, sizeof(lock)) == 0;
}

std::size_t format_batch(BatchLine& line, const std::array<unsigned, 5>& counts) noexcept {
    auto* cursor = line.data();
    auto* const end = line.data() + line.size() - 1; // Reserve the newline.
    for (const auto value : counts) {
        if (cursor != line.data()) {
            if (cursor == end) { return 0; }
            *cursor++ = ' ';
        }
        const auto result = std::to_chars(cursor, end, value);
        if (result.ec != std::errc{}) { return 0; }
        cursor = result.ptr;
    }
    *cursor++ = '\n';
    return static_cast<std::size_t>(cursor - line.data());
}

std::vector<sock_filter> segment_header_filter(const core::live_lan::Binding& binding) {
    if (!core::live_lan::valid(binding)) { return {}; }
    const auto network = binding.address & binding.mask;
    // Same truncation and length checks as LIVE2. Two masked comparisons
    // replace the exact-host comparisons; reject jumps target instruction 27.
    return {
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x45, 0, 25),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 6),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0xbfff, 23, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 12),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, binding.mask),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, network, 3, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 16),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, binding.mask),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, network, 0, 17),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),
        BPF_STMT(BPF_MISC | BPF_TAX, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_X, 0, 0, 13),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 6, 9),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 40, 0, 7),
        BPF_STMT(BPF_RET | BPF_K, 24),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 28, 0, 4),
        BPF_STMT(BPF_RET | BPF_K, 24),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 28, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 20),
        BPF_STMT(BPF_RET | BPF_K, 0)
    };
}

std::vector<sock_filter> arp_header_filter(const core::live_lan::Binding& binding) {
    if (!core::live_lan::valid(binding)) return {};
    const auto network = binding.address & binding.mask;
    // ARPHRD_ETHER, ETH_P_IP, lengths 6/4, request/reply. Both protocol
    // addresses must be scoped (except zero sender of an address probe).
    // All reject branches target index 16. No trailing bytes enter userspace.
    return {
        BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 28, 0, 14),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x00010800, 0, 12),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0604, 0, 10),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 6),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 7),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 14),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, binding.mask),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, network, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 24),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, binding.mask),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, network, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),
        BPF_STMT(BPF_RET | BPF_K, 28)
    };
}

static std::vector<sock_filter> basic_ipv6_header_filter(std::string_view text) {
    const auto prefix = core::live_lan::parse_ipv6_prefix(text);
    if (!prefix) return {};
    std::vector<sock_filter> code;
    std::vector<std::size_t> reject, source_misses, destination_misses;
    const auto stmt = [&](sock_filter instruction) { code.push_back(instruction); };
    stmt(BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0));
    stmt(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xf0));
    reject.push_back(code.size()); stmt(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x60, 0, 0));
    stmt(BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4));
    // Empty payload/jumbograms are not part of this profile.
    const auto empty_payload = code.size(); stmt(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 0));
    stmt(BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 40));
    stmt(BPF_STMT(BPF_MISC | BPF_TAX, 0));
    stmt(BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0));
    reject.push_back(code.size()); stmt(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_X, 0, 0, 0));
    const auto compare = [&](unsigned offset, std::vector<std::size_t>& misses) {
        for (std::size_t i = 0; i < 4; ++i) {
            const auto mask = prefix->mask.at(i);
            if (mask == 0) break;
            stmt(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offset + static_cast<unsigned>(i * 4)));
            if (mask != UINT32_MAX) stmt(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, mask));
            misses.push_back(code.size()); stmt(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, prefix->network.at(i), 0, 0));
        }
    };
    compare(8, source_misses);
    const auto source_match = code.size(); stmt(BPF_STMT(BPF_JMP | BPF_JA, 0));
    const auto destination_start = code.size(); compare(24, destination_misses);
    const auto protocol_start = code.size();
    stmt(BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 6));
    stmt(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6, 2, 0));
    stmt(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 17, 4, 0));
    stmt(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 58, 6, 9));
    stmt(BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4));
    const auto tcp_short = code.size(); stmt(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 20, 0, 0));
    stmt(BPF_STMT(BPF_RET | BPF_K, 44));
    stmt(BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4));
    const auto udp_short = code.size(); stmt(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 8, 0, 0));
    stmt(BPF_STMT(BPF_RET | BPF_K, 44));
    stmt(BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4));
    const auto icmp_short = code.size(); stmt(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 8, 0, 0));
    stmt(BPF_STMT(BPF_RET | BPF_K, 40));
    stmt(BPF_STMT(BPF_RET | BPF_K, 1)); // scoped unsupported next header
    const auto rejected = code.size(); stmt(BPF_STMT(BPF_RET | BPF_K, 0));
    const auto distance = [](std::size_t from, std::size_t to) { return static_cast<unsigned char>(to - from - 1); };
    for (const auto index : reject) code.at(index).jf = distance(index, rejected);
    for (const auto index : source_misses) code.at(index).jf = distance(index, destination_start);
    for (const auto index : destination_misses) code.at(index).jf = distance(index, rejected);
    for (const auto index : {tcp_short, udp_short, icmp_short}) code.at(index).jf = distance(index, rejected);
    code.at(empty_payload).jt = distance(empty_payload, rejected);
    code.at(source_match).k = static_cast<unsigned>(protocol_start - source_match - 1);
    return code;
}

std::vector<sock_filter> ndp_header_filter(std::string_view text) {
    const auto prefix = core::live_lan::parse_ipv6_prefix(text);
    if (!prefix) return {};
    std::vector<sock_filter> code;
    std::vector<std::size_t> reject;
    const auto push = [&](sock_filter op) { code.push_back(op); };
    const auto equal = [&](unsigned value) { reject.push_back(code.size()); push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, 0, 0)); };
    push(BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0));
    push(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xf0)); equal(0x60);
    push(BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 6)); equal(0x3aff);
    push(BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4));
    reject.push_back(code.size()); push(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 24, 0, 0));
    push(BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 40));
    push(BPF_STMT(BPF_MISC | BPF_TAX, 0));
    push(BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0));
    reject.push_back(code.size()); push(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_X, 0, 0, 0));
    push(BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 40));
    push(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x8700, 1, 0)); equal(0x8800);
    for (std::size_t i = 0; i < 4; ++i) {
        const auto mask = prefix->mask.at(i);
        if (mask == 0) break;
        push(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 48U + static_cast<unsigned>(i * 4)));
        if (mask != UINT32_MAX) push(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, mask));
        equal(prefix->network.at(i));
    }
    push(BPF_STMT(BPF_RET | BPF_K, 64));
    const auto end = code.size(); push(BPF_STMT(BPF_RET | BPF_K, 0));
    for (const auto i : reject) code.at(i).jf = static_cast<unsigned char>(end - i - 1);
    return code;
}
std::vector<sock_filter> ipv6_header_filter(std::string_view text) {
    auto basic = basic_ipv6_header_filter(text);
    const auto ndp = ndp_header_filter(text);
    if (basic.empty() || ndp.empty()) return {};
    std::vector<sock_filter> result{
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 6),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 58, 0, 3),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 40),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 135, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 136, 1, 0),
        BPF_STMT(BPF_JMP | BPF_JA, static_cast<unsigned>(ndp.size()))
    };
    result.insert(result.end(), ndp.begin(), ndp.end());
    result.insert(result.end(), basic.begin(), basic.end());
    return result;
}

bool valid_vlan(VlanTag tag) noexcept {
    return (tag.tpid == ETH_P_8021Q || tag.tpid == ETH_P_8021AD) && (tag.tci & 0x0fffU) != 0x0fffU;
}

std::vector<sock_filter> vlan_header_filter(std::vector<sock_filter> inner, std::uint16_t ether_type) {
    if (inner.empty() || (ether_type != ETH_P_IP && ether_type != ETH_P_ARP && ether_type != ETH_P_IPV6)) return {};
    // Rebase only the known packet-header filters. In particular LEN must
    // exclude the four-byte VLAN header before comparing declared IP size.
    std::vector<std::size_t> positions(inner.size() + 1);
    std::vector<sock_filter> result{
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ether_type, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, 0),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 0),
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0fff),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0fff, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0)
    };
    for (std::size_t i = 0; i < inner.size(); ++i) {
        positions[i] = result.size();
        auto op = inner[i];
        if (BPF_CLASS(op.code) == BPF_LD && BPF_MODE(op.code) == BPF_ABS) op.k += 4;
        if (op.code == (BPF_RET | BPF_K) && op.k != 0) op.k += 4;
        result.push_back(op);
        if (op.code == (BPF_LD | BPF_W | BPF_LEN)) result.push_back(BPF_STMT(BPF_ALU | BPF_SUB | BPF_K, 4));
    }
    positions.back() = result.size();
    for (std::size_t i = 0; i < inner.size(); ++i) {
        auto& op = result[positions[i]];
        if (BPF_CLASS(op.code) != BPF_JMP) continue;
        const auto jump = [&](unsigned offset) -> std::optional<unsigned> {
            const auto target = i + 1U + offset;
            if (target >= inner.size()) return std::nullopt;
            const auto distance = positions[target] - positions[i] - 1U;
            if (distance > UINT8_MAX) return std::nullopt;
            return static_cast<unsigned>(distance);
        };
        if (BPF_OP(op.code) == BPF_JA) {
            const auto distance = jump(op.k);
            if (!distance) return {};
            op.k = *distance;
        } else {
            const auto yes = jump(op.jt), no = jump(op.jf);
            if (!yes || !no) return {};
            op.jt = static_cast<unsigned char>(*yes); op.jf = static_cast<unsigned char>(*no);
        }
    }
    return result;
}

bool lock_segment_filter(int descriptor, const core::live_lan::Binding& binding, bool packet_socket,
    bool account_unsupported, std::string_view ipv6_prefix) {
    auto instructions = segment_header_filter(binding);
    if (instructions.empty()) { return false; }
    if (account_unsupported) {
        // The unknown-protocol branch is reached only after IPv4 base-header,
        // fragmentation, approved-prefix and declared-length checks. Return
        // ONLY the version/IHL byte, never any transport or payload bytes.
        instructions.at(17).jf = 10;
        instructions.push_back(BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2));
        instructions.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 20, 0, 1));
        instructions.push_back(BPF_STMT(BPF_RET | BPF_K, 1));
        instructions.push_back(BPF_STMT(BPF_RET | BPF_K, 0));
    }
    if (packet_socket) {
        const auto arp = arp_header_filter(binding);
        const auto ipv6 = ipv6_header_filter(ipv6_prefix);
        if (!ipv6_prefix.empty() && ipv6.empty()) return false;
        const auto ndp = ndp_header_filter(ipv6_prefix);
        // Link type is independently restricted for each protocol. Multicast
        // is admitted solely through the scoped neighbor-discovery filter.
        const auto dispatch = [&](bool tagged) {
            std::vector<sock_filter> code;
            if (tagged) {
                code.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<unsigned>(SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT)));
                code.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
                code.push_back(BPF_STMT(BPF_RET | BPF_K, 0));
            }
            const auto branch = [&](std::uint16_t type, const std::vector<sock_filter>& source, bool broadcast, bool multicast) {
                if (source.empty()) return;
                const auto body = tagged ? vlan_header_filter(source, type) : source;
                if (body.empty()) return;
                code.push_back(tagged ? sock_filter BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2) :
                    sock_filter BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<unsigned>(SKF_AD_OFF + SKF_AD_PROTOCOL)));
                code.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, type, 1, 0));
                const auto skip = code.size(); code.push_back(BPF_STMT(BPF_JMP | BPF_JA, 0));
                code.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<unsigned>(SKF_AD_OFF + SKF_AD_PKTTYPE)));
                std::vector<std::size_t> jumps;
                const auto allow = [&](unsigned kind) {
                    code.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kind, 0, 1));
                    jumps.push_back(code.size()); code.push_back(BPF_STMT(BPF_JMP | BPF_JA, 0));
                };
                allow(PACKET_HOST); allow(PACKET_OUTGOING); allow(PACKET_OTHERHOST);
                if (broadcast) allow(PACKET_BROADCAST);
                std::optional<std::size_t> multicast_jump;
                if (multicast) {
                    code.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_MULTICAST, 0, 1));
                    multicast_jump = code.size(); code.push_back(BPF_STMT(BPF_JMP | BPF_JA, 0));
                }
                code.push_back(BPF_STMT(BPF_RET | BPF_K, 0));
                for (const auto jump : jumps) code.at(jump).k = static_cast<unsigned>(code.size() - jump - 1);
                code.insert(code.end(), body.begin(), body.end());
                if (multicast_jump) {
                    const auto neighbor = tagged ? vlan_header_filter(ndp, type) : ndp;
                    code.at(*multicast_jump).k = static_cast<unsigned>(code.size() - *multicast_jump - 1);
                    code.insert(code.end(), neighbor.begin(), neighbor.end());
                    code.push_back(BPF_STMT(BPF_RET | BPF_K, 0));
                }
                code.at(skip).k = static_cast<unsigned>(code.size() - skip - 1);
            };
            branch(ETH_P_IP, instructions, false, false);
            branch(ETH_P_ARP, arp, true, false);
            branch(ETH_P_IPV6, ipv6, false, true);
            code.push_back(BPF_STMT(BPF_RET | BPF_K, 0));
            return code;
        };
        auto tagged = dispatch(true);
        const auto untagged = dispatch(false);
        const sock_filter vlan_dispatch[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<unsigned>(SKF_AD_OFF + SKF_AD_PROTOCOL)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_8021Q, 2, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_8021AD, 1, 0),
            BPF_STMT(BPF_JMP | BPF_JA, static_cast<unsigned>(tagged.size()))
        };
        tagged.insert(tagged.begin(), std::begin(vlan_dispatch), std::end(vlan_dispatch));
        tagged.insert(tagged.end(), untagged.begin(), untagged.end());
        instructions = std::move(tagged);
    }
    const sock_fprog program{static_cast<unsigned short>(instructions.size()), instructions.data()};
    const int lock = 1;
    return ::setsockopt(descriptor, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program)) == 0 &&
        ::setsockopt(descriptor, SOL_SOCKET, SO_LOCK_FILTER, &lock, sizeof(lock)) == 0;
}

namespace {
template<std::size_t Size>
std::size_t format_lan_line(LanLine& line, char kind, const std::array<std::uint64_t, Size>& fields) noexcept {
    constexpr std::string_view prefix = "KSNET/1 ";
    auto* cursor = line.data();
    auto* const end = line.data() + line.size() - 1;
    for (const char value : prefix) { *cursor++ = value; }
    *cursor++ = kind;
    for (const auto value : fields) {
        if (cursor == end) { return 0; }
        *cursor++ = ' ';
        const auto result = std::to_chars(cursor, end, value);
        if (result.ec != std::errc{}) { return 0; }
        cursor = result.ptr;
    }
    *cursor++ = '\n';
    return static_cast<std::size_t>(cursor - line.data());
}
} // namespace

std::size_t format_lan_packet(LanLine& line, const std::array<std::uint64_t, 10>& fields) noexcept {
    return format_lan_line(line, 'P', fields);
}
std::size_t format_lan_turn(LanLine& line, unsigned examined, unsigned accepted) noexcept {
    if (examined > 256 || accepted > examined) { return 0; }
    return format_lan_line(line, 'B', std::array<std::uint64_t, 2>{examined, accepted});
}

namespace {
template<std::size_t N>
std::optional<std::array<std::uint64_t, N>> parse_lan_line(std::string_view line,
    std::string_view prefix) noexcept {
    if (line.size() > LanLine{}.size() || !line.starts_with(prefix) || !line.ends_with('\n')) {
        return std::nullopt;
    }
    line.remove_prefix(prefix.size());
    line.remove_suffix(1);
    std::array<std::uint64_t, N> fields{};
    for (std::size_t i = 0; i < N; ++i) {
        const auto end = line.find(' ');
        if ((i + 1 == N) != (end == line.npos)) { return std::nullopt; }
        const auto field = line.substr(0, end);
        if (field.empty() || (field.size() > 1 && field.front() == '0') ||
            field.front() < '0' || field.front() > '9') { return std::nullopt; }
        const auto parsed = std::from_chars(field.data(), field.data() + field.size(), fields[i]);
        if (parsed.ec != std::errc{} || parsed.ptr != field.data() + field.size()) { return std::nullopt; }
        if (end != line.npos) { line.remove_prefix(end + 1); }
    }
    return fields;
}
} // namespace

std::optional<LanObservation> parse_lan_packet(std::string_view line,
    const core::live_lan::Binding& binding) noexcept {
    if (!core::live_lan::valid(binding) || binding.index > static_cast<unsigned>(INT32_MAX)) {
        return std::nullopt;
    }
    const auto fields = parse_lan_line<10>(line, "KSNET/1 P ");
    if (!fields) { return std::nullopt; }
    const auto& f = *fields;
    if (f[0] == 0 || f[0] > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
        f[1] != binding.index || f[2] > UINT32_MAX || f[3] > UINT32_MAX ||
        (f[4] != 1 && f[4] != 6 && f[4] != 17) || f[5] > UINT16_MAX || f[6] > UINT16_MAX ||
        f[7] > UINT16_MAX || f[7] < (f[4] == 6 ? 40U : 28U) ||
        (f[4] == 1 && (f[5] != 0 || f[6] != 0)) ||
        (f[8] != 0 && f[8] != 3 && f[8] != 4) || f[9] > 2) { return std::nullopt; }
    const auto source = static_cast<std::uint32_t>(f[2]);
    const auto destination = static_cast<std::uint32_t>(f[3]);
    const auto network = binding.address & binding.mask;
    const auto broadcast = network | ~binding.mask;
    const auto usable = [network, broadcast](std::uint32_t address) {
        const auto first = address >> 24U;
        return first != 0 && first != 127 && first < 224 && address != network && address != broadcast;
    };
    if (!usable(source) || !usable(destination)) { return std::nullopt; }
    const bool local_source = (source & binding.mask) == network;
    const bool local_destination = (destination & binding.mask) == network;
    if (!local_source && !local_destination) { return std::nullopt; }
    const auto scope = local_source && local_destination ? LanScope::BothLocal :
        (local_source ? LanScope::SourceLocal : LanScope::DestinationLocal);
    if (f[9] != static_cast<std::uint64_t>(scope)) { return std::nullopt; }
    return LanObservation{f[0], static_cast<std::uint32_t>(f[1]), source, destination,
        static_cast<LanProtocol>(f[4]), static_cast<std::uint16_t>(f[5]), static_cast<std::uint16_t>(f[6]),
        static_cast<std::uint16_t>(f[7]), static_cast<LanLink>(f[8]), scope};
}

std::size_t format_lan_arp(LanLine& line, const std::array<std::uint64_t, 8>& fields) noexcept {
    return format_lan_line(line, 'A', fields);
}
std::optional<LanObservation> parse_lan_arp(std::string_view line,
    const core::live_lan::Binding& binding) noexcept {
    if (!core::live_lan::valid(binding) || binding.index > static_cast<unsigned>(INT32_MAX)) return std::nullopt;
    const auto fields = parse_lan_line<8>(line, "KSNET/1 A ");
    if (!fields) return std::nullopt;
    const auto& f = *fields;
    // time, ifindex, sender IPv4, target IPv4, sender MAC, target MAC,
    // operation, link. No claim of authenticated address ownership.
    constexpr std::uint64_t max_mac = 0xffffffffffffULL;
    const auto network = binding.address & binding.mask;
    const auto local = [&](std::uint64_t ip) {
        return ip <= UINT32_MAX && (ip & binding.mask) == network && ip != network && ip != (network | ~binding.mask);
    };
    if (f[0] == 0 || f[0] > static_cast<std::uint64_t>(INT64_MAX) || f[1] != binding.index ||
        !(local(f[2]) || (f[2] == 0 && f[6] == 1)) || !local(f[3]) ||
        f[4] == 0 || f[4] > max_mac || (f[4] & 0x010000000000ULL) != 0 || f[5] > max_mac ||
        (f[6] != 1 && f[6] != 2) || (f[6] == 2 && (f[5] == 0 || (f[5] & 0x010000000000ULL) != 0)) ||
        (f[7] != 0 && f[7] != 1 && f[7] != 3 && f[7] != 4)) return std::nullopt;
    LanObservation observation{f[0], static_cast<std::uint32_t>(f[1]), static_cast<std::uint32_t>(f[2]),
        static_cast<std::uint32_t>(f[3]), LanProtocol::Arp, 0, 0, 28, static_cast<LanLink>(f[7]),
        f[2] == 0 ? LanScope::DestinationLocal : LanScope::BothLocal};
    observation.sender_mac = f[4]; observation.target_mac = f[5];
    observation.arp_operation = static_cast<std::uint16_t>(f[6]);
    return observation;
}
std::size_t format_lan_ipv6(LanLine& line, const std::array<std::uint64_t, 16>& fields) noexcept {
    return format_lan_line(line, 'V', fields);
}
std::optional<LanObservation> parse_lan_ipv6(std::string_view line, const core::live_lan::Binding& binding,
    std::string_view text) noexcept {
    const auto prefix = core::live_lan::parse_ipv6_prefix(text);
    const auto fields = parse_lan_line<16>(line, "KSNET/1 V ");
    if (!prefix || !fields || !core::live_lan::valid(binding) || binding.index > static_cast<unsigned>(INT32_MAX)) return std::nullopt;
    const auto& f = *fields;
    if (f[0] == 0 || f[0] > static_cast<std::uint64_t>(INT64_MAX) || f[1] != binding.index ||
        (f[10] != 6 && f[10] != 17 && f[10] != 58) || f[11] > UINT16_MAX || f[12] > UINT16_MAX ||
        f[13] > 65575 || f[13] < (f[10] == 6 ? 60U : 48U) ||
        (f[10] == 58 && (f[11] != 0 || f[12] != 0)) || (f[14] != 0 && f[14] != 3 && f[14] != 4) || f[15] > 2) return std::nullopt;
    LanObservation observation{f[0], static_cast<std::uint32_t>(f[1]), 0, 0, static_cast<LanProtocol>(f[10]),
        static_cast<std::uint16_t>(f[11]), static_cast<std::uint16_t>(f[12]), static_cast<std::uint32_t>(f[13]),
        static_cast<LanLink>(f[14]), static_cast<LanScope>(f[15])};
    observation.ipv6 = true;
    for (std::size_t i = 0; i < 4; ++i) {
        if (f[i + 2] > UINT32_MAX || f[i + 6] > UINT32_MAX) return std::nullopt;
        observation.source6.at(i) = static_cast<std::uint32_t>(f[i + 2]);
        observation.destination6.at(i) = static_cast<std::uint32_t>(f[i + 6]);
    }
    if (!core::live_lan::ipv6_unicast(observation.source6) || !core::live_lan::ipv6_unicast(observation.destination6)) return std::nullopt;
    const bool src = core::live_lan::ipv6_contains(*prefix, observation.source6);
    const bool dst = core::live_lan::ipv6_contains(*prefix, observation.destination6);
    if ((!src && !dst) || observation.scope != (src && dst ? LanScope::BothLocal : (src ? LanScope::SourceLocal : LanScope::DestinationLocal))) return std::nullopt;
    return observation;
}
std::size_t format_lan_ndp(LanLine& line, const std::array<std::uint64_t, 17>& fields) noexcept {
    return format_lan_line(line, 'N', fields);
}
static std::optional<LanObservation> parse_lan_ndp(std::string_view line, const core::live_lan::Binding& binding,
    std::string_view text) noexcept {
    namespace lan = core::live_lan;
    const auto prefix = lan::parse_ipv6_prefix(text);
    const auto fields = parse_lan_line<17>(line, "KSNET/1 N ");
    if (!prefix || !fields || !lan::valid(binding) || binding.index > static_cast<unsigned>(INT32_MAX)) return std::nullopt;
    const auto& f = *fields;
    if (f[0] == 0 || f[0] > static_cast<std::uint64_t>(INT64_MAX) || f[1] != binding.index ||
        (f[14] != 135 && f[14] != 136) || f[15] < 64 || f[15] > 65575 ||
        (f[16] != 0 && f[16] != 2 && f[16] != 3 && f[16] != 4)) return std::nullopt;
    LanObservation result{f[0], binding.index, 0, 0, LanProtocol::Ndp, 0, 0, static_cast<std::uint32_t>(f[15]),
        static_cast<LanLink>(f[16]), LanScope::NeighborTargetLocal};
    result.ipv6 = true; result.ndp_type = static_cast<std::uint8_t>(f[14]);
    for (std::size_t i = 0; i < 4; ++i) {
        if (f[i + 2] > UINT32_MAX || f[i + 6] > UINT32_MAX || f[i + 10] > UINT32_MAX) return std::nullopt;
        result.source6[i] = static_cast<std::uint32_t>(f[i + 2]);
        result.destination6[i] = static_cast<std::uint32_t>(f[i + 6]);
        result.ndp_target6[i] = static_cast<std::uint32_t>(f[i + 10]);
    }
    if (!lan::ipv6_unicast(result.ndp_target6) || !lan::ipv6_contains(*prefix, result.ndp_target6)) return std::nullopt;
    const lan::IPv6Address solicited{0xff020000U, 0, 1, 0xff000000U | (result.ndp_target6[3] & 0xffffffU)};
    const lan::IPv6Address all_nodes{0xff020000U, 0, 0, 1};
    const bool source_ok = lan::ipv6_unicast(result.source6);
    if (result.ndp_type == 135) {
        if (!(source_ok || (result.source6 == lan::IPv6Address{} && result.destination6 == solicited)) ||
            (result.destination6 != solicited && result.destination6 != result.ndp_target6)) return std::nullopt;
    } else if (!source_ok || (!lan::ipv6_unicast(result.destination6) && result.destination6 != all_nodes)) return std::nullopt;
    if (result.link == LanLink::Multicast && result.destination6[0] >> 24U != 0xffU) return std::nullopt;
    return result;
}
std::size_t append_vlan(LanLine& line, std::size_t size, VlanTag tag) noexcept {
    if (!valid_vlan(tag) || size < 11 || size > line.size() || line[size - 1] != '\n' ||
        !std::string_view(line.data(), size).starts_with("KSNET/1 ") ||
        (line[8] != 'P' && line[8] != 'A' && line[8] != 'V' && line[8] != 'N')) return 0;
    auto* cursor = line.data() + size - 1;
    auto* const end = line.data() + line.size() - 1;
    for (const auto value : {tag.tpid, tag.tci}) {
        if (cursor == end) return 0;
        *cursor++ = ' ';
        const auto result = std::to_chars(cursor, end, value);
        if (result.ec != std::errc{}) return 0;
        cursor = result.ptr;
    }
    *cursor++ = '\n'; line[6] = '2';
    return static_cast<std::size_t>(cursor - line.data());
}
std::optional<LanObservation> parse_lan_observation(std::string_view line,
    const core::live_lan::Binding& binding, std::string_view ipv6_prefix) noexcept {
    std::optional<VlanTag> vlan;
    LanLine base{};
    if (line.starts_with("KSNET/2 ")) {
        if (line.size() > base.size() || !line.ends_with('\n')) return std::nullopt;
        auto fields = line.substr(0, line.size() - 1);
        const auto last = fields.rfind(' ');
        if (last == fields.npos) return std::nullopt;
        const auto first = fields.rfind(' ', last == 0 ? 0 : last - 1);
        if (first == fields.npos || first < 10) return std::nullopt;
        const auto numeric = [](std::string_view field, std::uint16_t& out) {
            if (field.empty() || (field.size() > 1 && field.front() == '0')) return false;
            const auto result = std::from_chars(field.data(), field.data() + field.size(), out);
            return result.ec == std::errc{} && result.ptr == field.data() + field.size();
        };
        VlanTag tag;
        if (!numeric(fields.substr(first + 1, last - first - 1), tag.tpid) ||
            !numeric(fields.substr(last + 1), tag.tci) || !valid_vlan(tag)) return std::nullopt;
        vlan = tag;
        std::copy_n(line.begin(), first, base.begin()); base[6] = '1'; base[first] = '\n';
        line = std::string_view(base.data(), first + 1);
    }
    auto result = line.starts_with("KSNET/1 N ") ? parse_lan_ndp(line, binding, ipv6_prefix) :
        line.starts_with("KSNET/1 V ") ? parse_lan_ipv6(line, binding, ipv6_prefix) :
        line.starts_with("KSNET/1 A ") ? parse_lan_arp(line, binding) : parse_lan_packet(line, binding);
    if (result) result->vlan = vlan;
    return result;
}
std::size_t format_discovery(LanLine& line, const std::array<std::uint64_t, 5>& fields) noexcept {
    return format_lan_line(line, 'D', fields);
}
std::size_t format_discovery_ipv6(LanLine& line, const std::array<std::uint64_t, 12>& fields) noexcept {
    return format_lan_line(line, 'E', fields);
}
std::size_t format_discovery_neighbor(LanLine& line, const std::array<std::uint64_t, 4>& fields) noexcept {
    return format_lan_line(line, 'H', fields);
}
std::size_t format_discovery_neighbor6(LanLine& line, const std::array<std::uint64_t, 11>& fields) noexcept {
    return format_lan_line(line, 'I', fields);
}
bool discovery_wire(std::string_view line) noexcept {
    return line.starts_with("KSNET/1 D ") || line.starts_with("KSNET/2 D ") ||
        line.starts_with("KSNET/1 E ") || line.starts_with("KSNET/2 E ") ||
        line.starts_with("KSNET/1 H ") || line.starts_with("KSNET/1 I ");
}
ServiceSignature classify_service_greeting(std::string_view greeting) noexcept {
    if (greeting.size() > 256) return ServiceSignature::Unknown;
    const auto end = greeting.find('\n');
    if (end == greeting.npos) return ServiceSignature::Unknown;
    greeting = greeting.substr(0, end);
    if (greeting.ends_with('\r')) greeting.remove_suffix(1);
    if (!std::ranges::all_of(greeting, [](char c) { return c >= ' ' && c <= '~'; })) return ServiceSignature::Unknown;
    if (greeting.starts_with("SSH-2.0-") && greeting.size() > 8) return ServiceSignature::Ssh2;
    if (greeting.starts_with("SSH-1.99-") && greeting.size() > 9) return ServiceSignature::Ssh199;
    if (greeting == "RFB 003.003") return ServiceSignature::Rfb33;
    if (greeting == "RFB 003.007") return ServiceSignature::Rfb37;
    if (greeting == "RFB 003.008") return ServiceSignature::Rfb38;
    // Only explicit protocol names in the appropriate greeting grammar.
    // Generic 220/+OK/* OK are ambiguous and are intentionally unclassified.
    const auto token = [&](std::string_view name) {
        for (std::size_t i = 0; i + name.size() <= greeting.size(); ++i) {
            if (i && greeting[i - 1] != ' ') continue;
            if (i + name.size() < greeting.size() && greeting[i + name.size()] != ' ') continue;
            if (greeting.substr(i, name.size()) == name) return true;
        }
        return false;
    };
    if (greeting.starts_with("220 ") || greeting.starts_with("220-")) {
        const bool smtp = token("SMTP") || token("ESMTP"), ftp = token("FTP");
        if (smtp != ftp) return smtp ? ServiceSignature::Smtp : ServiceSignature::Ftp;
    }
    if (greeting.starts_with("+OK ") && token("POP3")) return ServiceSignature::Pop3;
    if (greeting.starts_with("* OK ") && token("IMAP")) return ServiceSignature::Imap;
    return ServiceSignature::Unknown;
}
std::size_t append_service_signature(LanLine& line, std::size_t size, ServiceSignature signature) noexcept {
    const auto value = static_cast<unsigned>(signature);
    if (value == 0 || value > static_cast<unsigned>(ServiceSignature::Imap) || size < 11 || size > line.size() - 2 ||
        line[size - 1] != '\n' || !std::string_view(line.data(), size).starts_with("KSNET/1 ") ||
        (line[8] != 'D' && line[8] != 'E')) return 0;
    line[size - 1] = ' '; line[size] = static_cast<char>('0' + value); line[size + 1] = '\n'; line[6] = '2';
    return size + 2;
}
std::optional<LanObservation> parse_discovery(std::string_view line,
    const core::live_lan::Binding& binding, std::string_view ipv6_prefix) noexcept {
    if (!discovery_wire(line)) return std::nullopt;
    const auto valid_mac = [](std::uint64_t mac) { return mac != 0 && mac <= 0xffffffffffffULL && (mac & 0x010000000000ULL) == 0; };
    if (line.starts_with("KSNET/1 H ")) {
        const auto fields = parse_lan_line<4>(line, "KSNET/1 H ");
        if (!ipv6_prefix.empty() || !fields || !core::live_lan::valid(binding) || binding.index > static_cast<unsigned>(INT32_MAX)) return std::nullopt;
        const auto& f = *fields; const auto network = binding.address & binding.mask;
        if (!f[0] || f[0] > static_cast<std::uint64_t>(INT64_MAX) || f[1] != binding.index || f[2] > UINT32_MAX ||
            (f[2] & binding.mask) != network || f[2] == network || f[2] == (network | ~binding.mask) || f[2] == binding.address || !valid_mac(f[3])) return std::nullopt;
        LanObservation observation{f[0], binding.index, binding.address, static_cast<std::uint32_t>(f[2]), LanProtocol::DiscoveryNeighbor,
            0, 0, 0, LanLink::Host, LanScope::BothLocal};
        observation.target_mac = f[3]; return observation;
    }
    if (line.starts_with("KSNET/1 I ")) {
        const auto prefix = core::live_lan::parse_ipv6_prefix(ipv6_prefix);
        const auto fields = parse_lan_line<11>(line, "KSNET/1 I ");
        if (!prefix || !fields || !core::live_lan::valid(binding) || binding.index > static_cast<unsigned>(INT32_MAX)) return std::nullopt;
        const auto& f = *fields;
        if (!f[0] || f[0] > static_cast<std::uint64_t>(INT64_MAX) || f[1] != binding.index || !valid_mac(f[10])) return std::nullopt;
        LanObservation observation{f[0], binding.index, 0, 0, LanProtocol::DiscoveryNeighbor, 0, 0, 0, LanLink::Host, LanScope::BothLocal};
        for (std::size_t i = 0; i < 4; ++i) {
            if (f[i + 2] > UINT32_MAX || f[i + 6] > UINT32_MAX) return std::nullopt;
            observation.source6[i] = static_cast<std::uint32_t>(f[i + 2]); observation.destination6[i] = static_cast<std::uint32_t>(f[i + 6]);
        }
        if (observation.source6 == observation.destination6 || observation.source6 == prefix->network || observation.destination6 == prefix->network ||
            !core::live_lan::ipv6_unicast(observation.source6) || !core::live_lan::ipv6_unicast(observation.destination6) ||
            !core::live_lan::ipv6_contains(*prefix, observation.source6) || !core::live_lan::ipv6_contains(*prefix, observation.destination6)) return std::nullopt;
        observation.ipv6 = true; observation.target_mac = f[10]; return observation;
    }
    ServiceSignature signature{};
    LanLine base{};
    if (line.starts_with("KSNET/2 ")) {
        if (line.size() < 13 || line.size() > base.size() || !line.ends_with('\n') || line[line.size() - 3] != ' ' ||
            line[line.size() - 2] < '1' || line[line.size() - 2] > '9') return std::nullopt;
        signature = static_cast<ServiceSignature>(line[line.size() - 2] - '0');
        std::copy_n(line.begin(), line.size() - 3, base.begin()); base[6] = '1'; base[line.size() - 3] = '\n';
        line = std::string_view(base.data(), line.size() - 2);
    }
    if (line.starts_with("KSNET/1 E ")) {
        const auto prefix = core::live_lan::parse_ipv6_prefix(ipv6_prefix);
        const auto fields = parse_lan_line<12>(line, "KSNET/1 E ");
        if (!prefix || !fields || !core::live_lan::valid(binding) || binding.index > static_cast<unsigned>(INT32_MAX)) return std::nullopt;
        const auto& f = *fields;
        if (f[0] == 0 || f[0] > static_cast<std::uint64_t>(INT64_MAX) || f[1] != binding.index ||
            f[10] == 0 || f[10] > UINT16_MAX || (f[11] != 1 && f[11] != 2) || (f[11] != 1 && signature != ServiceSignature::Unknown)) return std::nullopt;
        LanObservation observation{f[0], binding.index, 0, 0, LanProtocol::DiscoveryTcp, 0, static_cast<std::uint16_t>(f[10]), 0, LanLink::Outgoing, LanScope::BothLocal};
        for (std::size_t i = 0; i < 4; ++i) {
            if (f[i + 2] > UINT32_MAX || f[i + 6] > UINT32_MAX) return std::nullopt;
            observation.source6[i] = static_cast<std::uint32_t>(f[i + 2]); observation.destination6[i] = static_cast<std::uint32_t>(f[i + 6]);
        }
        if (observation.source6 == observation.destination6 || observation.source6 == prefix->network || observation.destination6 == prefix->network ||
            !core::live_lan::ipv6_unicast(observation.source6) || !core::live_lan::ipv6_unicast(observation.destination6) ||
            !core::live_lan::ipv6_contains(*prefix, observation.source6) || !core::live_lan::ipv6_contains(*prefix, observation.destination6)) return std::nullopt;
        observation.ipv6 = true; observation.discovery_result = static_cast<std::uint8_t>(f[11]); observation.service_signature = signature;
        return observation;
    }
    if (!ipv6_prefix.empty()) return std::nullopt;
    if (!core::live_lan::valid(binding) || binding.index > static_cast<unsigned>(INT32_MAX)) return std::nullopt;
    const auto fields = parse_lan_line<5>(line, "KSNET/1 D ");
    if (!fields) return std::nullopt;
    const auto& f = *fields;
    const auto network = binding.address & binding.mask;
    // Timestamp, interface, numeric target, TCP port, actual connect outcome.
    if (f[0] == 0 || f[0] > static_cast<std::uint64_t>(INT64_MAX) || f[1] != binding.index ||
        f[2] > UINT32_MAX || (f[2] & binding.mask) != network || f[2] == network ||
        f[2] == (network | ~binding.mask) || f[2] == binding.address || f[3] == 0 || f[3] > UINT16_MAX ||
        (f[4] != 1 && f[4] != 2) || (f[4] != 1 && signature != ServiceSignature::Unknown)) return std::nullopt;
    LanObservation observation{f[0], static_cast<std::uint32_t>(f[1]), binding.address,
        static_cast<std::uint32_t>(f[2]), LanProtocol::DiscoveryTcp, 0, static_cast<std::uint16_t>(f[3]),
        0, LanLink::Outgoing, LanScope::BothLocal};
    observation.discovery_result = static_cast<std::uint8_t>(f[4]); observation.service_signature = signature;
    return observation;
}
std::optional<LanTurnCounts> parse_lan_turn(std::string_view line) noexcept {
    const auto fields = parse_lan_line<2>(line, "KSNET/1 B ");
    if (!fields || (*fields)[0] > 256 || (*fields)[1] > (*fields)[0]) { return std::nullopt; }
    return LanTurnCounts{static_cast<unsigned>((*fields)[0]), static_cast<unsigned>((*fields)[1])};
}

namespace {
bool valid_accounting(const LanAccounting& c) noexcept {
    return c.examined <= 256 && c.accepted <= c.examined &&
        c.unsupported <= c.examined - c.accepted &&
        c.rejected == c.examined - c.accepted - c.unsupported && c.kernel_drops <= c.kernel_packets;
}
} // namespace
std::size_t format_lan_accounting(LanLine& line, const LanAccounting& c) noexcept {
    if (!valid_accounting(c)) return 0;
    return format_lan_line(line, 'C', std::array<std::uint64_t, 6>{c.examined, c.accepted,
        c.unsupported, c.rejected, c.kernel_packets, c.kernel_drops});
}
std::optional<LanAccounting> parse_lan_accounting(std::string_view line) noexcept {
    const auto fields = parse_lan_line<6>(line, "KSNET/1 C ");
    if (!fields) return std::nullopt;
    for (const auto field : *fields) if (field > UINT32_MAX) return std::nullopt;
    const auto& f = *fields;
    const LanAccounting c{static_cast<unsigned>(f[0]), static_cast<unsigned>(f[1]),
        static_cast<unsigned>(f[2]), static_cast<unsigned>(f[3]), static_cast<unsigned>(f[4]),
        static_cast<unsigned>(f[5])};
    return valid_accounting(c) ? std::optional{c} : std::nullopt;
}

bool confine(int descriptor, bool capture_statistics) noexcept {
#if defined(__x86_64__)
    if (descriptor <= 2) { return false; }
    // No exec, sockets, sends, opens, fork, ioctl, or filter changes after this
    // point. The only filesystem metadata lookup supports topology revalidation.
    sock_filter instructions[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_recvfrom, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned>(descriptor), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_recvmsg, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned>(descriptor), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, capture_statistics ? SECCOMP_RET_ALLOW : SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        // Only the LAN helper may read reset-on-read statistics on the pinned
        // packet descriptor. No other socket option or descriptor is allowed.
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getsockopt, 0, 8),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<unsigned>(descriptor), 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SOL_PACKET, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_STATISTICS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, capture_statistics ? SECCOMP_RET_ALLOW : SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_write, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#define KS_ALLOW(syscall_name) \
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##syscall_name, 0, 1), \
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
        KS_ALLOW(poll), KS_ALLOW(ppoll), KS_ALLOW(clock_gettime),
        KS_ALLOW(gettid), KS_ALLOW(getppid), KS_ALLOW(fstat), KS_ALLOW(newfstatat),
        KS_ALLOW(stat), KS_ALLOW(statx), KS_ALLOW(close), KS_ALLOW(exit), KS_ALLOW(exit_group),
        KS_ALLOW(rt_sigreturn),
#undef KS_ALLOW
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)
    };
    const sock_fprog program{static_cast<unsigned short>(sizeof(instructions) / sizeof(instructions[0])), instructions};
    return ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
        ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == 0;
#else
    (void)descriptor;
    (void)capture_statistics;
    return false;
#endif
}
} // namespace knetsentry::agent::live_packet
