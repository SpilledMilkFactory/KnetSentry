// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/agent/live_packet.hpp"
#include <algorithm>
#include <array>
#include <linux/if_ether.h>
#include <cerrno>
#include <csignal>
#include <iostream>
#include <limits>
#include <linux/if_packet.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace packet = knetsentry::agent::live_packet;
namespace {
const knetsentry::core::live_lan::Binding binding{"eth-test", 7, 0xc0a8010aU, 0xffffff00U};
using Bytes = std::array<unsigned char, 64>;
Bytes fixture(unsigned char protocol) {
    Bytes bytes{};
    bytes[0] = 0x45;
    bytes[3] = 64;
    bytes[9] = protocol;
    bytes[12] = 192; bytes[13] = 168; bytes[14] = 1; bytes[15] = 10;
    bytes[16] = 192; bytes[17] = 168; bytes[18] = 1; bytes[19] = 20;
    for (std::size_t index = 20; index < bytes.size(); ++index) { bytes[index] = 0x5a; }
    return bytes;
}
bool check(int sender, int receiver, const Bytes& bytes, std::size_t sent, ssize_t expected) {
    if (::send(sender, bytes.data(), sent, 0) != static_cast<ssize_t>(sent)) { return false; }
    Bytes received{};
    const auto count = ::recv(receiver, received.data(), received.size(), MSG_DONTWAIT);
    if (expected == 0) { return count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK); }
    if (count != expected) { return false; }
    for (std::size_t index = 0; index < received.size(); ++index) {
        if (received[index] != (index < static_cast<std::size_t>(expected) ? bytes[index] : 0)) { return false; }
    }
    return true;
}
bool serialization() {
    packet::BatchLine line{};
    const auto check_line = [&](const std::array<unsigned, 5>& counts, std::string_view expected) {
        line.fill('x');
        const auto size = packet::format_batch(line, counts);
        return size == expected.size() && size < line.size() &&
            std::string_view(line.data(), size) == expected && line[size] == 'x';
    };
    const auto maximum = std::numeric_limits<unsigned>::max();
    const auto digits = std::to_string(maximum);
    return check_line({0, 0, 0, 0, 0}, "0 0 0 0 0\n") &&
        check_line({1, 23, 4, 5, 32}, "1 23 4 5 32\n") &&
        check_line({256, 0, 0, 256, 256}, "256 0 0 256 256\n") &&
        check_line({maximum, maximum, maximum, maximum, maximum},
            digits + " " + digits + " " + digits + " " + digits + " " + digits + "\n");
}
bool qualification() {
    if (!packet::header_filter({}).empty()) { return false; }
    int pair[2]{};
    if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) { return false; }
    const auto verify = [&] {
        if (!packet::lock_header_filter(pair[1], binding, false) || packet::lock_header_filter(pair[1], binding, false)) { return false; }
        for (const auto proto : {6U, 17U, 1U, 99U}) {
            const auto bytes = fixture(static_cast<unsigned char>(proto));
            const auto expected = proto == 1 ? 20 : (proto == 99 ? 0 : 24);
            if (!check(pair[0], pair[1], bytes, bytes.size(), expected)) { return false; }
        }
        auto bytes = fixture(6);
        bytes[15] = 11;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) { return false; }
        bytes[19] = 10; // destination exact local address
        if (!check(pair[0], pair[1], bytes, bytes.size(), 24)) { return false; }
        bytes[12] = 8; bytes[13] = 8; bytes[14] = 8; bytes[15] = 8;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 24)) { return false; }
        bytes[0] = 0x46;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) { return false; }
        bytes = fixture(6); bytes[6] = 0x20;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) { return false; }
        bytes = fixture(6); bytes[3] = 39;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) { return false; }
        bytes = fixture(1); bytes[3] = 27;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) { return false; }
        bytes = fixture(17); bytes[3] = 27;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) { return false; }
        bytes = fixture(17);
        return check(pair[0], pair[1], bytes, 30, 0) && check(pair[0], pair[1], bytes, 12, 0);
    }();
    ::close(pair[0]); ::close(pair[1]);
    return verify;
}
bool segment_qualification() {
    if (!packet::segment_header_filter({}).empty()) { return false; }
    int pair[2]{};
    if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) { return false; }
    const auto verify = [&] {
        if (!packet::lock_segment_filter(pair[1], binding, false) ||
            packet::lock_segment_filter(pair[1], binding, false)) { return false; }
        // Neither endpoint is the selected host; both are within the prefix.
        auto bytes = fixture(17);
        bytes[15] = 11;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 24)) { return false; }
        bytes[16] = 203; bytes[17] = 0; bytes[18] = 113; bytes[19] = 5;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 24)) { return false; }
        bytes[12] = 198; bytes[13] = 51; bytes[14] = 100; bytes[15] = 7;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) { return false; }
        bytes[16] = 192; bytes[17] = 168; bytes[18] = 1; bytes[19] = 21;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 24)) { return false; }
        for (const unsigned char protocol : std::array<unsigned char, 4>{6, 17, 1, 99}) {
            bytes[9] = protocol;
            const auto expected = protocol == 1 ? 20 : (protocol == 99 ? 0 : 24);
            if (!check(pair[0], pair[1], bytes, bytes.size(), expected)) { return false; }
        }
        bytes[9] = 17;
        if (!check(pair[0], pair[1], bytes, 30, 0)) { return false; }
        bytes[6] = 0x20;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) { return false; }
        bytes[6] = 0; bytes[0] = 0x46;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) { return false; }
        bytes[0] = 0x45; bytes[3] = 27;
        return check(pair[0], pair[1], bytes, bytes.size(), 0);
    }();
    ::close(pair[0]); ::close(pair[1]);
    packet::LanLine line{};
    const auto size = packet::format_lan_packet(line, {1700000000000ULL, 7, 3232235787, 3232235796,
        17, 1234, 443, 64, 3, 0});
    if (!verify || std::string_view(line.data(), size) !=
        "KSNET/1 P 1700000000000 7 3232235787 3232235796 17 1234 443 64 3 0\n") { return false; }
    const auto turn = packet::format_lan_turn(line, 256, 4);
    return std::string_view(line.data(), turn) == "KSNET/1 B 256 4\n" &&
        packet::format_lan_turn(line, 257, 0) == 0 && packet::format_lan_turn(line, 2, 3) == 0;
}
bool consumer_validation() {
    constexpr std::string_view valid =
        "KSNET/1 P 1700000000000 7 3232235787 3232235796 17 1234 443 64 3 0\n";
    const auto observed = packet::parse_lan_packet(valid, binding);
    if (!observed || observed->observed_ms != 1700000000000ULL || observed->interface_index != 7 ||
        observed->source != 3232235787U || observed->destination != 3232235796U ||
        observed->protocol != packet::LanProtocol::Udp || observed->source_port != 1234 ||
        observed->destination_port != 443 || observed->ip_bytes != 64 ||
        observed->link != packet::LanLink::OtherHost || observed->scope != packet::LanScope::BothLocal ||
        packet::parse_lan_packet(valid, {})) { return false; }
    using Fields = std::array<std::uint64_t, 10>;
    const Fields baseline{1700000000000ULL, 7, 3232235787, 3232235796, 17, 1234, 443, 64, 3, 0};
    const auto parse = [](const Fields& fields) {
        packet::LanLine line{};
        const auto length = packet::format_lan_packet(line, fields);
        return packet::parse_lan_packet(std::string_view(line.data(), length), binding);
    };
    auto fields = baseline;
    fields[3] = 0xcb007105U; fields[9] = 1;
    if (!parse(fields) || parse(fields)->scope != packet::LanScope::SourceLocal) { return false; }
    fields[2] = 0xcb007105U; fields[3] = baseline[3]; fields[9] = 2;
    if (!parse(fields) || parse(fields)->scope != packet::LanScope::DestinationLocal) { return false; }
    fields = baseline; fields[4] = 1; fields[5] = 0; fields[6] = 0; fields[7] = 28;
    if (!parse(fields) || parse(fields)->protocol != packet::LanProtocol::Icmp) { return false; }
    fields[5] = 1;
    if (parse(fields)) { return false; }
    fields = baseline; fields[4] = 6; fields[7] = 39;
    if (parse(fields)) { return false; }
    fields[7] = 40; fields[5] = 0; fields[6] = 0;
    if (!parse(fields)) { return false; }
    // Refuse narrowing overflow, invalid interface, nonunicast and subnet
    // boundaries, unsupported protocol/link, invalid size and false scope.
    for (const auto& [index, value] : std::array<std::pair<std::size_t, std::uint64_t>, 19>{{
        {0, 0}, {0, UINT64_MAX}, {1, 8}, {2, UINT64_MAX}, {2, 0}, {2, 0x7f000001U},
        {2, 0xe0000001U}, {2, 0xc0a80100U}, {3, 0xc0a801ffU}, {3, UINT32_MAX},
        {4, 58}, {5, 65536}, {6, 65536}, {7, 27}, {7, 65536}, {8, 1}, {8, 5}, {9, 1}, {9, 3}}}) {
        fields = baseline; fields[index] = value;
        if (parse(fields)) { return false; }
    }
    fields = baseline; fields[2] = 0xcb007105U; fields[3] = 0xc6336407U;
    if (parse(fields)) { return false; }
    for (const auto row : {"KSNET/2 P 1700000000000 7 3232235787 3232235796 17 1234 443 64 3 0\n",
        "KSNET/1 P 01700000000000 7 3232235787 3232235796 17 1234 443 64 3 0\n",
        "KSNET/1 P 1700000000000  7 3232235787 3232235796 17 1234 443 64 3 0\n",
        "KSNET/1 P 1700000000000 7 3232235787 3232235796 17 1234 443 64 3 0",
        "KSNET/1 P 1700000000000 7 3232235787 3232235796 17 1234 443 64 3 0\nextra\n",
        "KSNET/1 P 18446744073709551616 7 3232235787 3232235796 17 1234 443 64 3 0\n"}) {
        if (packet::parse_lan_packet(row, binding)) { return false; }
    }
    if (packet::parse_lan_packet(std::string(257, '1'), binding)) { return false; }
    return packet::parse_lan_turn("KSNET/1 B 256 4\n") == packet::LanTurnCounts{256, 4} &&
        packet::parse_lan_turn("KSNET/1 B 0 0\n") == packet::LanTurnCounts{0, 0} &&
        !packet::parse_lan_turn("KSNET/1 B 257 0\n") && !packet::parse_lan_turn("KSNET/1 B 2 3\n") &&
        !packet::parse_lan_turn("KSNET/1 B 00 0\n") && !packet::parse_lan_turn("KSNET/1 B 2 +1\n") &&
        !packet::parse_lan_turn("KSNET/1 B 2 1\r\n") && !packet::parse_lan_turn(valid);
}
bool accounting_contract() {
    int pair[2]{};
    if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) return false;
    const bool filter = [&] {
        if (!packet::lock_segment_filter(pair[1], binding, false, true)) return false;
        auto bytes = fixture(99);
        if (!check(pair[0], pair[1], bytes, bytes.size(), 1)) return false;
        bytes[12] = 203; bytes[13] = 0; bytes[14] = 113;
        bytes[16] = 198; bytes[17] = 51; bytes[18] = 100;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) return false;
        bytes = fixture(99);
        if (!check(pair[0], pair[1], bytes, 30, 0)) return false;
        bytes[6] = 0x20;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) return false;
        bytes = fixture(99); bytes[3] = 19;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) return false;
        bytes = fixture(17);
        return check(pair[0], pair[1], bytes, bytes.size(), 24);
    }();
    const auto exercise = [&](int mode) {
        const auto pid = ::fork();
        if (pid == 0) {
            tpacket_stats stats{};
            socklen_t size = sizeof(stats);
            const int fd = mode == 2 ? pair[0] : pair[1];
            const int level = mode == 3 ? SOL_SOCKET : SOL_PACKET;
            const int option = mode == 4 ? PACKET_VERSION : PACKET_STATISTICS;
            // The exact permitted operation reaches the kernel (on AF_UNIX it
            // returns an error); incorrect authority must terminate the child.
            if (!packet::confine(pair[1], mode != 1)) ::_exit(2);
            static_cast<void>(::syscall(SYS_getsockopt, fd, level, option, &stats, &size));
            static_cast<void>(::syscall(SYS_exit_group, 0));
            __builtin_unreachable();
        }
        int status{};
        if (pid < 0 || ::waitpid(pid, &status, 0) != pid) return false;
        return mode == 0 ? WIFEXITED(status) && WEXITSTATUS(status) == 0 :
            WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS;
    };
    bool confined = true;
    for (int mode = 0; mode < 5; ++mode) confined = exercise(mode) && confined;
    ::close(pair[0]); ::close(pair[1]);
    packet::LanLine line{};
    const packet::LanAccounting counts{12, 7, 2, 3, 100, 25};
    const auto size = packet::format_lan_accounting(line, counts);
    if (!filter || !confined || std::string_view(line.data(), size) != "KSNET/1 C 12 7 2 3 100 25\n" ||
        packet::parse_lan_accounting(std::string_view(line.data(), size)) != counts ||
        packet::format_lan_accounting(line, {1, 2, 0, 0, 0, 0}) != 0) return false;
    for (const auto invalid : {"KSNET/1 C 257 0 0 257 1 0\n", "KSNET/1 C 1 0 0 0 1 0\n",
        "KSNET/1 C 1 1 1 0 1 0\n", "KSNET/1 C 0 0 0 0 1 2\n", "KSNET/1 C 0 0 0 0 4294967296 0\n",
        "KSNET/1 C 00 0 0 0 0 0\n", "KSNET/1 B 0 0\n"}) {
        if (packet::parse_lan_accounting(invalid)) return false;
    }
    return true;
}
bool arp_contract() {
    int pair[2]{};
    if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) return false;
    auto instructions = packet::arp_header_filter(binding);
    const sock_fprog program{static_cast<unsigned short>(instructions.size()), instructions.data()};
    const int lock = 1;
    const bool result = [&] {
        if (instructions.empty() || ::setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program)) != 0 ||
            ::setsockopt(pair[1], SOL_SOCKET, SO_LOCK_FILTER, &lock, sizeof(lock)) != 0) return false;
        Bytes bytes{0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 7, 192, 168, 1, 20,
            0, 0, 0, 0, 0, 0, 192, 168, 1, 30};
        for (std::size_t i = 28; i < bytes.size(); ++i) bytes[i] = 0x5a;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 28) || !check(pair[0], pair[1], bytes, 27, 0)) return false;
        bytes[26] = 2;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) return false;
        bytes[26] = 1; bytes[16] = 2;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 0)) return false;
        bytes[14] = bytes[15] = bytes[16] = bytes[17] = 0;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 28)) return false;
        bytes[7] = 3;
        return check(pair[0], pair[1], bytes, bytes.size(), 0);
    }();
    ::close(pair[0]); ::close(pair[1]);
    packet::LanLine line{};
    std::array<std::uint64_t, 8> fields{100, 7, 3232235796, 3232235806, 0x020000000007ULL, 0, 1, 1};
    const auto parse = [&] { const auto length = packet::format_lan_arp(line, fields);
        return packet::parse_lan_observation(std::string_view(line.data(), length), binding); };
    const auto good = parse();
    if (!result || !good || good->protocol != packet::LanProtocol::Arp || good->arp_operation != 1 ||
        good->sender_mac != fields[4] || good->target_mac != 0 || good->link != packet::LanLink::Broadcast ||
        good->scope != packet::LanScope::BothLocal) return false;
    fields[2] = 0;
    const auto probe = parse();
    if (!probe || probe->scope != packet::LanScope::DestinationLocal) return false;
    fields[6] = 2;
    if (parse()) return false;
    fields[2] = 3232235796; fields[5] = 0x020000000017ULL;
    if (!parse()) return false;
    fields[4] = 0x010000000007ULL;
    if (parse()) return false;
    fields[4] = 0x020000000007ULL; fields[3] = 0xc0a80201U;
    return !parse();
}
bool ipv6_contract() {
    int pair[2]{};
    if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) return false;
    auto instructions = packet::ipv6_header_filter("fd00::/64");
    const sock_fprog program{static_cast<unsigned short>(instructions.size()), instructions.data()};
    const bool result = [&] {
        if (instructions.empty() || ::setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program)) != 0) return false;
        Bytes bytes{}; bytes[0] = 0x60; bytes[5] = 24; bytes[6] = 17; bytes[7] = 64;
        bytes[8] = bytes[24] = 0xfd; bytes[23] = 20; bytes[39] = 30;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 44) || !check(pair[0], pair[1], bytes, 63, 0)) return false;
        bytes[6] = 58;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 40)) return false;
        bytes[6] = 44;
        if (!check(pair[0], pair[1], bytes, bytes.size(), 1)) return false;
        bytes[8] = bytes[24] = 0x20;
        return check(pair[0], pair[1], bytes, bytes.size(), 0);
    }();
    ::close(pair[0]); ::close(pair[1]);
    constexpr std::string_view wire = "KSNET/1 V 100 7 4244635648 0 0 20 4244635648 0 0 30 17 41007 443 60 3 0\n";
    const auto parsed = packet::parse_lan_ipv6(wire, binding, "fd00::/64");
    return result && parsed && parsed->ipv6 && parsed->destination_port == 443 &&
        !packet::parse_lan_ipv6(wire, binding, "fd01::/64") && !packet::parse_lan_observation(wire, binding);
}
bool vlan_contract() {
    // Attach real classic BPF to a datagram socket. The cooked inline tag
    // body is tested without CAP_NET_RAW; actual auxdata is a target fixture.
    int pair[2]{};
    if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) return false;
    auto instructions = packet::vlan_header_filter(packet::segment_header_filter(binding), ETH_P_IP);
    const sock_fprog program{static_cast<unsigned short>(instructions.size()), instructions.data()};
    const bool filtered = [&] {
        if (instructions.empty() || ::setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program)) != 0) return false;
        Bytes tagged{}; tagged[1] = 42; tagged[2] = 8;
        auto inner = fixture(17); inner[3] = 60;
        std::copy_n(inner.begin(), 60, tagged.begin() + 4);
        if (!check(pair[0], pair[1], tagged, 64, 28) || !check(pair[0], pair[1], tagged, 63, 0)) return false;
        auto bad = tagged; bad[0] = 0x0f; bad[1] = 0xff;
        if (!check(pair[0], pair[1], bad, 64, 0)) return false;
        bad = tagged; bad[2] = 0x81;
        if (!check(pair[0], pair[1], bad, 64, 0)) return false;
        bad = tagged; bad[16] = 203; bad[20] = 198;
        return check(pair[0], pair[1], bad, 64, 0);
    }();
    ::close(pair[0]); ::close(pair[1]);
    if (!filtered || ::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) return false;
    // Validate all branches and ancillary instructions with the real kernel.
    const bool combined = packet::lock_segment_filter(pair[1], binding, true, true, "fd00::/64");
    const auto confined = [&](bool lan_helper, bool right_fd) {
        const auto pid = ::fork();
        if (pid == 0) {
            msghdr msg{};
            if (!packet::confine(pair[1], lan_helper)) ::_exit(2);
            static_cast<void>(::syscall(SYS_recvmsg, right_fd ? pair[1] : pair[0], &msg, MSG_DONTWAIT));
            static_cast<void>(::syscall(SYS_exit_group, 0));
            __builtin_unreachable();
        }
        int status{};
        if (pid < 0 || ::waitpid(pid, &status, 0) != pid) return false;
        return lan_helper && right_fd ? WIFEXITED(status) && WEXITSTATUS(status) == 0 :
            WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS;
    };
    const bool allowed = confined(true, true) && confined(false, true) && confined(true, false);
    ::close(pair[0]); ::close(pair[1]);
    packet::LanLine line{};
    const auto base = packet::format_lan_packet(line, {100, 7, 3232235796, 3232235806, 17, 41001, 443, 80, 3, 0});
    const auto size = packet::append_vlan(line, base, {ETH_P_8021Q, 42});
    const auto parsed = packet::parse_lan_observation(std::string_view(line.data(), size), binding);
    return combined && allowed && parsed && parsed->vlan == packet::VlanTag{ETH_P_8021Q, 42} &&
        std::string_view(line.data(), size) == "KSNET/2 P 100 7 3232235796 3232235806 17 41001 443 80 3 0 33024 42\n" &&
        !packet::parse_lan_observation("KSNET/2 P 100 7 3232235796 3232235806 17 41001 443 80 3 0 33024 4095\n", binding) &&
        !packet::parse_lan_observation("KSNET/2 P 100 7 3232235796 3232235806 17 41001 443 80 3 0 33024 042\n", binding) &&
        !packet::parse_lan_observation("KSNET/2 D 100 7 3232235796 443 1 33024 42\n", binding);
}
bool neighbor_discovery_contract() {
    int pair[2]{};
    if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) return false;
    auto code = packet::ndp_header_filter("fd00::/64");
    const sock_fprog program{static_cast<unsigned short>(code.size()), code.data()};
    const bool filtered = [&] {
        if (code.empty() || ::setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof(program)) != 0) return false;
        Bytes bytes{}; bytes[0] = 0x60; bytes[5] = 24; bytes[6] = 58; bytes[7] = 255;
        bytes[8] = 0xfd; bytes[23] = 20; bytes[24] = 0xff; bytes[25] = 2;
        bytes[35] = 1; bytes[36] = 0xff; bytes[39] = 30; bytes[40] = 135; bytes[48] = 0xfd; bytes[63] = 30;
        if (!check(pair[0], pair[1], bytes, 64, 64) || !check(pair[0], pair[1], bytes, 63, 0)) return false;
        auto bad = bytes; bad[7] = 64;
        if (!check(pair[0], pair[1], bad, 64, 0)) return false;
        bad = bytes; bad[49] = 1;
        if (!check(pair[0], pair[1], bad, 64, 0)) return false;
        bad = bytes; bad[41] = 1;
        if (!check(pair[0], pair[1], bad, 64, 0)) return false;
        bad = bytes; bad[40] = 134;
        return check(pair[0], pair[1], bad, 64, 0);
    }();
    ::close(pair[0]); ::close(pair[1]);
    packet::LanLine line{};
    auto size = packet::format_lan_ndp(line, {100, 7, 4244635648, 0, 0, 20, 4278321152, 0, 1, 4278190110, 4244635648, 0, 0, 30, 135, 64, 2});
    const auto parsed = packet::parse_lan_observation({line.data(), size}, binding, "fd00::/64");
    if (!filtered || !parsed || parsed->protocol != packet::LanProtocol::Ndp || parsed->ndp_target6[3] != 30 ||
        packet::parse_lan_observation({line.data(), size}, binding, "fd01::/64")) return false;
    size = packet::append_vlan(line, size, {ETH_P_8021AD, 0});
    const auto tagged = packet::parse_lan_observation({line.data(), size}, binding, "fd00::/64");
    return tagged && tagged->vlan == packet::VlanTag{ETH_P_8021AD, 0};
}
bool discovery_signatures() {
    using S = packet::ServiceSignature;
    if (packet::classify_service_greeting("SSH-2.0-fixture\r\n") != S::Ssh2 ||
        packet::classify_service_greeting("SSH-1.99-fixture\r\n") != S::Ssh199 ||
        packet::classify_service_greeting("RFB 003.008\n") != S::Rfb38 ||
        packet::classify_service_greeting("220 example ESMTP ready\r\n") != S::Smtp ||
        packet::classify_service_greeting("220 example FTP ready\r\n") != S::Ftp ||
        packet::classify_service_greeting("+OK POP3 ready\r\n") != S::Pop3 ||
        packet::classify_service_greeting("* OK IMAP ready\r\n") != S::Imap ||
        packet::classify_service_greeting("220 ambiguous\r\n") != S::Unknown ||
        packet::classify_service_greeting("SSH-2.0-partial") != S::Unknown ||
        packet::classify_service_greeting("220 FTP SMTP\r\n") != S::Unknown) return false;
    packet::LanLine line{};
    auto size = packet::format_discovery_ipv6(line, {100, 7, 4244635648, 0, 0, 10, 4244635648, 0, 0, 20, 22, 1});
    size = packet::append_service_signature(line, size, S::Ssh2);
    const auto observed = packet::parse_discovery({line.data(), size}, binding, "fd00::/64");
    if (!observed || !observed->ipv6 || observed->service_signature != S::Ssh2 ||
        packet::parse_lan_observation({line.data(), size}, binding, "fd00::/64") ||
        packet::parse_discovery({line.data(), size}, binding, "fd01::/64") ||
        packet::parse_discovery("KSNET/2 D 100 7 3232235796 443 2 1\n", binding)) return false;
    const auto neighbor = packet::parse_discovery("KSNET/1 I 100 7 4244635648 0 0 10 4244635648 0 0 20 2199023255559\n", binding, "fd00::/64");
    return neighbor && neighbor->protocol == packet::LanProtocol::DiscoveryNeighbor && neighbor->target_mac == 2199023255559ULL &&
        !packet::parse_discovery("KSNET/1 H 100 7 3232235796 0\n", binding) &&
        !packet::parse_lan_observation("KSNET/1 H 100 7 3232235796 2199023255559\n", binding);
}
bool confinement() {
    int pair[2]{};
    if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) { return false; }
    const auto exercise = [&](int mode) {
        const auto pid = ::fork();
        if (pid == 0) {
            if (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 || !packet::confine(pair[1])) { ::_exit(2); }
            if (mode == 1) { (void)::syscall(SYS_socket, AF_INET, SOCK_DGRAM, 0); }
            if (mode == 2) { (void)::syscall(SYS_write, pair[1], "x", 1); }
            (void)::syscall(SYS_exit_group, mode == 0 ? 0 : 3);
            __builtin_unreachable();
        }
        int status{};
        if (pid < 0 || ::waitpid(pid, &status, 0) != pid) { return false; }
        return mode == 0 ? (WIFEXITED(status) && WEXITSTATUS(status) == 0) :
            (WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS);
    };
    const bool result = exercise(0) && exercise(1) && exercise(2);
    ::close(pair[0]); ::close(pair[1]);
    return result;
}
} // namespace
int main() {
    if (!serialization() || !qualification() || !segment_qualification() || !confinement()) { return 1; }
    std::cout << "LIVE2 kernel filter truncation, scope and locked filter and syscall confinement: PASS\n";
    std::cout << "LIVE7 approved-prefix metadata filter and wire contract: PASS\n";
    if (!consumer_validation()) { return 1; }
    std::cout << "LIVE8 typed packet metadata consumer validation: PASS\n";
    if (!accounting_contract()) return 1;
    std::cout << "LIVE9 scoped capture accounting and statistics syscall confinement: PASS\n";
    if (!arp_contract()) return 1;
    std::cout << "LIVE9 scoped ARP kernel truncation and typed validation: PASS\n";
    constexpr std::string_view discovery = "KSNET/1 D 100 7 3232235796 443 1\n";
    const auto observed = packet::parse_discovery(discovery, binding);
    if (!observed || observed->protocol != packet::LanProtocol::DiscoveryTcp || observed->discovery_result != 1 ||
        observed->destination_port != 443 || packet::parse_lan_observation(discovery, binding) ||
        packet::parse_discovery("KSNET/1 D 100 7 3232235786 443 1\n", binding) ||
        packet::parse_discovery("KSNET/1 D 100 7 3232236033 443 1\n", binding) ||
        packet::parse_discovery("KSNET/1 D 100 7 3232235796 443 3\n", binding)) return 1;
    std::cout << "LIVE9 typed discovery outcome and passive producer refusal: PASS\n";
    if (!ipv6_contract()) return 1;
    std::cout << "LIVE9 scoped IPv6 kernel truncation and typed validation: PASS\n";
    if (!vlan_contract()) return 1;
    std::cout << "LIVE9 scoped VLAN filter, metadata and receive confinement: PASS\n";
    if (!neighbor_discovery_contract()) return 1;
    std::cout << "LIVE9 scoped NDP metadata and kernel truncation: PASS\n";
    if (!discovery_signatures()) return 1;
    std::cout << "LIVE9 IPv6 discovery, neighbor evidence and bounded greeting signatures: PASS\n";
    return 0;
}
