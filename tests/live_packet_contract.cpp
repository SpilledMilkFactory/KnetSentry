// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/agent/live_packet.hpp"
#include <array>
#include <cerrno>
#include <csignal>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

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
    return 0;
}
