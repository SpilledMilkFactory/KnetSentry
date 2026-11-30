// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/agent/syslog_ingestion.hpp>
#include <knetsentry/agent/device_ingress.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <iostream>
#include <net/if.h>
#include <string>
#include <thread>
#include <sys/socket.h>
#include <unistd.h>

namespace {
using namespace knetsentry::agent::syslog;

struct Socket final {
    int fd{socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP)};
    Socket() = default;
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    ~Socket() { if (fd >= 0) close(fd); }
};

bool check(bool condition, const char* label) {
    if (!condition) std::cerr << "M9.4 failure: " << label << '\n';
    return condition;
}

bool bind_local(int fd, const char* literal, sockaddr_in& endpoint) {
    endpoint = {};
    endpoint.sin_family = AF_INET;
    if (inet_pton(AF_INET, literal, &endpoint.sin_addr) != 1 ||
        bind(fd, reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) != 0) return false;
    socklen_t size = sizeof(endpoint);
    return getsockname(fd, reinterpret_cast<sockaddr*>(&endpoint), &size) == 0 &&
        size == sizeof(endpoint) && endpoint.sin_port != 0U;
}

bool transmit(int fd, const sockaddr_in& target, std::string_view text) {
    return sendto(fd, text.data(), text.size(), 0, reinterpret_cast<const sockaddr*>(&target),
        sizeof(target)) == static_cast<ssize_t>(text.size());
}

bool rejects(const Result& result, Status expected, const char* label) {
    return check(result.status == expected && !result.event, label);
}

bool qualify() {
    Socket receiver;
    Socket sender;
    Socket outsider;
    Socket wildcard;
    Socket no_metadata;
    sockaddr_in target{}, origin{}, other{}, any{}, no_info{};
    const int enabled = 1;
    const auto index = if_nametoindex("lo");
    if (!check(receiver.fd >= 0 && sender.fd >= 0 && outsider.fd >= 0 && wildcard.fd >= 0 &&
        no_metadata.fd >= 0 && index != 0U &&
        setsockopt(receiver.fd, IPPROTO_IP, IP_PKTINFO, &enabled, sizeof(enabled)) == 0 &&
        setsockopt(wildcard.fd, IPPROTO_IP, IP_PKTINFO, &enabled, sizeof(enabled)) == 0 &&
        bind_local(receiver.fd, "127.0.0.1", target) && bind_local(sender.fd, "127.0.0.1", origin) &&
        bind_local(outsider.fd, "127.0.0.2", other) && bind_local(wildcard.fd, "0.0.0.0", any) &&
        bind_local(no_metadata.fd, "127.0.0.1", no_info), "local UDP fixture setup")) return false;
    const std::array<std::string_view, 1> approved{"127.0.0.1"};
    const Policy policy{7, true, true, false, "127.0.0.1", ntohs(target.sin_port), "lo", index, approved};
    if (!rejects(receive(receiver.fd, Policy{}, 0), Status::Denied, "default denied") ||
        !rejects(receive(receiver.fd, policy, 7), Status::NoData, "empty queue") ||
        !check(transmit(sender.fd, target, "<134>1 - claimed-router app - - - synthetic"), "send approved")) return false;
    // Authorization failures must not consume a pending datagram.
    auto changed = policy;
    changed.collection_enabled = false;
    if (!rejects(receive(receiver.fd, changed, 7), Status::Denied, "disabled consent")) return false;
    changed = policy;
    changed.allow_unauthenticated_udp = false;
    if (!rejects(receive(receiver.fd, changed, 7), Status::Denied, "plaintext consent") ||
        !rejects(receive(receiver.fd, policy, 8), Status::Denied, "stale generation") ||
        !rejects(receive(receiver.fd, policy, 0), Status::Denied, "zero generation")) return false;
    changed = policy;
    changed.interface_index = index + 1U;
    if (!rejects(receive(receiver.fd, changed, 7), Status::ScopeMismatch, "wrong interface")) return false;
    changed = policy;
    changed.interface_name = "wrong";
    if (!rejects(receive(receiver.fd, changed, 7), Status::ScopeMismatch, "wrong interface name")) return false;
    changed = policy;
    changed.local_address = "127.0.0.2";
    if (!rejects(receive(receiver.fd, changed, 7), Status::InvalidSocket, "wrong destination")) return false;
    const std::array<std::string_view, 1> offlink{"192.0.2.1"};
    changed = policy;
    changed.senders = offlink;
    if (!rejects(receive(receiver.fd, changed, 7), Status::ScopeMismatch, "off-link sender policy")) return false;
    const auto result = receive(receiver.fd, policy, 7);
    if (!check(result.status == Status::Accepted && result.event.has_value(), "actual approved UDP receive")) return false;
    const auto& event = *result.event;
    if (!check(event.sender == Address{127, 0, 0, 1} && event.destination == event.sender &&
        event.sender_port == ntohs(origin.sin_port) && event.destination_port == ntohs(target.sin_port) &&
        event.interface_index == index && event.policy_generation == 7U && event.observed_unix_ms > 0U &&
        event.facility == 16U && event.severity == 6U && event.trust == Trust::UnauthenticatedUdp &&
        event.datagram_size == std::string_view("<134>1 - claimed-router app - - - synthetic").size() &&
        event.text_size == 0U && std::all_of(event.text.begin(), event.text.end(), [](char c) { return c == '\0'; }),
        "kernel metadata, untrusted PRI and default text omission")) return false;
    if (!check(transmit(outsider.fd, target, "<13>claimed-router synthetic"), "send unauthorized fixture") ||
        !rejects(receive(receiver.fd, policy, 7), Status::SenderDenied, "sender restriction independent of body")) return false;
    const std::array<std::string_view, 2> both{"127.0.0.1", "127.0.0.2"};
    changed = policy;
    changed.senders = both;
    if (!check(transmit(outsider.fd, target, "<13>second approved fixture"), "send second approved sender")) return false;
    const auto second = receive(receiver.fd, changed, 7);
    if (!check(second.status == Status::Accepted && second.event && second.event->sender == Address{127, 0, 0, 2} &&
        second.event->trust == Trust::UnauthenticatedUdp, "second explicit sender remains unauthenticated")) return false;
    changed = policy;
    changed.retain_text = true;
    const std::string_view body = "Nov 29 12:00:00 claimed-router synthetic";
    if (!check(transmit(sender.fd, target, std::string("<191>") + std::string(body)), "send legacy-style body")) return false;
    const auto retained = receive(receiver.fd, changed, 7);
    if (!check(retained.status == Status::Accepted && retained.event && retained.event->facility == 23U &&
        retained.event->severity == 7U && retained.event->trust == Trust::UnauthenticatedUdp &&
        std::string_view(retained.event->text.data(), retained.event->text_size) == body, "explicit opaque text retention")) return false;
    const std::array<std::string_view, 14> malformed{"", "<>", "<13>", "<13>  ", "13>msg", "<192>msg",
        "<001>msg", "<-1>msg", "<1234>msg", "<13msg", "<13>bad\nline", "<13>bad\rline", "<13>\x1b[31m", "<13>\xff"};
    for (const auto value : malformed) {
        if (!check(transmit(sender.fd, target, value), "send malformed fixture") ||
            !rejects(receive(receiver.fd, changed, 7), Status::Malformed, "malformed envelope/body")) return false;
    }
    const std::string_view embedded("<13>a\0b", 7);
    if (!check(transmit(sender.fd, target, embedded), "send embedded NUL") ||
        !rejects(receive(receiver.fd, changed, 7), Status::Malformed, "embedded NUL")) return false;
    std::string limit = "<0>";
    limit.resize(max_datagram, 'x');
    if (!check(transmit(sender.fd, target, limit), "send size boundary")) return false;
    const auto bounded = receive(receiver.fd, changed, 7);
    if (!check(bounded.status == Status::Accepted && bounded.event && bounded.event->facility == 0U &&
        bounded.event->severity == 0U && bounded.event->text_size == max_datagram - 3U, "exact maximum accepted")) return false;
    limit.push_back('x');
    if (!check(transmit(sender.fd, target, limit), "send oversized") ||
        !rejects(receive(receiver.fd, changed, 7), Status::Oversized, "no truncated publication") ||
        !check(transmit(sender.fd, target, "<1>recovery"), "send after oversized") ||
        !check(receive(receiver.fd, policy, 7).status == Status::Accepted, "recovery after rejected datagram")) return false;
    changed = policy;
    changed.senders = {};
    if (!rejects(receive(receiver.fd, changed, 7), Status::InvalidPolicy, "empty allowlist")) return false;
    const std::array<std::string_view, 2> duplicate{"127.0.0.1", "127.0.0.1"};
    changed.senders = duplicate;
    if (!rejects(receive(receiver.fd, changed, 7), Status::InvalidPolicy, "duplicate sender")) return false;
    std::array<std::string_view, max_senders + 1U> too_many{};
    changed.senders = too_many;
    if (!rejects(receive(receiver.fd, changed, 7), Status::InvalidPolicy, "allowlist limit")) return false;
    for (const auto invalid : {"0.0.0.0", "224.0.0.1", "255.255.255.255", "localhost", "127.0.0.0/8", "::1"}) {
        const std::array<std::string_view, 1> invalid_sender{invalid};
        changed.senders = invalid_sender;
        if (!rejects(receive(receiver.fd, changed, 7), Status::InvalidPolicy, "invalid numeric sender")) return false;
    }
    const std::string_view nul_address("127.0.0.1\0extra", 15);
    const std::array<std::string_view, 1> nul_sender{nul_address};
    changed.senders = nul_sender;
    if (!rejects(receive(receiver.fd, changed, 7), Status::InvalidPolicy, "embedded NUL sender")) return false;
    const std::array<std::string_view, 1> long_sender{"127.0.0.1aaaaaaaaaaaaaaaa"};
    changed.senders = long_sender;
    if (!rejects(receive(receiver.fd, changed, 7), Status::InvalidPolicy, "oversized sender")) return false;
    if (!check(setsockopt(receiver.fd, SOL_SOCKET, SO_TIMESTAMP, &enabled, sizeof(enabled)) == 0,
            "enable unexpected ancillary fixture") ||
        !check(transmit(sender.fd, target, "<13>unexpected ancillary"), "send ancillary fixture") ||
        !rejects(receive(receiver.fd, policy, 7), Status::ScopeMismatch, "unexpected or truncated ancillary data")) return false;
    const int disabled = 0;
    if (!check(setsockopt(receiver.fd, SOL_SOCKET, SO_TIMESTAMP, &disabled, sizeof(disabled)) == 0,
            "restore ancillary fixture")) return false;
    changed = policy;
    changed.local_port = ntohs(any.sin_port);
    if (!rejects(receive(wildcard.fd, changed, 7), Status::InvalidSocket, "wildcard receiver")) return false;
    changed.local_port = ntohs(no_info.sin_port);
    if (!rejects(receive(no_metadata.fd, changed, 7), Status::InvalidSocket, "missing pktinfo")) return false;
    if (!rejects(receive(-1, policy, 7), Status::InvalidSocket, "invalid descriptor") ||
        !check(connect(receiver.fd, reinterpret_cast<const sockaddr*>(&origin), sizeof(origin)) == 0, "connect fixture receiver") ||
        !rejects(receive(receiver.fd, policy, 7), Status::InvalidSocket, "connected receiver")) return false;
    return true;
}
bool owner_denials() {
    using knetsentry::core::live_lan::Binding;
    const Binding binding{"ksmissing", 99999U, 0xc0a8fd0aU, 0xffffff00U};
    const std::array<std::uint32_t, 1> peers{0xc0a8fd14U};
    DeviceIngress disabled;
    if (!check(!disabled.start(binding, 35483, peers, 1, false, true) &&
        !disabled.start(binding, 35483, peers, 1, true, true) && !disabled.active() &&
        disabled.step(1, true, true).status == Status::Denied, "LIVE6C sticky consent denial")) return false;
    DeviceIngress plaintext;
    DeviceIngress missing;
    DeviceIngress bad_port;
    DeviceIngress zero;
    DeviceIngress loop;
    DeviceIngress offlink;
    DeviceIngress duplicate;
    const std::array<std::uint32_t, 1> outside{0x08080808U};
    const std::array<std::uint32_t, 2> repeated{peers[0], peers[0]};
    return check(!plaintext.start(binding, 35483, peers, 1, true, false) &&
        !missing.start(binding, 35483, peers, 1, true, true) &&
        !bad_port.start(binding, 514, peers, 1, true, true) &&
        !zero.start(binding, 35483, peers, 0, true, true) &&
        !loop.start(Binding{"lo", if_nametoindex("lo"), 0x7f000001U, 0xff000000U},
            35483, peers, 1, true, true) &&
        !offlink.start(binding, 35483, outside, 1, true, true) &&
        !duplicate.start(binding, 35483, repeated, 1, true, true), "LIVE6C policy denials");
}

bool owner_fixture() {
    using namespace std::chrono_literals;
    using knetsentry::core::live_lan::Binding;
    const Binding binding{"ksdev0", if_nametoindex("ksdev0"), 0xc0a8fd0aU, 0xffffff00U};
    const std::array<std::uint32_t, 1> peers{0xc0a8fd14U};
    DeviceIngress owner;
    if (!check(owner.start(binding, 35483, peers, 7, true, true), "LIVE6C exact bound listener")) return false;
    DeviceIngress competing;
    if (!check(!competing.start(binding, 35483, peers, 7, true, true), "LIVE6C competing bind")) return false;
    DeviceIngress stale;
    DeviceIngress withdrawn_consent;
    if (!check(stale.start(binding, 35484, peers, 7, true, true) &&
        stale.step(8, true, true).status == Status::Denied && !stale.active() &&
        withdrawn_consent.start(binding, 35484, peers, 7, true, true) &&
        withdrawn_consent.step(7, true, false).status == Status::Denied && !withdrawn_consent.active() &&
        owner.step(7, true, true).status == Status::NoData, "LIVE6C active generation and consent withdrawal")) return false;
    std::cout << "LIVE6C READY" << std::endl;
    bool accepted = false, limited = false, denied = false, malformed = false;
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (std::chrono::steady_clock::now() < deadline && !(accepted && limited && denied && malformed)) {
        const auto result = owner.step(7, true, true);
        if (result.status == Status::Accepted) {
            if (!check(result.event && result.event->sender == Address{192, 168, 253, 20} &&
                result.event->destination == Address{192, 168, 253, 10} &&
                result.event->interface_index == binding.index && result.event->text_size == 0U &&
                result.event->trust == Trust::UnauthenticatedUdp && result.event->facility == 16U &&
                result.event->severity == 6U, "LIVE6C minimized unauthenticated event")) return false;
            accepted = true;
        } else if (result.status == Status::RateLimited) limited = true;
        else if (result.status == Status::SenderDenied) denied = true;
        else if (result.status == Status::Malformed) malformed = true;
        else if (result.status != Status::NoData && result.status != Status::Paced) return false;
        std::this_thread::sleep_for(5ms);
    }
    const auto counts = owner.counts();
    if (!check(accepted && limited && denied && malformed && counts.accepted == 1U &&
        counts.rate_dropped == 1U && counts.rejected == 2U, "LIVE6C actual ingress and drop counters")) return false;
    std::cout << "LIVE6C WITHDRAW" << std::endl;
    char command{};
    if (!std::cin.get(command) || command != 'D') return false;
    const auto withdrawn = std::chrono::steady_clock::now() + 2s;
    while (owner.active() && std::chrono::steady_clock::now() < withdrawn) {
        const auto result = owner.step(7, true, true);
        if (result.event) return false;
        std::this_thread::sleep_for(5ms);
    }
    return check(!owner.active() && owner.step(7, true, true).status == Status::Denied &&
        !owner.start(binding, 35483, peers, 7, true, true), "LIVE6C topology withdrawal sticky");
}
} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--device-fixture") {
        if (!owner_fixture()) return 1;
        std::cout << "LIVE6C isolated authorized UDP ingress, rate limits and withdrawal: PASS\n";
        return 0;
    }
    if (argc != 1 || !owner_denials()) return 1;
    std::cout << "LIVE6C device ingress policy and sticky denial: PASS\n";
    if (!qualify()) return 1;
    std::cout << "M9.4 real UDP sender and scope qualification: PASS\n"
              << "M9.4 bounded syslog envelope, privacy and rejection: PASS\n";
    return 0;
}
