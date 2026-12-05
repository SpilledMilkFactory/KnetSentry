// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/service/local_ipc.hpp"
#include "knetsentry/service/manager_ingress.hpp"
#include "knetsentry/service/manager_network.hpp"
#include <iostream>

int main() {
    using knetsentry::service::IpcAction;
    using knetsentry::service::authorize_local_peer;
    constexpr uid_t user = 1000;
    constexpr gid_t group = 1000;
    if (!authorize_local_peer(user, group, user, group, IpcAction::Status)) { return 1; }
    if (authorize_local_peer(1001, group, user, group, IpcAction::Status)) { return 2; }
    if (authorize_local_peer(user, 1001, user, group, IpcAction::Status)) { return 3; }
    if (authorize_local_peer(0, 0, user, group, IpcAction::Status)) { return 4; }
    if (authorize_local_peer(user, group, user, group, IpcAction::Administrative)) { return 5; }
    if (!authorize_local_peer(user, group, user, group, IpcAction::Health)) { return 6; }
    if (authorize_local_peer(1001, group, user, group, IpcAction::Health)) { return 7; }
    if (authorize_local_peer(user, 1001, user, group, IpcAction::Health)) { return 8; }
    if (!authorize_local_peer(user, group, user, group, IpcAction::Storage)) { return 9; }
    if (authorize_local_peer(1001, group, user, group, IpcAction::Storage) ||
        authorize_local_peer(user, 1001, user, group, IpcAction::Storage)) { return 10; }
    if (!authorize_local_peer(user, group, user, group, IpcAction::NetworkAccounting) ||
        authorize_local_peer(1001, group, user, group, IpcAction::NetworkAccounting) ||
        authorize_local_peer(user, 1001, user, group, IpcAction::NetworkAccounting)) return 14;
    using knetsentry::service::parse_network_scopes;
    const std::string a = "lan0:2:3232235777:4294967040";
    const std::string b = "mirror:lan1:3:3232236033:4294967040";
    const auto group_scopes = parse_network_scopes(a + "," + b + "+fd00::/64");
    if (!group_scopes || group_scopes->size() != 2 || group_scopes->at(0).addressless ||
        !group_scopes->at(1).addressless || group_scopes->at(1).binding.index != 3 ||
        group_scopes->at(1).ipv6_prefix != "fd00::/64" || !parse_network_scopes(a)) return 15;
    for (const auto& invalid : {std::string{}, a + ",", "," + a, a + "," + a,
        a + "+fd00::1/64", a + "+fd00::/129", a + ",lan1:2:3232236033:4294967040", a + ",lan0:3:3232236033:4294967040",
        a + "," + b + ",lan2:4:3232236033:4294967040,lan3:5:3232236033:4294967040,lan4:6:3232236033:4294967040"}) {
        if (parse_network_scopes(invalid)) return 16;
    }
    std::cout << "LIVE9 bounded distinct sensor group scope and duplicate refusal: PASS\n";
    using knetsentry::service::parse_discovery_scope;
    const auto plan = parse_discovery_scope(a + "@22,80-443,65535");
    if (!plan || plan->ports.size() != 3 || plan->ports.at(1) != std::pair<std::uint16_t, std::uint16_t>{80, 443}) return 17;
    for (const auto& invalid : {a, a + "@", a + "@0", a + "@65536", a + "@22,22", a + "@80-22",
        a + "@1-100,100-200", a + "@22,", a + "@022", b + "@22", a + "@22-22", a + "@22,21"}) {
        if (parse_discovery_scope(invalid)) return 18;
    }
    std::cout << "LIVE9 explicit bounded discovery port plan and scope refusal: PASS\n";
    const auto v6 = a + "+fd00::/64@22,443@fd00::1;fd00::2,fd00::3";
    const auto v6plan = parse_discovery_scope(v6);
    const auto automatic = parse_discovery_scope(a + "+fd00::/64@22@fd00::1;auto");
    if (!v6plan || v6plan->candidates6.size() != 2 || v6plan->historical_candidates || !automatic || !automatic->historical_candidates) return 19;
    for (const auto& invalid : {a + "+fd00::/64@22@fd00::1;fd01::2", a + "+fd00::/64@22@fd00::1;fd00::1",
        a + "+fd00::/64@22@fd00::1;fd00::2,fd00::2", a + "+fd00::/64@22@fd00::1;ff02::1", a + "+fd00::/64@22@fd01::1;auto"}) {
        if (parse_discovery_scope(invalid)) return 20;
    }
    std::cout << "LIVE9 explicit IPv6 candidate discovery and out-of-scope refusal: PASS\n";
    using knetsentry::service::parse_ingress_policy;
    const std::string head = "KSI3 ksrecv0 192.168.253.10 255.255.255.0 35484 ";
    const std::string first = "192.168.253.20 11000000000000000000000000000000 authentication ssh.service";
    const std::string second = "192.168.253.22 12000000000000000000000000000000 metadata fixture.service";
    const auto good = parse_ingress_policy(head + "2 " + first + " " + second + "\n");
    if (!good || good->peers.size() != 2 || good->port != 35484 || good->binding.index != 0 ||
        good->peers[0].mode != knetsentry::agent::JournalMode::Authentication ||
        good->peers[1].mode != knetsentry::agent::JournalMode::Metadata) return 11;
    if (!parse_ingress_policy("KSI2 ksrecv0 192.168.253.10 255.255.255.0 35484 "
        "192.168.253.20 11000000000000000000000000000000 ssh.service\n") ||
        !parse_ingress_policy("KSI1 ksrecv0 192.168.253.10 255.255.255.0 35484 "
        "192.168.253.20 11000000000000000000000000000000 fixture.service\n")) return 12;
    for (const auto& bad : {head + "5 " + first, head + "1 " + first,
        head + "2 " + first, head + "2 " + first + " " + first,
        head + "2 " + first + " 192.168.253.22 11000000000000000000000000000000 metadata fixture.service",
        head + "2 " + first + " 192.168.253.20 12000000000000000000000000000000 metadata fixture.service",
        head + "2 " + first + " 192.168.254.22 12000000000000000000000000000000 metadata fixture.service",
        head + "2 " + first + " 192.168.253.10 12000000000000000000000000000000 metadata fixture.service",
        head + "2 " + first + " 192.168.253.255 12000000000000000000000000000000 metadata fixture.service",
        head + "2 " + first + " 192.168.253.22 12000000000000000000000000000000 authentication fixture.service",
        head + "2 " + first + " " + second + " extra", head + "2 " + first + " " + second + std::string(2048, ' ')}) {
        if (parse_ingress_policy(bad)) return 13;
    }
    std::cout << "UX18-H bounded explicit multi-peer profile and negative authorization parsing: PASS\n";
    return 0;
}
