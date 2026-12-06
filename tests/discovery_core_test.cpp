// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "discovery_core.hpp"
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <set>
#include <sstream>
static void check(bool value) { if (!value) std::abort(); }
int main() {
    using namespace ks;
    const auto local = parse_ipv4("192.168.1.12");
    check(local.has_value());
    check(ipv4(*local) == "192.168.1.12");
    for (const auto bad : {"192.168.01.1", "1.2.3.256", "1.2.3", "1.2.3.4.5", "1.2.3.-1", " 1.2.3.4", ""})
        check(!parse_ipv4(bad));
    const auto scope = Scope::create(*local, 24);
    check(scope.has_value());
    check(!Scope::create(*local, 21));
    check(!Scope::create(*local, 32));
    check(!Scope::create(*parse_ipv4("8.8.8.8"), 24));
    check(!Scope::create(*parse_ipv4("192.168.1.0"), 24));
    check(!Scope::create(*parse_ipv4("192.168.1.255"), 24));
    check(Scope::create(*parse_ipv4("172.16.1.2"), 22).has_value());
    check(!Scope::create(*parse_ipv4("172.32.1.2"), 22));
    const auto targets = plan(*scope);
    check(targets.size() == 253 * ports.size());
    std::set<std::pair<Ip, std::uint16_t>> unique;
    for (auto target : targets) {
        check(scope->contains(target.address) && target.address != *local);
        check(unique.emplace(target.address, target.port).second);
    }
    const auto largest = Scope::create(*parse_ipv4("10.1.1.12"), 22);
    check(largest && plan(*largest).size() == 1021 * ports.size());
    const auto smallest = Scope::create(*parse_ipv4("10.1.1.1"), 30);
    check(smallest && plan(*smallest).size() == ports.size());
    auto forged = *scope; forged.broadcast += 256;
    check(plan(forged).empty());
    const auto neighbor = parse_linux_neighbor("192.168.1.3 0x1 0x2 02:AA:bb:01:02:03 * eth0", "eth0", *scope);
    check(neighbor && neighbor->mac == "02:aa:bb:01:02:03");
    check(!parse_linux_neighbor("192.168.1.3 0x1 0x0 02:aa:bb:01:02:03 * eth0", "eth0", *scope));
    check(!parse_linux_neighbor("192.168.2.3 0x1 0x2 02:aa:bb:01:02:03 * eth0", "eth0", *scope));
    check(!parse_linux_neighbor("192.168.1.3 0x1 0x2 02:aa:bb:01:02:03 * eth1", "eth0", *scope));
    check(!parse_linux_neighbor("192.168.1.3 0x1 0x2 01:aa:bb:01:02:03 * eth0", "eth0", *scope));
    check(!parse_linux_neighbor("192.168.1.3 0x1 0x2 00:00:00:00:00:00 * eth0", "eth0", *scope));
    check(normalize_mac("00:11:22:AB:cd:EF") == "00:11:22:ab:cd:ef");
    check(!normalize_mac("00:11:22:ab:cd:+1"));
    check(!manufacturer_prefix("02:11:22:ab:cd:ef"));
    Manufacturers manufacturers;
    std::istringstream registry("OUI registry fixture\n00-11-22   (hex)   Example Registrant\n"
                                "001122 (base 16) Example Registrant\n02-11-22 (hex) Ignored local prefix\n");
    check(manufacturers.load(registry));
    check(manufacturers.size() == 1);
    check(manufacturers.lookup("00:11:22:aa:bb:cc") == "Example Registrant");
    check(manufacturers.lookup("02:11:22:aa:bb:cc").empty());
    check(manufacturers.lookup("00:11:23:aa:bb:cc").empty());
    std::istringstream conflict("00-11-22 (hex) First\n00-11-22 (hex) Second\n00-11-23 (hex) Other Registrant");
    check(manufacturers.load(conflict));
    check(manufacturers.lookup("00:11:22:aa:bb:cc").empty());
    check(manufacturers.lookup("00:11:23:aa:bb:cc") == "Other Registrant");
    std::istringstream oversized(std::string(2049, 'x') + "\n");
    check(!manufacturers.load(oversized));
    check(manufacturers.lookup("00:11:23:aa:bb:cc") == "Other Registrant");
    check(port_hint(3389) == "Remote desktop" && port_hint(65535).empty());
    using Mark = RefreshMark;
    check(refresh_mark(false, false, false, true, false, true) == Mark::normal);
    check(refresh_mark(true, false, false, true, false, true) == Mark::added);
    check(refresh_mark(true, false, false, false, true, false) == Mark::added);
    check(refresh_mark(true, true, false, false, false, false) == Mark::missing);
    check(refresh_mark(true, true, false, false, true, true) == Mark::missing);
    check(refresh_mark(true, true, false, false, true, false) == Mark::normal);
    check(refresh_mark(true, true, false, true, false, true) == Mark::normal);
    check(refresh_mark(true, true, true, false, false, false) == Mark::normal);
    const std::string header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n";
    const auto route = [&](const std::string& rows) {
        std::istringstream input(header + rows);
        return linux_default_gateway(input, "eth0", *scope);
    };
    const std::string valid = "eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n";
    check(route(valid) == parse_ipv4("192.168.1.1"));
    check(route(valid + "eth0 00000000 0201A8C0 0003 0 0 200 00000000 0 0 0\n") == parse_ipv4("192.168.1.1"));
    check(route(valid + "eth0 00000000 0201A8C0 0003 0 0 10 00000000 0 0 0\n") == parse_ipv4("192.168.1.2"));
    check(!route(valid + "eth0 00000000 0201A8C0 0003 0 0 100 00000000 0 0 0\n"));
    check(route(valid + valid) == parse_ipv4("192.168.1.1"));
    check(!route("eth1 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n"));
    check(!route("eth0 00000000 0102A8C0 0003 0 0 100 00000000 0 0 0\n"));
    check(!route("eth0 00000000 0001A8C0 0003 0 0 100 00000000 0 0 0\n"));
    check(!route("eth0 00000000 FF01A8C0 0003 0 0 100 00000000 0 0 0\n"));
    check(!route("eth0 00000000 0C01A8C0 0003 0 0 100 00000000 0 0 0\n"));
    check(!route("eth0 00000000 0101A8C0 0203 0 0 100 00000000 0 0 0\n"));
    check(!route("eth0 00000000 0101A8C0 0001 0 0 100 00000000 0 0 0\n"));
    check(!route("eth0 00000000 0101A8C0 0003 0 0 -1 00000000 0 0 0\n"));
    check(!route(valid + std::string(513, 'x')));
    using Kind = DeviceKind;
    // Give pair constructors the exact map key type (MSVC /W4 /WX).
    check(device_kind(true, false, "printer", {}) == Kind::local);
    check(device_kind(false, true, "printer", {}) == Kind::gateway);
    check(device_kind(false, false, "", {{std::uint16_t{631}, Outcome::open}}) == Kind::printer);
    check(device_kind(false, false, "", {{std::uint16_t{631}, Outcome::refused}}) == Kind::unknown);
    check(device_kind(false, false, "", {{std::uint16_t{631}, Outcome::open}, {std::uint16_t{554}, Outcome::open}}) == Kind::unknown);
    check(device_kind(false, false, "Office-Printer.local", {{std::uint16_t{9100}, Outcome::open}}) == Kind::printer);
    check(device_kind(false, false, "laptop.local", {{std::uint16_t{631}, Outcome::open}}) == Kind::unknown);
    check(device_kind(false, false, "iphone12.local", {}) == Kind::mobile);
    check(device_kind(false, false, "raspberrypi.local", {}) == Kind::single_board);
    check(device_kind(false, false, "nas.local", {}) == Kind::storage);
    check(device_kind(false, false, "server.local", {}) == Kind::server);
    check(device_kind(false, false, "unknown.printer.local", {{std::uint16_t{80}, Outcome::open}, {std::uint16_t{22}, Outcome::open}}) == Kind::unknown);
    std::cout << "Scoped default gateway and conservative device role hints: PASS\n";
    std::cout << "Offline manufacturer and refresh classification: PASS\n";
    std::cout << "Scoped IPv4 plan and neighbor validation: PASS\n";
}
