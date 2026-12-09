<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Product vision

A lightweight, understandable defensive network monitoring application for authorized home and small-business networks. The user approves a LAN, sees real devices, selects them for useful information, and sees real traffic and security findings as those capabilities are added. Network discovery and visualization are distinct from passive traffic visibility. An ordinary switched network does not expose all device-to-device traffic to a single workstation.

The primary hardware target is Raspberry Pi 3B+ (1 GiB RAM, ARM64); Pi 4/5 scale the workload. Develop on Ubuntu AMD64; build Linux portable distributions against Debian 12 on AMD64/AArch64, then qualify Windows and macOS on both architectures. Use a small modular desktop process, C++23, Qt 6 and CMake/Ninja. Prefer lightweight widgets and bounded asynchronous operations. Use libpcap-compatible capture for observed traffic; use a lightweight SQLite inventory and packet metadata index, with optional raw PCAP recording. No mandatory manager, enrolled agents, cloud service or complex evidence pipeline. Optional distributed operation is a future design decision, not a prerequisite.

Defensive LAN discovery is in scope. Exploit execution, credential attacks, Metasploit integration and offensive payloads are not. The network map is inspired by graphical device visualization, not exploitation workflows.

## Self-contained inline monitoring appliance (maintainer-directed target)

The primary Linux/Pi deployment is a planned transparent Layer 2 bridge on the LAN side of the existing gateway. It requires two wired interfaces (the Pi 3B+ onboard Ethernet plus a USB Ethernet adapter), not a separate TAP appliance or managed-switch mirror. The existing gateway remains the router, DHCP/DNS server or forwarder, and NAT boundary. No endpoint agent, per-device DNS change, ARP spoofing, TLS interception or network redirection. The kernel forwards frames; KnetSentry remains a bounded passive observer with separate capture authorization. Ordinary host and dedicated external receiver modes remain supported alternatives, not mandatory purchases.

A one-port switched host cannot observe all third-party unicast traffic. Inline placement only covers traffic traversing the bridge; direct gateway Wi-Fi/internal switch clients or east-west traffic outside that path can bypass observation. An inline Pi is an availability dependency: closing the GUI should not stop kernel forwarding, but loss of Pi power or hardware can interrupt the link. Pi 3B+ Ethernet shares USB 2.0 and is specified up to 300 Mbps; no forwarding or lossless monitoring performance is asserted. References: https://docs.kernel.org/networking/bridge.html and https://www.raspberrypi.com/documentation/computers/sbcs.html.

Next after provenance: explicitly approved Linux inline bridge topology qualification (read-only discovery of bridge membership, distinct forwarding/capture identities, bidirectional visibility without duplicate frames, isolated test topology and rollback/continuity plan). Follow with IPv6, VLAN/multi-subnet scope, dedicated worker/queues/backpressure, stateful flows, passive DNS/protocol metadata, expanded detection and correlation, persistent incident history, vulnerability correlation and target-hardware qualification. No automatic bridge provisioning, route changes or NET_ADMIN privilege in the provenance increment. Full inline appliance integration is planned, not delivered by this patch.
