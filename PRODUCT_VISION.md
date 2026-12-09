<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Product vision

A lightweight, understandable defensive network monitoring application for authorized home and small-business networks. The user approves a LAN, sees real devices, selects them for useful information, and sees real traffic and security findings as those capabilities are added. Network discovery and visualization are distinct from passive traffic visibility. An ordinary switched network does not expose all device-to-device traffic to a single workstation.

The primary hardware target is Raspberry Pi 3B+ (1 GiB RAM, ARM64); Pi 4/5 scale the workload. Develop on Ubuntu AMD64; build Linux portable distributions against Debian 12 on AMD64/AArch64, then qualify Windows and macOS on both architectures. Use a small modular desktop process, C++23, Qt 6 and CMake/Ninja. Prefer lightweight widgets and bounded asynchronous operations. Use libpcap-compatible capture for observed traffic; use a lightweight SQLite inventory and packet metadata index, with optional raw PCAP recording. No mandatory manager, enrolled agents, cloud service or complex evidence pipeline. Optional distributed operation is a future design decision, not a prerequisite.

Defensive LAN discovery is in scope. Exploit execution, credential attacks, Metasploit integration and offensive payloads are not. The network map is inspired by graphical device visualization, not exploitation workflows.

The continuous-monitoring target is authorized, passive LAN-side gateway visibility using a TAP or mirror feed, without endpoint DNS changes, locally installed endpoint agents, manager services, traffic redirection or gateway replacement. Separate management/discovery and dedicated capture inputs where the topology allows. Scope, evidence coverage, loss and limits must be explicit; whole-LAN visibility depends on the actual monitoring point, not promiscuous mode. The initial Linux dedicated-input increment remains single-subnet untagged IPv4; broaden coverage and qualify sustained performance before production claims.
