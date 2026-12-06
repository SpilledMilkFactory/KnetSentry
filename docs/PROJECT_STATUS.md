<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Project status

First portable desktop baseline, development only. Real private IPv4 interface enumeration, authorized bounded TCP discovery, Linux ARP cache hints, address map, selection, repeat and stop controls implemented. No fake operational content.

Portable C++ scope/plan/neighbor validation executed in a Debian 13 AMD64 sandbox with GCC 14.2, including ASan/UBSan. Qt development libraries were unavailable in that environment; the desktop, loopback regression, rendered GUI and physical LAN behavior are pending target verification. Debian 12 AMD64/AArch64 hosted jobs and Windows/macOS core jobs are configured, not yet executed. Pi 3B+ physical performance and all portable packaging remain unqualified.

Next priority after visible LAN discovery is verified: improve discovery breadth (names, IPv6 and portable neighbor data), then actual libpcap/Npcap-based passive capture and observed communications on the map. Add SQLite persistence, useful security findings and threat intelligence incrementally. No release or production monitoring claim.
