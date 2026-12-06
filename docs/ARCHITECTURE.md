<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Architecture and hardware

One desktop process. `discovery_core` validates numeric IPv4, private subnet bounds and Linux neighbor records. `discovery` uses Qt interface enumeration and asynchronous source-bound TCP connections. `window` owns the in-memory address inventory and a lightweight QGraphicsView map. No daemon, service, agents, privileged helpers, external database, mandatory QML or kernel module. No direct network requests on launch; the GUI requires explicit approval first. System proxy use is disabled for discovery sockets. The OS chooses the route; this is not a route-attested probe engine.

A scan targets usable addresses in a selected RFC1918 /22 through /30, excluding the local address. Six TCP ports are checked per target, with at most 24 active sockets, at most six new connections per 50 ms tick and a 450 ms deadline. Interface identity and prefix are checked during the scan. Repeat is optional and requires the same in-memory approval. Cached ARP hints are scoped to the selected interface, not claimed as current reachability. Nothing is persisted yet. The current map contains no inferred traffic edges.

The Pi 3B+ has a quad-core Cortex-A53 1.4 GHz ARM64 CPU, 1 GB RAM and Ethernet limited to approximately 300 Mbps over USB 2.0. It is the intended minimum device, not a measured performance certification. Use 64-bit Raspberry Pi OS Bookworm and the small desktop image; target under 150 MiB application resident memory during ordinary discovery, subject to measurement. Use Debian 12 Qt 6.4 and GCC 12 language subset compatibility. See [Pi hardware](https://www.raspberrypi.com/products/raspberry-pi-3-model-b-plus/) and [Debian Qt](https://packages.debian.org/bookworm/qt6-base-dev). Pi 4/5 provide headroom for larger workloads. Future packet capture must aggregate in memory, bound resource use and avoid writing every packet to SD storage. Portable binary packages require real ABI and distribution-license qualification; no portable binaries are provided yet.
