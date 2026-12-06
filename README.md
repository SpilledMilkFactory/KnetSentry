<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# KnetSentry

KnetSentry is a local-first desktop network discovery and defensive monitoring project for home and small-business LANs. The first portable baseline focuses on a real device map, without a required daemon or installed endpoint agents.

## Build and run

Dependencies: CMake 3.25+, a C++23 compiler (GCC 12+ for the currently used language subset), Ninja and Qt 6.4+ Core, Network and Widgets. On Debian 12, Raspberry Pi OS Bookworm (64-bit), or Ubuntu:

```bash
sudo apt install g++ cmake ninja-build qt6-base-dev qt6-qpa-plugins
cmake --preset release
cmake --build --preset release --parallel 2
ctest --preset release
./build/reboot-release/knetsentry
```

The desktop itself runs as an ordinary user. Select your actual private IPv4 LAN, click **Discover LAN**, and approve only a network you are authorized to assess. The map fills as TCP responses and, on Linux, completed local ARP cache entries are observed. Select nodes or list entries for details; drag nodes, pan the background, zoom with the wheel and use Fit map. Stop revokes the in-memory approval; selecting another interface or exiting also stops discovery.

## Current scope

The baseline enumerates live interfaces, runs bounded asynchronous TCP checks on six common ports, and shows discovered IPv4 addresses and observed port states. Cached ARP entries may be stale. A response is not authenticated device identity. Unanswered hosts are unknown. The map does not invent traffic links or device types. No network data is saved to disk or uploaded by this baseline. No traffic capture, persistent inventory, IPv6 discovery, threat intelligence or detection is yet implemented.

## Targets

Linux AMD64 (Debian 12 ABI target, Ubuntu development), Linux AArch64 (Raspberry Pi 3B+ minimum hardware target, Pi 4/5 for increased capacity), Windows AMD64/ARM64 and macOS Intel/Apple Silicon. Target status and actual qualification are in [Project status](docs/PROJECT_STATUS.md). No portable release artifacts are published yet.

See [documentation](docs/README.md), [product vision](PRODUCT_VISION.md), [contributing](CONTRIBUTING.md), and [security reporting](SECURITY.md). Code is MIT licensed; documentation is CC-BY-SA-4.0 and CMake source is BSD-2-Clause where marked. Qt is an external dependency; redistribution will require an applicable Qt license and deployment review.
