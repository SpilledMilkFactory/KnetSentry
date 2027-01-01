<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# KnetSentry

**Local-first desktop network discovery and defensive monitoring for home and small-business LANs** — C++23 / Qt 6 Widgets, portable, no daemon and no endpoint agents.

[![Portable baseline CI](https://github.com/SpilledMilkFactory/KnetSentry/actions/workflows/portable.yml/badge.svg)](https://github.com/SpilledMilkFactory/KnetSentry/actions/workflows/portable.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-16a34a.svg)](LICENSE)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-00599C.svg)](CMakeLists.txt)
[![Qt 6.4+](https://img.shields.io/badge/Qt-6.4%2B-41cd52.svg)](CMakeLists.txt)
[![Status: active development](https://img.shields.io/badge/status-active%20development-orange.svg)](docs/PROJECT_STATUS.md)

KnetSentry runs as an ordinary user on your own machine. It discovers devices on a LAN you explicitly select, optionally captures and indexes traffic you separately approve, and turns those retained observations into explainable defensive findings, operator-triaged incidents and offline intelligence research. Nothing scans, captures, records or retains anything at launch — every acquisition and retention step requires your explicit approval, and all analysis works only on data already stored locally.

> **Status:** active development — **no published release artifacts yet**. Build from source below. Platform qualification (Debian 12, Raspberry Pi 3B+, Windows, macOS) is tracked honestly in [Project status](docs/PROJECT_STATUS.md); physical Pi and storage-overflow qualification remain outstanding.

## What it does

| Area | Capability |
| --- | --- |
| **Network map** | Bounded LAN discovery (11 common TCP ports), device cards with hostname/MAC/role hints, operator aliases, gateway-first layout, scoped IPv4 management. |
| **Passive capture** | Separately approved Ethernet IPv4/IPv6 capture with optional raw PCAP recording; dedicated TAP/mirror or inline-bridge input on Linux; VLAN and additional-subnet scopes. |
| **Traffic** | Completed-PCAP indexing into local SQLite with bounded search; default-off live flow and protocol-metadata views. |
| **Defensive findings** | Explainable saved-packet rules (port/peer diversity, legacy service ports, subnet crossing) plus session-local continuous alerts — review hints, never attack confirmation. |
| **Incidents** | Opt-in retained alert history with operator triage: case fields, matrix-gated lifecycle transitions, evidence associations with integrity snapshots and custody hold, timelines with analyst notes, response playbooks, approval-gated response actions, consent-gated report export. |
| **Events** | Bounded read-only unified event explorer and investigative timeline over already-retained stores, with OCSF 1.4.0-aligned evidence projections and separately approved export of eligible rows (Ctrl+4). |
| **Intelligence** | Offline CVE, CPE dictionary, Match Criteria and MITRE ATT&CK catalogs with explicit import/fetch and conservative applicability research. |
| **Reports** | Stored-data operational security metrics with per-source limitation labels and consent-gated JSON + Markdown export. |

## Build from source

Requires CMake 3.25+, a C++23 compiler (GCC 12+ for the used language subset), Ninja, Qt 6.4+ (Core, Network, Widgets), SQLite 3 and libpcap development files.

```bash
# Debian 12 / Raspberry Pi OS Bookworm (64-bit) / Ubuntu
sudo apt install g++ cmake ninja-build qt6-base-dev qt6-qpa-plugins libpcap-dev libsqlite3-dev

git clone https://github.com/SpilledMilkFactory/KnetSentry.git
cd KnetSentry
cmake --preset release
cmake --build --preset release --parallel 2
ctest --preset release        # 30 tests; sanitize preset also available
./build/reboot-release/knetsentry
```

A discovery-only build (`-DKNETSENTRY_CAPTURE=OFF`) and a Qt/pcap-free core build are also available. Windows and macOS builds require their native Qt/libpcap (Npcap) setup; see the [user guide](docs/USER_GUIDE.md) and [project status](docs/PROJECT_STATUS.md) for qualification state per platform.

## First run

1. Launch as your normal user — never root. All state lives in `KnetSentry-data/` alongside the executable (portable; no home-directory fallback).
2. In **Network**, select your actual private LAN and click **Discover LAN**. Approve only networks you are authorized to assess.
3. Capture, recording, indexing, alert-history retention and protocol metadata are each **separately approved** and off by default.
4. Nine tabs: Dashboard · Network · Traffic · Events · Alerts · Intelligence · Playbooks · Reports · Settings (Ctrl+1–9). The [user guide](docs/USER_GUIDE.md) covers every workflow, limitation and accessibility feature in detail.

## Documentation

| Resource | Contents |
| --- | --- |
| [Documentation index](docs/README.md) | All docs at a glance |
| [User guide](docs/USER_GUIDE.md) | Complete usage, limitations, accessibility, keyboard navigation and troubleshooting |
| [Project status](docs/PROJECT_STATUS.md) | Engineering history, acceptance evidence and honest qualification state |
| [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Security](SECURITY.md) | Design, trust boundaries, verification matrix and vulnerability reporting |
| [Portable policy](docs/PORTABLE_POLICY.md) · [Product vision](PRODUCT_VISION.md) · [Contributing](CONTRIBUTING.md) | Configuration schema, project direction and workflow |
| Feature docs | [Event explorer](docs/EVENT_EXPLORER.md) · [Investigative timeline](docs/INVESTIGATIVE_TIMELINE.md) · [Event normalization](docs/EVENT_NORMALIZATION.md) · [SOC dashboard](docs/SOC_DASHBOARD.md) · [Communication graph](docs/COMMUNICATION_GRAPH.md) · [Operational audit](docs/OPERATIONAL_AUDIT.md) · [Local log imports](docs/LOCAL_LOG_IMPORT.md) · [Notifications](docs/NOTIFICATIONS.md) · [Workspace](docs/WORKSPACE.md) · [Rule policy](docs/RULE_POLICY.md) · [Asset history](docs/ASSET_HISTORY.md) · [Offline demonstration](docs/OFFLINE_DEMONSTRATION.md) |
| [Project wiki](https://github.com/SpilledMilkFactory/KnetSentry/wiki) | Running engineering history, roadmap and progress tracking |

## Security and privacy

Local-first by design: no telemetry, no cloud inference, no automatic uploads. Public intelligence requests (NVD, MITRE ATT&CK) are explicit user actions and never include LAN data. Captured payloads can be sensitive — recording is opt-in, retention is separately consented, and exports are consent-gated, owner-only and all-or-nothing. See [SECURITY.md](SECURITY.md) and the [threat model](docs/THREAT_MODEL.md). This product uses data from the NVD API but is not endorsed or certified by the NVD; MITRE ATT&CK data is subject to MITRE's own license.

## License

Code is [MIT licensed](LICENSE); documentation is CC-BY-SA-4.0 and CMake source is BSD-2-Clause where marked (see `LICENSES/`). Qt is an external dependency; redistribution requires an applicable Qt license and deployment review.
