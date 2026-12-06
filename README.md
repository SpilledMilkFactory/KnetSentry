<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# KnetSentry

**Local Network Security Intelligence**

[![Ubuntu 26.04 CI](https://github.com/SpilledMilkFactory/KnetSentry/actions/workflows/ubuntu-26-04.yml/badge.svg?branch=main)](https://github.com/SpilledMilkFactory/KnetSentry/actions/workflows/ubuntu-26-04.yml)
[![License: MIT](https://img.shields.io/badge/code-MIT-blue.svg)](LICENSE)
[![Development status](https://img.shields.io/badge/status-pre--release-orange.svg)](docs/PROJECT_STATUS.md)

KnetSentry is an open-source, security-first, local-first SIEM platform in
development for explicitly authorized local networks. Its planned capabilities
include agentless network and gateway telemetry, optional endpoint agents,
searchable security events, deterministic detection, incident investigation,
and optional offline AI assistance.

> **Pre-release:** The accepted scoped implementation includes local observation,
> explicitly configured authenticated telemetry, local evidence storage and opt-in
> retention with finite sustained reuse qualification (UX20-F). Full production LAN
> deployment, incident handling, physical endurance and release qualification remain
> incomplete. Do not rely on this build for network protection.

The next [LIVE and THREAT roadmap](docs/development/LAN_THREAT_ROADMAP.md) prepares actual network evidence and versioned threat knowledge before M10/M11. [LIVE7](docs/development/LIVE_LAN_PACKET_METADATA_LIVE7.md) is accepted for isolated authorized packet metadata acquisition; production admission and indexing are accepted under [LIVE8](docs/development/LIVE_NETWORK_EVIDENCE_LIVE8.md). [LIVE9](docs/development/LIVE_NETWORK_VISIBILITY_LIVE9.md) is accepted (PR #294) for expanded capture and separately authorized bounded discovery. [LIVE10](docs/development/LIVE_DEVICE_INTELLIGENCE_LIVE10.md) adds a bounded network-intelligence view, retained-evidence catalog reconstruction, same-link candidate attribution and audited historical/live admission rates; the completion candidate adds manager-maintained retained-index inventory and resumable detailed historical traffic breakdowns; target qualification remains pending. Inventory coverage and traffic visibility are distinct.

## Design

- Agentless-first monitoring of approved LAN segments, including observable
  inbound and outbound traffic; external peers are not automatically enrolled or probed.
- Explicit authorization, default-deny policy, process isolation and independent
  operating-system enforcement.
- Local evidence and optional, separately authorized public intelligence access;
  no cloud or AI dependency for the core workflow.
- C++23 services and Qt 6 / Qt Quick / Kirigami desktop, with Qt-independent core logic.

## Build from source

Initial development target: **Ubuntu 26.04 LTS (AMD64)**, with GNOME or KDE
Plasma. Install the dependencies in the [contributor quickstart](docs/development/CONTRIBUTOR_QUICKSTART.md), then run:

```bash
cmake --preset linux-release
cmake --build --preset linux-release --parallel
ctest --preset linux-release --output-on-failure
./build/presets/linux-release/apps/desktop/knetsentry
```

The ordinary desktop launch starts its own unprivileged development manager.
The accepted LIVE1 increment offers explicit session authorization for a limited local
IPv4 kernel observation view. Closing the desktop stops local sampling and
its owned manager. Full SIEM detection and remote LAN coverage remain unavailable.
Do not run the desktop or manager as root. The optional [LIVE2 accepted increment](docs/development/LIVE_PACKET_ACQUISITION_LIVE2.md) adds separately authorized, administrator-provisioned passive IPv4 header sampling; it is disabled by default. The [LIVE3 accepted increment](docs/development/LIVE_EVIDENCE_ADMISSION_LIVE3.md) adds separately consented, bounded local aggregate evidence persistence; the [LIVE4 accepted increment](docs/development/LIVE_DETECTION_LIVE4.md) evaluates newly durable local evidence and publishes limited session-only review findings. [LIVE5 accepted increment](docs/development/LIVE_PRESENTATION_LIVE5.md) connects those local sources to the Dashboard, Wallboard and numeric cached-address relationships. [LIVE6A accepted increment](docs/development/LIVE_ENDPOINT_RECEIPT_LIVE6A.md) provides a reusable authenticated-receipt storage adapter. [LIVE6B.1 accepted increment](docs/development/LIVE_ENDPOINT_TCP_LIVE6B1.md) qualifies connected TCP ciphertext transport on loopback. The [LIVE6B.2 accepted outbound owner](docs/development/LIVE_ENDPOINT_OWNER_LIVE6B2.md) adds policy-bound connection ownership. The [LIVE6C accepted device ingress owner](docs/development/LIVE_DEVICE_INGRESS_LIVE6C.md) adds separately authorized bounded UDP socket ownership. [LIVE6D.1 accepted background evidence](docs/development/LIVE_BACKGROUND_EVIDENCE_LIVE6D1.md) moves local evidence storage off the desktop event thread during monitoring; [LIVE6D.2 accepted rotation](docs/development/LIVE_EVIDENCE_ROTATION_LIVE6D2.md) adds bounded nondeleting segments; [LIVE6D.3 accepted local review journal](docs/development/LIVE_REVIEW_JOURNAL_LIVE6D3.md) durably records local review transitions separately from manager alerts; [LIVE6D.4.1 manager indexing candidate](docs/development/LIVE_MANAGER_INDEX_LIVE6D4_1.md) adds explicit foreground pending index execution; later LIVE6D increments qualify explicitly authorized transport and stored detection within their documented scopes. Full production detection and deployment remain unqualified.

## Documentation

[**GitHub Wiki**](https://github.com/SpilledMilkFactory/KnetSentry/wiki) ·
[Documentation index](docs/README.md) · [Project status](docs/PROJECT_STATUS.md) ·
[Roadmap and release objectives](docs/development/RELEASE_OBJECTIVES.md)

Track development through [Issues](https://github.com/SpilledMilkFactory/KnetSentry/issues)
and [Milestones](https://github.com/SpilledMilkFactory/KnetSentry/milestones).
The repository documents are authoritative; the Wiki is a published copy.
KnetSentry is not an official KDE project.

## Contributing and security

[Contributing](CONTRIBUTING.md) · [Development contract](DEVELOPMENT_CONTRACT.md) ·
[Code of conduct](CODE_OF_CONDUCT.md) · [Governance](GOVERNANCE.md) ·
[Security policy](SECURITY.md)

Report vulnerabilities privately as described in the security policy. Never
publish private network evidence in public issues or pull requests.

## License

Application code and tooling: [MIT](LICENSE). Documentation: CC-BY-SA-4.0.
Project CMake files: BSD-2-Clause where declared. Per-file SPDX metadata and
[licensing policy](docs/development/LICENSING_POLICY.md) govern the applicable
terms; earlier license grants are retained. Third-party redistribution is
subject to separate review.

The [LIVE6D.4.2 manager ingress](docs/development/LIVE_MANAGER_INGRESS_LIVE6D4_2.md)
is explicitly opt-in and scoped to one enrolled peer; ordinary desktop and
installed service startup do not enable it.

The [LIVE6D.4.3 agent delivery](docs/development/LIVE_AGENT_DELIVERY_LIVE6D4_3.md)
is explicitly opt-in; positive physical LAN delivery remains unqualified.

The [LIVE6D.4.4 manager device](docs/development/LIVE_MANAGER_DEVICE_LIVE6D4_4.md)
adds separately authorized device-only UDP ingress and a private typed ledger;
no verified device identity or automatic desktop activation is implied.

The [LIVE6D.4.5 stored detection](docs/development/LIVE_MANAGER_DETECTION_LIVE6D4_5.md)
adds explicit continuous evaluation of existing classified authentication evidence
and durable alert publication; it does not interpret metadata-only records as attacks.

The [LIVE6D.6 unified operational integration](docs/development/LIVE_UNIFIED_OPERATION_LIVE6D6.md)
adds explicitly composed foreground execution, classified delivery profiles, typed device queries,
operational status and bounded audit rotation. The implemented scope is accepted; physical LAN and extended qualification remain required.

[UX6](docs/development/UI_REFINEMENT_UX6.md) refines the desktop shell with
responsive primary navigation, Settings-only reduced motion and global footer
manager controls (accepted).
[UX7](docs/development/UI_REFINEMENT_UX7.md) moves local observations to the footer,
consolidates manager status into the heartbeat tooltip and relocates Local LAN
to Settings (accepted).
[UX8](docs/development/UI_REFINEMENT_UX8.md) adds independent native-preferred directory
selection, truthful preview indicators, Settings separators and centered footer content (accepted).
[UX9](docs/development/UI_REFINEMENT_UX9.md) adds desktop-native chooser helpers, icon help and durable desired storage paths (accepted; operational integration remains outstanding).
[UX10](docs/development/UI_REFINEMENT_UX10.md) adds a restricted root-approved native split-store activation foundation (accepted within its delivered scope; installed-service integration remains outstanding).

[UX11](docs/development/UI_REFINEMENT_UX11.md) adds explicitly approved authenticated split-store receipt, pending projection processing and capacity supervision (accepted within implemented scope; sustainable retention was addressed later in UX20).
[UX12](docs/development/UI_REFINEMENT_UX12.md) adds approved split-store event queries through existing bounded manager IPC (accepted within scope). [UX13](docs/development/UI_REFINEMENT_UX13.md) connects saved locations to the administrator-approved desktop manager and permits verified existing-pair reopening across boots (accepted within scope). [UX14](docs/development/UI_REFINEMENT_UX14.md) replaces ordinary desktop approval and expiring previews with automatically saved personal read/write locations; retention and independent index search were addressed in UX20; full production composition remains unqualified.

[UX20](docs/development/UI_REFINEMENT_UX20.md) is accepted within the planned local
software scope, including independent raw/index retention, evidence protection,
crash-safe reclamation, and sustained capacity reuse on qualified local storage.
Retention is disabled by default. Network-backed storage is deferred; physical
endurance and indefinitely bounded authority metadata are not established.
