<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Security policy

KnetSentry is pre-release software, without a production support SLA. Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/SpilledMilkFactory/KnetSentry/security/advisories) if private reporting is available. If it is unavailable, request a confidential contact method without disclosing exploit details publicly. Never post live LAN data or credentials in issues or CI artifacts.

Run the desktop as a normal user, never as root. Only approve networks you own or have permission to assess. The baseline restricts discovery destinations to a selected private IPv4 interface subnet and binds each connection to its selected source address. The OS still controls routing; use an isolated or trusted LAN and avoid overlapping VPN routes. No authentication attempts or application payloads are sent to checked TCP services. Optional hostname lookup uses the system resolver and may transmit reverse DNS queries outside the LAN; disable it before approval for LAN-only discovery traffic. Manufacturer lookup is offline from an optional local file, not an external API. Do not run the GUI as root. The optional Linux development capture setup grants a raw-socket capability to a fixed root-owned executable, not a mutable checkout. That privilege applies to the entire process; this is not privilege isolation. See the user guide for setup, limitations and cleanup.

The map reads selected-interface Linux route information only as a local configuration hint after LAN approval. It does not change routes, expand scan scope or claim gateway reachability. Hostname/port role hints are not trusted device identities. No traffic relationships are fabricated.


Capture requires separate explicit user consent and rechecks the selected interface before each batch. The backend installs a scoped IPv4 BPF filter, uses bounded transient buffers, and independently validates Ethernet/IPv4 metadata. No injection API, application-payload processing or external upload is provided. Optional raw PCAP recording can retain sensitive payloads (96-byte snapshots by default, full frames opt-in), and local SQLite stores inventory/last capture totals. Both use ordinary writable user-selected folders and application-specific subdirectories. No storage-specific elevated privileges, manager or custody tracking. Prefer private trusted local media; mount identity checks and file rotation are not tamper-proof or a lossless forensic guarantee. Untrusted header metadata is not device identity. Capture can miss packets and cannot imply complete LAN visibility. No privilege installation is automated, and the discovery-only build works without pcap.
