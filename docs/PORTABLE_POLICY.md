<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Portable architecture and policy contract (RECLAIM-01)

This is the current normative operating-mode and configuration contract. Historical candidate notes in the project status, architecture and Wiki are chronological evidence, not alternative operating requirements. The accepted baseline is PR #335 (`d426824`); the RECLAIM phase restores compatible M0–M9 functionality before public M10–M14. The historic M2.2 [issue #19](https://github.com/SpilledMilkFactory/KnetSentry/issues/19) and [PR #164](https://github.com/SpilledMilkFactory/KnetSentry/pull/164) established versioned, bounded, fail-closed manager configuration. We recover that objective in the existing portable INI rather than restore daemon configuration or import its POSIX-only implementation. No new daemon, protocol, privilege or dependency is needed. See [threat model and verification matrix](THREAT_MODEL.md).

## Architecture and capabilities

One C++23/Qt 6 Widgets desktop process, with internal acquisition and bounded research workers, SQLite local stores, optional libpcap-compatible capture. A local trust boundary is **not** a separate process isolation boundary: compromising the GUI process can expose its capture access and writable evidence. Run as an ordinary user; never launch the entire GUI under sudo. Linux development capture uses the documented administrator-installed root-owned fixed executable with `cap_net_raw=ep`. No automatic capability changes or network administration. Native desktop packages are not certified by core CI.

| Capability | Linux AMD64/AArch64 | Windows AMD64/ARM64 | macOS Intel/ARM64 |
|---|---|---|---|
| Core algorithms and deterministic regressions | Desktop CI and core option | Hosted portable-core jobs | Hosted portable-core jobs |
| Qt Widgets desktop | Debian 12 AMD64/AArch64 CI; Ubuntu workstation acceptance | Target, native build/runtime unqualified | Target, native build/runtime unqualified |
| Ordinary-host capture | Optional libpcap; explicit input and scope, normal OS permissions | Candidate using separately installed compatible Npcap SDK/runtime; native qualification pending | Candidate using compatible libpcap/BPF device access; native qualification pending |
| Dedicated external mirror receiver selection | Linux-only read-only enumeration, ingress-only support required | Not implemented | Not implemented |
| Existing transparent inline bridge observation | Linux-only, validated two-port bridge; selected gateway-facing member | Not implemented | Not implemented |
| Remote ARP and default-route hints | Bounded Linux read-only sources | Unknown where provider absent | Unknown where provider absent |
| Portable storage | Executable-adjacent root; local mounted volumes | Same design, native filesystem/ACL qualification pending | Adjacent to .app bundle; native filesystem/ACL qualification pending |
| Discovery-only build | `KNETSENTRY_CAPTURE=OFF` | Native qualification pending | Native qualification pending |

Target Raspberry Pi 3B+ (ARM64, 1 GiB) remains Linux deployment baseline. Existing OS bridge forwards independently of the application. Administrator provisions two physical Ethernet interfaces (onboard plus USB adapter), bridge and management address; KnetSentry only inspects topology and observes one approved member. No hardware TAP is mandatory; ordinary-host and external receiver alternatives remain valid. GUI stop is not appliance power-failure recovery. Actual gateway-path coverage, throughput, native package/driver permissions and resource feasibility are deferred to consolidated SUSTAIN physical qualification. Ordinary host visibility, Wi-Fi clients bypassing a bridge, off-path east-west traffic, encrypted content and capture loss limit observation. No route, firewall, DNS, bridge or NIC changes are performed by KnetSentry.

## Configuration schema v1

`KnetSentry-data/settings.ini` remains executable-relative (bundle-adjacent on macOS). No native registry, home or temporary fallback. Startup DPI read and desktop startup share validation in `src/portable_config.hpp`; `Storage` does not construct its QSettings object before the file/path preflight. The existing typed Storage fields and catalog schedule controls consume validated values. The native INI codec is Qt's, not a new portable parser or an authenticated policy file. Limit the regular, readable/writable settings file to 2 MiB. Reject redirected final paths and noncanonical existing parent directory paths. This is a best-effort filesystem check, not a race-proof sandbox or ACL audit. Keep the installation and backups private; close the application before editing or restoring settings. Use one application instance per writable portable data root.

Validation checks bounded actual INI bytes independently of Qt's filename-based parsed-data cache. On a new content digest it uses an owner-only, uniquely named `.settings-check-*.ini` scratch file in the same settings directory, reads it using Qt's INI codec, and removes it before accepting the verdict. Unchanged content reuses one SHA-256-keyed verdict per thread; the original file is reread and hashed on each check. No settings are written into a system temporary directory or alternate data root. An interrupted process can leave a private scratch file; with KnetSentry closed, remove such scratch files (not `settings.ini`). Snapshot creation/read/removal errors refuse validation. This does not authenticate settings or solve concurrent hostile file replacement.

| Field | Accepted representation / range | Default or handling |
|---|---|---|
| `schemaVersion` | integer 1 | Missing on a validated existing pre-v1 file: migrate; other versions refused |
| `id` | nonzero UUID, canonical hyphenated text without braces (case retained) | Generate only for first launch with no settings file; never repair a corrupt existing identity by generating another |
| `raw`, `indexed` | Qt variant lists of role-specific volume records; required for existing file | Explicit empty pools remain empty; built-in relative default or absolute path/root and nonempty device token; duplicate identical paths and duplicate relative markers refused |
| `record`, `fullPackets` | Boolean (Qt bool or exact INI `true`, `false`, `1`, `0`) | false; saved preference disclosed again at capture approval, not permission to start capture |
| `autoIndex` | Boolean | true; completed local recordings only, no capture start |
| `repeatDiscovery` | Boolean | true; only after in-session discovery approval |
| `discoveryMinutes` | 1–1440 | 2 |
| `rawDays`, `indexDays`, `pressureDays` | 0–3650 | 0; no age/pressure deletion by default |
| `reserve` | 16–65536 MiB | 128; legacy 0–15 retains prior effective floor of 16 when migrated |
| `cveSyncDays`, `cpeSyncDays` | 1–365 | 1 each |
| `cveSyncDaysEnabled`, `cpeSyncDaysEnabled` | Boolean | false each; preserve explicitly granted persistent schedule approval |
| `theme`, `uiScalePercent`, `colorblindMode` | Existing appearance preferences | Non-security presentation fallback: System/100% and existing colorblind conversion; invalid scale does not authorize operations |
| `deviceAliases/...` | Existing bounded plain-text alias rules | Preserve; invalid alias is ignored on read |
| Other keys | Retained by Qt INI migration | No new authorization derived from unknown keys |

Integer validation rejects malformed, fractional, negative and out-of-range security-sensitive values instead of coercing them to zero or clamping them to an active policy. Qt's empty-list encoding is accepted as an empty pool, not a request to reconstruct storage. Built-in locations can rebind on relocation only under the existing same-volume/role-directory checks; absent media remains absent. Absolute pool entries remain tied to stored device and root and canonical directory checks. A malformed file, missing existing identity/pools, oversized file or unsupported schema blocks normal startup with a plain-text diagnostic; no default configuration rewrite or alternate data directory. Initial creation and migration errors block normal operation. The valid legacy migration writes schemaVersion and the effective reserve floor only; UUID, pools, aliases, approved schedules and unknown extension keys remain. Existing databases are not migrated, reimported or reset. Qt's atomic sync remains enabled; no guarantee against power loss, malicious local replacement or concurrent external edits. Back up settings with data before upgrading. A missing file is treated as first launch; if recovering an existing installation restore its original INI rather than remove it and orphan its UUID-scoped stores.

Normal preferences may be changed through the existing GUI; there is no live config reload or new external policy API. Capture, discovery approval, selected interface/scope, live Traffic, decoded application metadata and transport history consent are session-owned, not imported from the INI. Raw recording preference persists but never starts monitoring. Scheduled public NVD consent is an existing explicit exception: an approved CVE/CPE schedule can resume on subsequent launches with a valid catalog checkpoint. Invalid settings never enable a schedule; scheduler rechecks configuration before due work. The application is not a continuous filesystem monitor and cannot revoke an already transmitted request. See the user guide for the safe offline recovery workflow.

## Scope and public egress review

| Path | Code reviewed and current control | Explicit limitation |
|---|---|---|
| Active discovery | `discovery_core`, `discovery`, `Window::approve/start_scan`: private IPv4 /22–/30 usable addresses, eleven fixed ports, bound source and interface rechecks; no application data on ordinary probes | OS selects routes; VPN/overlapping route and routing-race risk remains; no OS firewall attestation |
| Selected-device inspection | `service_dialog`, `identity_network`: separate approval, fixed bounded probes, direct sockets, verified TLS where used | No installed-version/identity guarantee; do not treat banners as authenticated |
| Optional hostname resolution | `Window::approve`, name stages, `identity_network`: explicit disclosure and optional disable, scoped direct/link-local name queries | System reverse DNS can leave LAN; disable name resolution if unacceptable |
| Passive capture | `Capture::start/poll`, `traffic_core`, `CaptureWorker`: explicit LAN/source/prefix, scoped BPF and independent parser, exact observed VLAN/IPv4/IPv6 validation, recheck topology and stop on change | Passive only; no injection, TLS interception, general reassembly or complete visibility promise |
| Local investigation | `packet_index`, `findings`, `observation_research`, `alert_history`, `applicability`: existing bounded read-only paths and separate storage consent | No address-equality identity, verified CVE exploit or automatic containment |
| NVD manual queries/sync | `cve_page`: explicit confirmation, public identifiers/keywords or dates/offsets, fixed HTTPS host, manual redirects/cookies, bounded downloads | Free-text keyword is operator-supplied; never enter LAN addresses, names or secrets. Qt/OS trust store, DNS and HTTP proxies apply to public URLs |
| NVD schedules | Separate explicit persisted approval for CVE/CPE; validated schema and checkpoint; visible revocation | Runs only while app open; failed revocation must be corrected before restart |
| MITRE ATT&CK | `attack_page`: explicit approved fixed upstream collection/version, manual redirects and bounded import | Source content remains untrusted; no private evidence sent |
| External URLs | Remediation context shows plain text; explicit operator may copy | No automatic URL activation or device changes; do not assume reference safe |

No process-wide network sandbox is claimed. The prior nftables policy is retired; deployments requiring stronger egress enforcement must independently provision and verify it without breaking capture or the explicitly authorized public intelligence paths.

## Resource and dependency policy

Existing implementation bounds, not new performance claims:

| Subsystem | Existing design bounds |
|---|---|
| Discovery | 24 active sockets; six admissions per 50 ms tick; 450 ms deadline; /22–/30 scope |
| Additional capture scopes | 16 |
| Recording handoff | 2,048 items and 4 MiB payload bytes; drop newest with counters |
| Raw recording | Approx. 8 MiB segments, periodic nonempty finalization; 96-byte snapshots or explicitly approved full frames up to 65,535 bytes |
| Live Traffic | 2,048 rows, 200-row view |
| Current flow tracker | 4,096 summaries, 60 s idle expiry, 200-row view |
| Application metadata | 1,024 observations, 200-row view, opt-in memory-only names |
| Continuous detection | 1,024 transport, 512 recurring, 256 DNS, 512 correlation groups; 256 retained alerts |
| Persistent transport history | 512 pending, 32/batch, 4,096 rows, 64 transitions/incident |
| Saved findings | 15 minutes, 20,000 rows, cooperative 2 s analysis, 128 displayed |
| Historical context | 8 indexed locations, 20 retained candidates, 30-day lookback; cooperative budgets |
| Configuration | 2 MiB input limit; no extra always-running worker |

Caps bound individual data structures, not total RSS or hard latency. Qt and SQLite allocations, parser memory, GUI-thread I/O, CPU, thermal limits, OS forwarding and storage latency require SUSTAIN testing. Keep the existing 150 MiB discovery-only RSS design target from architecture as unmeasured; do not interpret it as a full-workload limit or performance certification. Later event adapters must avoid duplicating raw packet storage; visualizations use bounded samples rather than per-packet redraw. New dependencies require explicit resource, security, ABI, license and distribution review. Existing C++23 subset builds against GCC 12+; CMake 3.25+, Ninja, Qt Core/Network/Widgets 6.4+, SQLite 3.38+, optional pcap. Core-only CI has no Qt/pcap requirement. Source code MIT (CMake BSD-2-Clause where marked), docs CC-BY-SA-4.0; external Qt/SQLite/libpcap/Npcap and platform packages require actual redistribution review in public M15. No third-party code or new license introduced here.

## Architectural retirement register

| Prior feature / historical issue | Decision |
|---|---|
| M1 #11 mandatory QML/Kirigami | Qt Widgets retained; optional future KDE integration only through public M16 |
| M2 #18, #20, #24 manager/IPC/systemd | Permanently superseded for current product; in-process state and explicit local controls |
| M2 #21–23/#171 service health and audit UI | Reclaim operational journal/notifications/dashboard in 03/08/09, not service control |
| M3 #30 automatic nftables enforcement | Retire; application scope plus separately administered network controls |
| M4 #34–41 agent transport, PKI, enrollment, heartbeat and cert lifecycle | Retire distributed stack; retain general TLS/identity skepticism |
| M5 #42–47 background endpoint telemetry, transport and automatic FIM | Retire endpoint service and automatic collection; adapt explicit exported logs in 05/06, integrity of local evidence in 03 |
| M6 old manager ingestion, store/IPC protocols | Superseded by existing acquisition/local stores; adapt event normalization and query in 02/07 |
| M8 manager-fed QML dashboard and notification RPC | Reclaim functionality in 08–12 via local Widgets views, not old runtime |
| M9 #80 endpoint process/socket attribution | Retire unsupported attribution; observed flow metadata is not process identity |
| Required separate TAP/mirror appliance | Retire mandatory purchase; external mirror is optional alongside self-contained Linux inline mode |

Historical Git and closed issues remain evidence. Reclaim only compatible capabilities in the fixed 01–12 sequence; public M10–M14 and packaging remain later. Deliberately retired implementation is not an open restoration requirement. Physical qualification remains deferred, not completed.


## RECLAIM-02 normalization policy

On-demand normalized projections allocate one bounded typed record at a time and do not add a second packet store or a per-packet processing hook. Existing source retention and consent control eligibility; exports are individually approved local copies with separate retention responsibility. See [the mapping contract](EVENT_NORMALIZATION.md). No new dependencies or privilege; Pi responsiveness remains part of SUSTAIN-05.


## RECLAIM-03 operational audit and evidence protection

See [Operational audit, evidence integrity and retention](OPERATIONAL_AUDIT.md) for the current bounded local journal, SHA-256 baselines and import receipts, explicit raw protection, conservative active-incident hold and limitations. Existing privacy/authorization and raw/indexed storage contracts remain. Journal failures are visible; raw automatic deletion is refused if protection state is unavailable. Indexed rows are not individually pinned. Native workstation qualification and SUSTAIN-01–08 remain pending as applicable.


## RECLAIM-04 — scoped asset history

See [Scoped asset observations and relationships](ASSET_HISTORY.md). Separate opt-in local bounded history records new acquisition-scoped discovery/DHCP claims and sampled IPv4/IPv6 communication relationships; no IP-only identity, no routed MAC inference, no retroactive backfill, no automatic product attribution. Exact event-time queries preserve ambiguity and expiry. Existing evidence schemas and approval boundaries remain. Native qualification pending; physical campaign unchanged.
