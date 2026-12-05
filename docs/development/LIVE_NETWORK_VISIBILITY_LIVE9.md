<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# LIVE9 — Expanded network visibility and capture accounting

**Status: accepted (PR #294).** Earlier candidate/failure records below are historical. Accepted baseline LIVE8 PR #293, full storage checkpoint 291 PASS and no failures/skips/blocks; maintainer confirms hosted checks, manual GUI review and merge. The [agreed roadmap](LAN_THREAT_ROADMAP.md) remains authoritative. No new increments or deferrals.

## Implemented work

The existing LAN-only IPv4 helper emits bounded `KSNET/1 C EXAMINED ACCEPTED UNSUPPORTED REJECTED KERNEL_PACKETS KERNEL_DROPS` turn rows. Each count is canonical unsigned decimal; examined is at most 256 and equals accepted + unsupported + rejected. The old packet rows are unchanged. Kernel statistics are reset-on-read `PACKET_STATISTICS` counters for the filtered socket, including drops; they are not an interface-wide denominator. Queue residence can span turns; kernel counts and examined counts need not match per turn. A scoped unknown IPv4 protocol is reduced by the locked kernel filter to the single version/IHL byte. No unsupported payload or transport bytes are transferred. Packets excluded by the kernel before socket accounting (including unsupported EtherTypes, unrelated prefixes, fragments and IP options) are not measured. Invalid broker framing remains fail-closed. The legacy LIVE2 filter and receive-only seccomp policy are unchanged; the LAN helper is permitted only the exact statistics option on the designated packet socket, not arbitrary getsockopt, transmission, socket creation or filter mutation.

The manager accepts only complete validated turns; session counters accumulate with checked arithmetic. The same-UID/GID, persistent-audit-gated `KSIPC/1 NETWORK REQUEST_ID` query returns `KSIPC/1 NETWORK REQUEST_ID STATE TURNS EXAMINED ACCEPTED UNSUPPORTED REJECTED KERNEL_PACKETS KERNEL_DROPS RAW_CONFIRMED INDEX_CONFIRMED` with a newline. Request IDs are 16 canonical lowercase hex characters as in existing IPC. State is STARTING, ACTIVE or WITHDRAWN for a configured session. Counters count confirmed durable operations; an uncertain append or pending projection is not represented as a confirmed successful operation. Accepted minus confirmed indexed is not necessarily packet loss (includes work pending, raw committed, and withdrawal). Counters are volatile session measurements, not durable lifetime totals; there is no automatic rearm, no unaudited remote or desktop egress. No coverage percentage is computed. The IPC is available only when the manager has registered the network session.

Addressless observation is explicit: `--lan-scope mirror:IFACE:INDEX:IPV4_ANCHOR:MASK` with decimal private prefix anchor (not an assigned address). The helper uses `--approved-lan-mirror-session`; the interface must be current Ethernet, up and running, not loopback/point-to-point, and have no IPv4 or IPv6 address. The ordinary addressed binding remains unchanged. Both manager and helper verify the interface prior to activation and the existing topology epoch withdraws on changes, including address acquisition. No mirror configuration, routing changes or transmission. New `KSNE/2` envelopes identify addressless observation provenance; `KSNE/1` records remain canonical and readable. Both use the existing global evidence identity, raw/index projection, retention and search. Desktop event details label the explicit addressless interface; actual mirror coverage is not asserted. Older binaries are not downgrade readers for these new envelopes. Matching LAN helper and manager revisions must be provisioned together.

## Coordinated passive sensors and typed protocols

A comma-separated list of up to four distinct explicitly approved interface scopes is supported. All helpers establish protocol-zero sockets and immutable filters, complete socket-local membership setup and drop capabilities before a bounded startup barrier. Independent epochs are established after the membership changes. Each sensor receives its own manager-owned session identity; one failed session withdraws the group. Counters are aggregate, not per-interface coverage denominators. A single interface must not occur twice. No automatic gateway, mirror or network configuration is performed.

ARP metadata is restricted to Ethernet/IPv4 request/reply headers, 28 bytes at most, with approved sender/target prefix validation and independent consumer checks. `KSNET/1 A` is persisted in `KSNE/3` (addressed) or `KSNE/4` (addressless). MAC/IP observations are unauthenticated, not device enrollment. Explicit dual-stack passive authorization appends `+CANONICAL_IPV6_PREFIX` to an IPv4 interface scope. Addressed interfaces must have the matching IPv6 prefix; addressless interfaces remain addressless. The IPv6 kernel filter admits scoped basic unicast TCP, UDP and ICMPv6 headers, with at most 44 bytes and no transport payload. Unsupported scoped next headers reduce to a single version byte; extension-header traversal, fragmentation reconstruction and jumbograms are not supported. Scoped neighbor solicitation/advertisement metadata is handled separately below. `KSNET/1 V` is independently validated against the approved prefix; `KSNE/6` and `KSNE/7` retain IPv6 prefix and addressed/addressless provenance. All typed rows share existing receipt, raw/index, retention, rollover and historical-query authority. The bounded historical event response limit is 16384 bytes to support eight metadata-rich rows. Older binaries are not supported readers of the new envelopes.

## Separately authorized one-shot IPv4 TCP discovery

`--lan-discovery IFACE:INDEX:IPV4_NUMERIC:MASK@PORT[,PORT-RANGE...]` authorizes a bounded one-shot plan for usable private on-link targets other than the source address. Up to 32 sorted, disjoint ranges are accepted. One nonblocking ordinary-UID TCP connection is outstanding at a time, at least 100 ms between attempts, 400 ms deadline, with no application data. Each attempt checks the current binding and direct effective/FIB route, binds to the approved interface and source, sets no-route and hop limit one, and withdraws on topology changes. The separately authorized discovery link policy permits an explicit Linux bridge but does not relax the existing authenticated agent route/link policy. No privileges are granted to discovery; no external targets, exploit execution, Metasploit, payload delivery, credential attacks or automatic rearm. Positive open/refused outcomes become typed `KSNET/1 D` / `KSNE/5` evidence, never an authenticated identity. Bounded server-first greeting signatures and host-level accounting extend this path below. Passive input cannot produce discovery records. An audited local `KSIPC/1 DISCOVERY REQUEST_ID` reply exposes state and planned, attempted, open, refused, unknown, denied, and durably confirmed counts; unknown and denied outcomes are volatile session accounting. Desktop startup accepts explicit launch authorization; the graphical topology work remains LIVE10. Discovery is not automatically enabled.

## Completion candidate and qualification boundaries

The earlier IPC correction passed the maintainer's routine target acceptance at 16:55:10Z on 2026-12-05: 284 PASS, zero failures/skips/blocks, 11 intentionally deferred storage checkpoint gates, 682 distinct CTest/preset executions and maximum one per preset. Actual addressed, addressless and coordinated group capture, IPv4 discovery, typed IPC, installed manager equality and systemd confinement passed. That was an intermediate revision, not qualification of the changes below.

### VLAN and neighbor-discovery observation

Single IEEE 802.1Q/802.1ad tags are validated in the locked cooked packet filter (inline header) and through bounded `PACKET_AUXDATA` on the designated receive descriptor (kernel-stripped tags). TPID and TCI are preserved, including priority, DEI and VID zero; VID 4095 and stacked inline/accelerated tags are refused. The existing approved IP scope is applied to the inner packet before transferring its bounded header. No tag creates or widens authorization. `KSNET/2 P/A/V/N` adds TPID and TCI to the corresponding canonical record. Untagged records remain readable. VLAN offload and actual mirror access depend on the interface, driver and network arrangement; no claim of all VLANs or QinQ visibility. `recvmsg` is restricted to the LAN helper's designated descriptor; the legacy host-only helper does not gain this syscall.

Scoped IPv6 neighbor solicitations and advertisements (`KSNET/1 N`) are separately filtered: IPv6 next-header 58, hop limit 255, ICMPv6 type 135/136 and code zero, declared length and approved target prefix. Only the fixed 64-byte IPv6/NDP header enters user space (68 with inline VLAN); no neighbor options or application bytes retained. Consumer checks source/destination/target relationships, including solicited-node multicast, duplicate-address detection and all-nodes advertisements. Observations are unauthenticated; the profile does not validate a complete ICMP checksum including discarded options and cannot establish address ownership. Other multicast, extension chains, fragments and unsupported EtherTypes are not comprehensively collected. Kernel-filtered traffic cannot be represented as measured loss. VLAN and NDP metadata use the existing evidence authority and typed historical search.

### IPv6 discovery, service and host coverage

Use `--lan-discovery 'IFACE:INDEX:IPV4_NUMERIC:MASK+IPV6_PREFIX@PORTS@SOURCE6;TARGET6[,TARGET6...]'` with canonical numeric addresses and exact assigned source. `SOURCE6;auto` selects a bounded recent historical snapshot (up to 32 records within 24 hours, up to 128 candidates including scoped NDP targets), refuses an empty candidate set and revalidates every target. The addressed IPv4 binding is still required by the existing interface authority. This is not exhaustive IPv6 address enumeration or automatic approval. IPv4 enumerates the selected usable prefix up to 4096 targets; IPv6 up to 128; at most 32 disjoint sorted port ranges, 262144 planned port checks, one outstanding connection, 100 ms spacing, 400 ms connect deadline, 250 ms bounded server-first greeting and one-hour job deadline. Larger plans may stop with unfinished work. Both routes and exact assigned source are checked, with bound interface, no-route and one-hop transport. Stop, revocation and failed storage withdraw the job; no automatic rearm.

`KSNET/1 E` / `KSNE/8` records IPv6 TCP outcomes. `KSNET/2 D/E` adds a bounded unverified signature enum for explicit SSH, RFB, SMTP, FTP, POP3 or IMAP server greetings. No application request is transmitted and at most 256 unsolicited bytes are examined in memory; no greeting bytes are stored. Unknown, encrypted, client-first and ambiguous services remain unknown. No product/version or CVE claim is inferred from a port number. TCP connect/refusal is not complete UDP/service enumeration. For targets without a positive TCP result, an exact interface/target kernel neighbor query may produce an unauthenticated reachable-neighbor observation (`KSNET/1 H/I`, `KSNE/5` or `KSNE/8`) with a bounded MAC value. Only current reachable unicast entries are accepted, never stale, failed or proxy entries. This is kernel cache evidence, not proof of a particular probe response or device identity. Neighbor observation cannot widen target authorization.

An audited `KSIPC/1 DISCOVERY_HOSTS REQUEST_ID` reply reports state followed by planned targets, finalized responsive, nonresponsive, unreachable, untested, greeting signatures, and remaining unstarted port checks. Counts are session-local, unfinished targets remain untested, and nonresponse does not prove absence. The existing port accounting reply is unchanged. Responsive means positive TCP or retained reachable-neighbor evidence, not authentication. Desktop event details render the new typed observations; operator inventory, topology, freshness and integrated coverage visualization remain the existing LIVE10 scope. Discovery is not automatically enabled. No exploitation framework, external scanning or credentials are introduced.

### Qualification

The new focused kernel filter and confinement tests, typed decoding, mixed durable evidence/retention/restart and historical IPC regressions pass under ordinary-user credentials in development. The expanded actual group fixture tests both TPIDs, unrelated tagged refusal, NDP and 1024 scoped unsupported frames in bounded bursts while checking no new durable records and continued withdrawal/restart. The IPv6 fixture uses a separate namespace, a real synthetic greeting, a refused port, a filtered reachable neighbor and an unanswered candidate, with host and port accounting and durable restart. These privileged fixtures are mandatory but not executable in the development sandbox. No line-rate, lossless, all-device, physical mirror or full target build qualification is claimed. Preserve seven presets, one CTest execution per named test/preset and optional costly storage checkpoint gates. Complete target qualification and hosted review before merge. Physical MAN-LAN-003 remains outstanding; no mandatory automated qualification is deferred.

### Target integration correction — historical IPC transport

The maintainer reported a successful Release build and focused packet, topology,
storage and payload-codec regressions, but both the actual coordinated sensor and
IPv4 discovery fixtures timed out retrieving historical evidence. The discovery
fixture had already passed its completion accounting assertion. The common IPC
sender still treated the 4608-byte agent roster response bound as its absolute
ceiling, so it refused even small event replies once the event operation limit
was raised to 16384 bytes. The native client also retained the old roster-sized
receive buffer. The correction derives a common absolute ceiling from the
registered response limits, retains all per-operation bounds and sizes the
client for the common ceiling plus framing and one trailing-byte sentinel.
Existing peer authorization, audit, deadlines, eight-row pagination and wire
validation are unchanged.

The existing M6.8 runtime regression now exercises a synthetic persistent typed
network volume through the production Unix IPC server and native client in a
test-only overlay-enabled owner (no production filesystem-policy change), with
pagination, stale-session refusal, audit and foreign-UID refusal when run as a
root harness dropping to an ordinary UID. This adds no CTest registration or
privileged storage workload. Fixture timeouts now report bounded IPC diagnostics.
The actual isolated network fixtures passed the subsequent intermediate target acceptance recorded above; the completion candidate still requires target qualification. In the corrective
development environment, strict GCC 14.2 compilation and direct native linkage
passed; the existing real SQLite-manager runtime and the new typed network
Unix-socket regression passed under ordinary-user credentials. Relinking the
previous sender reproduced the existing native-client runtime failure. The
normal CMake configuration was blocked by missing libsystemd development files;
no target Qt/KDE, full CTest matrix or namespace qualification is claimed.

### Target IPv6 discovery fixture setup correction

On 2026-12-05 the maintainer reported successful source checks, Release build,
focused packet/storage/IPC tests, actual coordinated VLAN/NDP acquisition and
IPv4 discovery/restart. The bounded actual capture workload reported 1024
packets, zero kernel drops and 1024 unsupported observations. The actual IPv6
fixture stopped before manager startup: its one-line nested nftables table
and chain declaration lacked a separator between closing braces. The corrected
fixture submits three newline-delimited create-table, create-chain and add-rule
commands in one checked nft transaction inside the disposable peer namespace,
using the existing M3 fixture command form. The same synthetic IPv6 destination
and TCP port set are filtered; NDP and other peer traffic remain unaffected by
that rule. A failed transaction still prevents LISTEN readiness. The source
verifier checks the exact rule literal and compiles the embedded peer code;
readiness failures now identify the expected marker and peer process status.
No production source, authorization, accounting, evidence or runtime assertions
are changed. The corrected actual IPv6 test and final storage checkpoint are
still required. The earlier target passes apply to the preceding revision;
the development sandbox lacks nft and network namespace creation permission.

## Accepted target checkpoint

Maintainer supplied the completed 2026-12-05 UTC storage-checkpoint log (17:49:17Z–18:38:05Z): 296 PASS, zero FAIL/SKIPPED/BLOCKED/DEFERRED_CHECKPOINT, 682 distinct CTest/preset executions, maximum one per test/preset. Actual addressed/addressless/coordinated capture, VLAN/NDP, bounded burst, IPv4 and IPv6 discovery/restart, installed manager equality and live systemd confinement passed. Maintainer confirms GUI review, nine hosted checks and PR #294 merge. Physical MAN-LAN-003 remains outstanding. Continue to LIVE10 without introducing new roadmap subdivisions.
