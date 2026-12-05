<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# LIVE9 — Expanded network visibility and capture accounting

**Status: implementation in progress, not a qualification candidate for the entire milestone.** Accepted baseline LIVE8 PR #293, full storage checkpoint 291 PASS and no failures/skips/blocks; maintainer confirms hosted checks, manual GUI review and merge. The [agreed roadmap](LAN_THREAT_ROADMAP.md) remains authoritative. No new increments or deferrals.

## Implemented work

The existing LAN-only IPv4 helper emits bounded `KSNET/1 C EXAMINED ACCEPTED UNSUPPORTED REJECTED KERNEL_PACKETS KERNEL_DROPS` turn rows. Each count is canonical unsigned decimal; examined is at most 256 and equals accepted + unsupported + rejected. The old packet rows are unchanged. Kernel statistics are reset-on-read `PACKET_STATISTICS` counters for the filtered socket, including drops; they are not an interface-wide denominator. Queue residence can span turns; kernel counts and examined counts need not match per turn. A scoped unknown IPv4 protocol is reduced by the locked kernel filter to the single version/IHL byte. No unsupported payload or transport bytes are transferred. Packets excluded by the kernel before socket accounting (including unsupported EtherTypes, unrelated prefixes, fragments and IP options) are not measured. Invalid broker framing remains fail-closed. The legacy LIVE2 filter and receive-only seccomp policy are unchanged; the LAN helper is permitted only the exact statistics option on the designated packet socket, not arbitrary getsockopt, transmission, socket creation or filter mutation.

The manager accepts only complete validated turns; session counters accumulate with checked arithmetic. The same-UID/GID, persistent-audit-gated `KSIPC/1 NETWORK REQUEST_ID` query returns `KSIPC/1 NETWORK REQUEST_ID STATE TURNS EXAMINED ACCEPTED UNSUPPORTED REJECTED KERNEL_PACKETS KERNEL_DROPS RAW_CONFIRMED INDEX_CONFIRMED` with a newline. Request IDs are 16 canonical lowercase hex characters as in existing IPC. State is STARTING, ACTIVE or WITHDRAWN for a configured session. Counters count confirmed durable operations; an uncertain append or pending projection is not represented as a confirmed successful operation. Accepted minus confirmed indexed is not necessarily packet loss (includes work pending, raw committed, and withdrawal). Counters are volatile session measurements, not durable lifetime totals; there is no automatic rearm, no unaudited remote or desktop egress. No coverage percentage is computed. The IPC is available only when the manager has registered the network session.

Addressless observation is explicit: `--lan-scope mirror:IFACE:INDEX:IPV4_ANCHOR:MASK` with decimal private prefix anchor (not an assigned address). The helper uses `--approved-lan-mirror-session`; the interface must be current Ethernet, up and running, not loopback/point-to-point, and have no IPv4 or IPv6 address. The ordinary addressed binding remains unchanged. Both manager and helper verify the interface prior to activation and the existing topology epoch withdraws on changes, including address acquisition. No mirror configuration, routing changes or transmission. New `KSNE/2` envelopes identify addressless observation provenance; `KSNE/1` records remain canonical and readable. Both use the existing global evidence identity, raw/index projection, retention and search. Desktop event details label the explicit addressless interface; actual mirror coverage is not asserted. Older binaries are not downgrade readers for these new envelopes. Matching LAN helper and manager revisions must be provisioned together.

## Coordinated passive sensors and typed protocols

A comma-separated list of up to four distinct explicitly approved interface scopes is supported. All helpers establish protocol-zero sockets and immutable filters, complete socket-local membership setup and drop capabilities before a bounded startup barrier. Independent epochs are established after the membership changes. Each sensor receives its own manager-owned session identity; one failed session withdraws the group. Counters are aggregate, not per-interface coverage denominators. A single interface must not occur twice. No automatic gateway, mirror or network configuration is performed.

ARP metadata is restricted to Ethernet/IPv4 request/reply headers, 28 bytes at most, with approved sender/target prefix validation and independent consumer checks. `KSNET/1 A` is persisted in `KSNE/3` (addressed) or `KSNE/4` (addressless). MAC/IP observations are unauthenticated, not device enrollment. Explicit dual-stack passive authorization appends `+CANONICAL_IPV6_PREFIX` to an IPv4 interface scope. Addressed interfaces must have the matching IPv6 prefix; addressless interfaces remain addressless. The IPv6 kernel filter admits scoped basic unicast TCP, UDP and ICMPv6 headers, with at most 44 bytes and no transport payload. Unsupported scoped next headers reduce to a single version byte; extension-header traversal, fragmentation reconstruction, multicast/NDP and jumbograms are not supported. `KSNET/1 V` is independently validated against the approved prefix; `KSNE/6` and `KSNE/7` retain IPv6 prefix and addressed/addressless provenance. All typed rows share existing receipt, raw/index, retention, rollover and historical-query authority. The bounded historical event response limit is 16384 bytes to support eight metadata-rich rows. Older binaries are not supported readers of the new envelopes.

## Separately authorized one-shot IPv4 TCP discovery

`--lan-discovery IFACE:INDEX:IPV4_NUMERIC:MASK@PORT[,PORT-RANGE...]` authorizes a bounded one-shot plan for usable private on-link targets other than the source address. Up to 32 sorted, disjoint ranges are accepted. One nonblocking ordinary-UID TCP connection is outstanding at a time, at least 100 ms between attempts, 400 ms deadline, with no application data. Each attempt checks the current binding and direct effective/FIB route, binds to the approved interface and source, sets no-route and hop limit one, and withdraws on topology changes. The separately authorized discovery link policy permits an explicit Linux bridge but does not relax the existing authenticated agent route/link policy. No privileges are granted to discovery; no external targets, exploit execution, Metasploit, payload delivery, credential attacks or automatic rearm. Positive open/refused outcomes become typed `KSNET/1 D` / `KSNE/5` evidence, never a confirmed service fingerprint or authenticated identity. Passive input cannot produce discovery records. An audited local `KSIPC/1 DISCOVERY REQUEST_ID` reply exposes state and planned, attempted, open, refused, unknown, denied, and durably confirmed counts; unknown and denied outcomes are volatile session accounting. Desktop startup accepts explicit launch authorization; the graphical topology work remains LIVE10. Discovery is not automatically enabled.

## Remaining mandatory LIVE9 implementation

- VLAN-aware metadata (including stripped and inline tag handling), IPv6 candidate-based active discovery, expanded host discovery (including quiet/filtered devices), service identification beyond TCP connection outcomes, and the corresponding explicit coverage accounting.
- Complete operational performance, IPv6/ARP/group and active discovery qualification, including actual isolated acquisition and admission, scope withdrawal and durable restart. Physical LAN/gateway/mirror qualification is separately outstanding. The implemented passive IPv6 profile does not establish all-IPv6 network support or complete visibility.
- No new milestone subdivisions or deferrals. LIVE10 is not started. Armitage is a visualization inspiration only.

## Qualification

Focused ordinary-UID actual kernel filters, scoped capture and statistics confinement, ARP and IPv6 truncation and typed validation, discovery plan/type refusal, shared durable storage/reclamation/restart, and historical IPC round trips have been exercised in the sandbox. Strict native syntax/compilation checks are not a complete Qt/KDE build or target static-analysis qualification. The isolated group fixture adds ARP and IPv6 on a second mirror interface; a separate isolated discovery fixture uses a peer namespace with a real listening and refused TCP port. These actual namespace fixtures are unexecuted in the sandbox. No claim of full target acceptance, complete LAN inventory, physical mirror validation or milestone completion. The private routine and checkpoint profiles preserve all seven presets, single-execution CTest cap and opt-in expensive storage fixtures. Do not merge or publish this in-progress implementation as completed LIVE9.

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
The actual isolated network fixtures must still be rerun; this correction does
not finish the remaining mandatory LIVE9 implementation. In the corrective
development environment, strict GCC 14.2 compilation and direct native linkage
passed; the existing real SQLite-manager runtime and the new typed network
Unix-socket regression passed under ordinary-user credentials. Relinking the
previous sender reproduced the existing native-client runtime failure. The
normal CMake configuration was blocked by missing libsystemd development files;
no target Qt/KDE, full CTest matrix or namespace qualification is claimed.
