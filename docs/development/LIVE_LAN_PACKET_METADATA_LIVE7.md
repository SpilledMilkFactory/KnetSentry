<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# LIVE7 — Authorized LAN packet metadata acquisition

**Status:** accepted isolated acquisition scope (PR #292); physical production LAN deployment and LIVE8 admission remain outstanding. Accepted base: UX20-F and documentation closeout. See [LAN and threat intelligence roadmap](LAN_THREAT_ROADMAP.md).

## Authorization and scope

LIVE7 adds a separate native executable `knetsentry-live7-sensor`. It does not change the LIVE2 GUI consent, its exact-host filter, or the existing aggregate evidence path. The new helper is not installed, granted file capabilities, launched by the desktop or connected to the manager by this revision. The trusted future launcher must provide an explicitly approved, private pipe and exact current interface/index/address/mask. Its argument is `--approved-lan-session PARENT IFNAME IFINDEX ADDRESS MASK`, where IPv4 address and mask are unsigned decimal host-order values. Existing RFC1918 private-segment validation applies. An approved segment permits visible unicast observations involving at least one endpoint in that segment, including outside-prefix peers; it is not permission to monitor arbitrary unrelated traffic. A privileged administrator must deliberately authorize the executable and operator; the argument is not an authentication token.

Affected contracts: TB-01/TB-03, TH-001/TH-002/TH-005/TH-019/TH-036 and KS-NET-001/003/006/015/032/033/035/041. These requirements are preserved, not weakened; capture privilege and metadata disclosure expand only through a separate explicitly approved helper.

No root sensor execution, setuid mismatch, automatic capability assignment, global interface flag change, firewall alteration, active discovery or traffic transmission. The helper requires only CAP_NET_RAW, a verified parent PID, nonblocking FIFO output and a current exact interface binding. The protocol-zero cooked AF_PACKET socket is filtered and locked before acquisition. Socket-local PACKET_MR_PROMISC membership is restricted to the approved interface; closing the socket releases the membership. Because membership itself can generate a topology notification, the watched epoch is established after membership, then the exact binding is checked again before binding. After binding, the helper rechecks topology, clears capabilities, sets no-new-privileges and uses the existing x86-64 seccomp receive-only boundary. The parent-death signal, topology invalidation and output backpressure terminate the helper. Pre-confinement setup remains a privileged attack surface; group-restricted provision and a trusted launcher are required in later operational integration. Do not apply capabilities to a mutable checkout or run the sensor as root.

## Filter and wire contract

The separate locked filter accepts IPv4 TCP/UDP/ICMP unicast observations with at least one approved prefix endpoint and link class HOST, OUTGOING or OTHERHOST. It checks IPv4 base header, declared IP length and transport minimums, excludes fragments/options and truncates in kernel to 24 bytes (TCP/UDP) or 20 bytes (ICMP). The inherited M9.5 decoder independently refuses invalid, unrelated, broadcast and multicast IP addresses, unsupported protocol/header shapes and inconsistent scope. No IP checksum validity, TCP state, routing direction, peer authentication or application protocol is asserted.

The private stdout stream has two bounded newline-terminated ASCII row types, at most 256 bytes per row:

- `KSNET/1 P RECEIVED_MS IFINDEX SRC DST PROTO SPORT DPORT IP_BYTES LINK SCOPE`
- `KSNET/1 B EXAMINED ACCEPTED`

Addresses are unsigned numeric IPv4 values, protocol 1/6/17, ports 0 for ICMP (TCP/UDP may legitimately contain zero), IP bytes are declared IP length, link kind 0 HOST / 3 OTHERHOST / 4 OUTGOING, scope 0 both-local / 1 source-local / 2 destination-local. Receiver time is local observation time, not packet-supplied time. Interface index is namespace/session-local; the pipe/session authority is separate from the numeric rows. A consumer must independently validate every row and bind it to the authorized sensor epoch. Every turn examines up to 256 dequeued headers, then waits 100 ms; the turn marker describes accepted/examined headers only. Pipe backpressure terminates the sensor; the stream is not durable, lossless or a measured traffic rate. Kernel/filter losses and offload effects are not measured yet. No original packet bytes, payload, credentials, MAC addresses or DNS content cross the pipe. Numeric metadata is sensitive and must not be printed in public CI.

## Visibility and deployment limits

Promiscuous membership does not replicate traffic on switched Ethernet. To see traffic from other devices, the interface must actually receive it (e.g. authorized switch mirror, TAP, gateway or other approved sensor). This candidate requires a current private IPv4 address/prefix on the selected interface; dedicated addressless mirror interfaces, IPv6, VLANs, ARP, other IP protocols, fragments, IP options and broader capture accounting remain in the agreed later LIVE scope. No network-backed storage, decryption or payload retention is added. Passive observations remain unauthenticated and IP addresses are not verified device identities. LIVE8 connects the stream to configured manager-owned raw/index authority and ordinary search; there is no production persistence in LIVE7.

## Verification

The existing `knetsentry_live_packet_contract` exercises both host and segment classic BPF programs with actual kernel filters and fixed-size wire serialization. Scope positives include neither endpoint equal to the selected host and one external peer; both external, malformed/short headers, unsupported protocols and locked-filter replacement are refused. Existing seccomp negative controls remain. The full local runner additionally invokes `scripts/live7_packet_fixture.py` with the qualified Release helper under explicit administrator authority. The fixture first unshares the network namespace, checks the isolated interface and no-default-route inventory, creates a veth pair, grants temporary ambient CAP_NET_RAW only to an ordinary-user helper, and sends synthetic foreign-unicast and outgoing frames solely in that namespace. It checks metadata, exact scope, refusal of unrelated frames, capability removal, seccomp, socket-local membership and withdrawal on interface down. No real LAN evidence or file capabilities are used. The new named structural verifier and actual fixture add two gates, not new CTests. Target expectation: 289 full gates, 131 structural verifiers, 682 distinct CTest/preset executions, maximum one per named test/preset. Actual target execution is mandatory; a successful native filter test is not actual packet capture qualification.

Historical candidate-side: GCC 14.2 strict C++23 compilation/link and focused native contract passed; isolated namespace creation was unavailable in that development sandbox.

Final target acceptance (2026-12-05T03:57:01Z, 46m39s): 289 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 131 structural verifiers, 682 distinct CTest/preset executions and all seven presets. The actual isolated foreign-unicast scope, metadata, confinement and membership withdrawal marker passed. Installed manager binary equality and live systemd passed. The maintainer reports manual GUI review, nine successful hosted checks and merge of PR #292. No physical production LAN or LIVE8 durable admission success is asserted.

## Later LIVE9 compatibility

The accepted LIVE7 historical protocol above is unchanged for archived descriptions. The in-progress [LIVE9](LIVE_NETWORK_VISIBILITY_LIVE9.md) revision replaces the LAN helper turn terminator with `KSNET/1 C` and keeps packet rows unchanged. Deploy matching manager and helper binaries together; legacy LIVE2 remains unchanged. Explicit addressless observation is a separate authorization mode.
