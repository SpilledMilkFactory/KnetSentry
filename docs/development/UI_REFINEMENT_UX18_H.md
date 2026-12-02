<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX18-H — Concurrent authenticated ingress and operational storage closure

Status: accepted and merged; UX18 operational software scope signed off. G.4.1 merged on maintainer confirmation of 274 local gates, nine hosted checks and GUI review. Strict admission readiness remains history-dependent, not a constant-time promise.

## Explicit multi-peer ingress

The former KSI1/KSI2 ingress configuration admits one numerical peer. KSI3 adds an explicitly configured group of two to four peers:

```text
KSI3 INTERFACE LOCAL_IPV4 NETMASK PORT COUNT PEER_IPV4 ENDPOINT_ID MODE UNIT [additional peer records]
```

Modes are `metadata` or `authentication`; authentication uses the existing supported authentication unit allowlist. The complete profile is bounded to 2048 bytes, old encodings retain 512-byte bounds. Numeric peers must be distinct usable hosts within the explicitly bound private subnet, and endpoint IDs and enrolled pins must be distinct. No wildcard, automatic enrollment, interface discovery as authorization, DNS resolution or public monitoring is added. The actual interface index and binding, private profile files, manager certificate/key and registry are validated by the existing production owner. Revocation, pin changes, profile changes or binding withdrawal fail closed for the entire configured group. KSI1 and KSI2 retain existing behavior.

A single listener holds at most one TLS connection for each configured peer, accepts at most one connection attempt per second, and advances each eligible peer once per serialized turn with rotating first position. TLS state, receipt pipeline and authorization are independent per peer. The same serialized manager owns storage publication, so concurrent transport sessions do not introduce concurrent writers or change durability barriers. The most recent successful receipt age is the youngest observed peer receipt age. Bounded peer scheduling is not a guarantee against connection starvation or history-dependent storage latency. No change to LAN monitoring authorization, raw receipt identity, historical seal, IPC authorization, evidence retention or public intelligence egress.

## Operational qualification

The mandatory combined isolated fixture provisions two distinct disposable certificates/endpoints, two durable outboxes of 80 synthetic classified journal rows each and four distinct 32 MiB ext4 images. Only the explicit administrator fixture setup uses privilege; the actual manager and test DeliverySender executables run as the ordinary sudo caller. Both TLS sessions must reach trusted state before either submits its first receipt. The fixture waits for the first two durable commitments, discards application ACKs, restarts the manager and retries. Independent raw and indexed primary changes, original historical raw detachment/reconnection, active indexed loss/reconstruction, automatic record-quota rollover and actual raw capacity pressure are exercised before the two outboxes drain. The fixture compares original evidence bytes, distinct endpoint/cursor identities, global event IDs, per-generation SQLite projections, historical IPC pages and ordered transition records; an authenticated conflicting retry must reach the sink without a durable commit. It also tests an unconfigured numeric source and profile withdrawal. Resource sampling and timeouts bound the fixture, not all possible production workloads.

The senders exercise production TLS, TCP ciphertext, durable queue and delivery code with a synthetic journal source. The production agent's physical interface policy is unchanged; actual production agent deployment and real hardware endurance remain the separately tracked physical obligations. Inherited fixtures cover interrupted manifest publication, pending handoff restart, authorization and rollback. The new fixture's restart specifically exercises lost ACK recovery, not a claim of a power-loss crash during an in-flight handoff.

## Acceptance

Require the existing local IPC authorization CTest with the new parser marker, the new source verifier, and the combined private network/mount fixture in full acceptance. Keep 682 configured CTests, 128 structural verifiers, 276 full gates and the five-execution cap. Target GCC/clang-tidy, Clazy, strict QML, sanitizer, official REUSE, manager fixture, systemd and hosted qualification remain required. Do not mark H accepted until the actual workload succeeds and the remaining admission latency is evaluated. Filesystem expansion and reclamation are UX19/UX20 respectively. No unfinished software qualification is a physical testing deferral.

## Final target acceptance

Maintainer reported all nine hosted checks on `fc32a16`, manual GUI verification and merge. Consolidated Ubuntu 26.04 acceptance: 276 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 42m19s. The actual combined private network/mount workload passed with 160 unique records, both outboxes drained, conflicting receipt retained, exact evidence reconciliation, lost-ACK restart and degraded recovery. Elapsed 182.899s includes deliberate fault scenarios, not pure throughput; sampled descriptors 4/20 and RSS 1256/14196 KiB. Installed systemd qualification passed. UX18 operational software scope is accepted; physical deployment, device removal, controlled power interruption and endurance remain outstanding, and strict history-dependent verification is retained. Proceed to [UX19](UI_REFINEMENT_UX19.md).
