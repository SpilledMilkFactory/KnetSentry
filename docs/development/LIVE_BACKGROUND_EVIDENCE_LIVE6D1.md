<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# LIVE6D.1 — Bounded background local evidence execution

**Status:** accepted (229 local gates, both isolated background fixtures, nine hosted checks on `179d387` and maintainer-reported manual review/merge); no new manager or agent network service is activated.

LIVE6C scoped native device ingress was accepted on 2026-11-30 UTC: 228
local gates, 682 configured CTests, 98 structural verifiers, actual isolated
UDP ingress and withdrawal, nine hosted checks on `6b3c32b` and reported
manual verification/merge. Navigation p95 was 135.715–142.572 ms across six
workloads. Authenticated manager ingress and executable integration remain open.

## Ownership and admission

The desktop now starts a single native `EvidenceWorker` only after explicit
LIVE3 retention approval and current topology validation. The worker owns the
entire `EvidenceStore` lifetime, including open, chain verification, append,
file synchronization, typed readback and close. The desktop owns authorization,
observation sampling, the LIVE4 detector and presentation. No disk operation
runs under the mailbox mutex. The GUI uses a 100 ms timer while the worker
exists; it consumes at most 16 completions per turn. No extra timer runs when
retention is disabled and no previous worker is closing.

The mailbox counts queued requests, the executing request and unread results
against one fixed capacity of 16. It accepts only aggregate kernel counters,
neighbor count and TCP count or the existing five passive counters. Cached peer
addresses are not transferred. The worker processes FIFO, and returns records
only after a successful durable append and typed readback. The detector is
initialized with the prior record count and consumes only new ordered results
after desktop topology revalidation. No new evidence fields, storage paths,
network access, credentials, acquisition privilege or dependencies are added.
Receiver time remains the time assigned by the store during admission, not the
original packet arrival or sample time; queued work may delay that timestamp.

## Failure and withdrawal

The worker refuses further work after capacity overload, failed admission,
failed readback, storage quota exhaustion, or a six-second monotonic opening or
continuous outstanding-work window. This deadline is checked on caller/worker
turns and is not a hard syscall deadline or independent watchdog. The GUI
reports opening separately from ready and durable; no samples are submitted
while opening. Failure or Stop clears pending requests and unpublished results,
withdraws review findings and forbids reactivation. There is no silent drop and
resume after queue saturation. At most the single already-dispatched operation
may still finish after Stop; the GUI never publishes its result. An opening
operation may likewise finish creating/validating a file after withdrawal.
Prior records remain; the final committed record count must be established by
reopen. The old worker remains owned until it finishes and releases the store;
no second worker is started while it closes. Desktop process destruction joins
its thread, so a stalled filesystem can still delay final process exit. No
thread detachment, force cancellation, or unsafe evidence repair is attempted.

A sampling gap/reset with outstanding evidence terminates admission rather than
replaying stale results. Passive source withdrawal with outstanding evidence
also terminates admission if the passive detector was available, rather than
skipping evidence sequences or restoring a withdrawn finding. Ordinary kernel
observations continue unless their own authorization becomes unavailable. This
conservative behavior may stop kernel persistence even when pending records
were kernel-only. Renewed consent is required to retry.

At LIVE6D.1 acceptance the original LIVE3 fixed 8192-record limit, private filesystem restrictions,
SHA-256 chain, same-UID trust assumptions, no automatic rotation and TB-01/TB-03
privacy boundary remain. A blocked desktop event loop can still delay sampling,
consent processing and presentation. Current topology is checked on the desktop,
not atomically with a worker write. Pending work may have been authorized when
submitted but commit before the desktop notices withdrawal. No hard real-time,
production retention or independent security-audit claim is made.

## Verification and remaining roadmap

Extend the existing native LIVE3 contract with approval refusal, FIFO mixed
record completion, detector readback, reopen, capacity exhaustion, mailbox
overload including unread results, sticky Stop, unsafe/missing store and invalid
aggregate refusal. Extend both genuine isolated LIVE1/LIVE2 fixtures with a
second background append and exact reopen check. Keep the seven CTest counts
unchanged; 682 configured CTests, 99 structural verifiers and 229 automated
gates (230 with optional visual fixture). The existing five Release and five
sanitized LIVE3 repetitions require the new marker. Preserve all old gates.
Manual target-host GUI tests must check opening, durable count, Stop/reapproval,
no stale review, and responsiveness with active retention. Ordinary navigation
benchmarks do not measure a deliberately stalled filesystem.

[LIVE6D.2](LIVE_EVIDENCE_ROTATION_LIVE6D2.md) adds bounded segmented rotation as a candidate. Remaining LIVE6D work: production retention and recovery qualification (D.2), durable
alert identity/publication and acknowledgement (D.3), executable transport and
manager ownership, pending-index/detection scheduling, freshness, physical LAN
and long-duration qualification (D.4, subdivide as needed). Durable typed UDP
device evidence, authenticated manager ingress, positive physical endpoint
transport, global admission budgets and production credential provisioning
remain explicitly open. Do not advance to M10 on the basis of this candidate.
