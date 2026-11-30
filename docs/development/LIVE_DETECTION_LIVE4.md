<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# LIVE4 — Continuous deterministic local detection and review findings

**Status:** accepted; 220 local gates, nine hosted checks and reported manual review/merge (2026-11-30 UTC).
Accepted baseline: [LIVE3](LIVE_EVIDENCE_ADMISSION_LIVE3.md).

## Scope and authority

The ordinary desktop session owner evaluates only newly durably appended
LIVE3 typed records. Separate retention consent is required; there is no
history replay, background acquisition without approval, manager-side
admission, journal schema conversion, remote transport, or new privilege.
The desktop obtains a typed readback after `Outcome::Stored` and rechecks
current topology before evaluation. The detector expects the next file
sequence after the open-time record count, fixes the first new session ID,
and validates scope, kind and aggregate bounds. Invalid evidence, storage
failure, capacity exhaustion, topology invalidation, Stop, manager loss or
application closure withdraws the session findings. Passive source failure
withdraws its finding while kernel evaluation may continue. Kernel counter
reset or sampling gap resets kernel rule state. The native detector has no
network, storage-write, subprocess or privilege authority.

## Deterministic rules (development defaults, not attack signatures)

| Local review finding | Onset (three consecutive records of that kind) | Clear (three consecutive records of that kind) |
| --- | --- | --- |
| Sustained local TCP count | Scoped established TCP count >= 32 | Count <= 24 |
| Repeated passive batch limit | Examined count = 256 | Examined count <= 128 |

Interleaved records of the other kind do not change a rule's streak. Values
between thresholds reset the transition streak without clearing an active
finding. Each finding retains the first qualifying sequence and the most
recent evaluated sequence while active; the inclusive range may include
other record kinds and recovery observations. This is a bounded two-rule
state machine, with no unbounded queue, configurable script, wall-clock
window, rate calculation, machine learning, attribution or threat score.
A passive limit finding indicates possible acquisition coverage constraints,
not measured packet loss, hostile traffic or a traffic rate. Elevated TCP
counts may be legitimate. A lack of findings is not evidence of safety.

## Publication and limitations

The Local LAN dialog and the existing persistent local observation area
publish current session findings with explicit REVIEW text, evidence sequence
ranges and bold emphasis. Missing evidence or a withdrawn source is reported
as unavailable, not clean. Historical records cannot activate new findings.
These are ephemeral local review alerts, not manager ALERTS records or the
existing durable offline alert ledger. No alert acknowledgement, durable
alert identity, historical replay, Event Explorer integration, or Wallboard
aggregation was added by LIVE4 itself. [LIVE5](LIVE_PRESENTATION_LIVE5.md) covers broader operational presentation; manager
integration, background storage execution, durable alert admission and
production retention remain outstanding. [LIVE6D.1](LIVE_BACKGROUND_EVIDENCE_LIVE6D1.md)
introduces background storage as a candidate; the LIVE3 integrity limitations remain in force. Same-UID or administrator adversaries,
clock manipulation and full-stream rewriting are outside the trust claim.
The local evidence file contains private scope data and must not be shared.
[LIVE6D.3](LIVE_REVIEW_JOURNAL_LIVE6D3.md) now proposes a separate durable local
review journal and current-session acknowledgement; the detector itself remains
session-local and historical reviews do not restore current attention.

## Verification

The native detection contract exercises durable readback, prior-history
exclusion, onset/clear boundaries, interleaved kinds, withdrawal, gaps,
duplicate/discontinuous sequence and mixed scope/session rejection, and
malformed typed records. The existing isolated LIVE1 and LIVE2 fixtures
add evaluation of the genuine admitted kernel sample and passive aggregate.
They do not create persistent privileges or populate the real evidence file.
Actual GUI publication and lifecycle remain target-host manual checks.

In the normal desktop, approve a local scope without retention: review rules
must remain unavailable. With a prepared private local store and separate
retention consent, review state progresses from awaiting evidence to current
threshold status. Stop, manager loss or failed storage must withdraw active
findings. An unavailable passive helper must not show a current passive
finding. Do not generate traffic solely to force a threshold on a real LAN;
activation and clearing are covered by the deterministic native fixture.
