<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX18-B — Desktop-owned volume integration (candidate, incomplete)

UX18-A was accepted with 263 passing local gates, zero failures/skips/blocked,
27m15s, nine hosted checks on `05fef1e`, and maintainer-reported GUI review
and merge. This accepts its explicit manager mode only.

## Implementation

Ordinary non-root graphical startup now supplies the saved ordered pools to
its owned volume manager. The stable manifest lives in `volume-state` under
the private desktop audit root, with a separate private `volume-anchor`.
Only initial anchor creation allows explicit manifest initialization. Existing
manifest state is reopened, never replaced automatically. Missing or corrupt
state is refused. An interrupted initial establishment may require recovery;
no automatic deletion or reinitialization is attempted. This is not an
anti-rollback guarantee against a user controlling the entire private root.

Slot zero must still be configured for both roles. Trailing empty slots are
omitted, while interior empty slots retain their indices. Changing configured
paths restarts the owned manager; changes that remove historical destinations
are refused on reopen. Restore the original configured path if this happens.
Selecting an icon is not a writer operation. In owned volume mode the Primary
checkbox reflects verified committed slots, not the old preferred indices.
The old preference is retained for the legacy/non-operational interface and is
not replayed over committed state on restart. The request is disabled until
manager state is known. The other role is preserved at execution time using a
`-` argument in the existing ROTATE request. Both numeric slots remain
supported; two dashes are invalid. The server still requires same-user local
IPC authorization and persistent audit. The existing bounded nonblocking
HealthClient validates the reply ID, operation, result and canonical slots.
Timeout/refusal cannot manufacture confirmation. No automatic retries of
uncertain mutation requests are performed.

A five-second status poll observes committed active slots. A changed observed
slot produces a short footer notice and an opt-in bounded session history
notice. Initial state is not a rotation. Polling is not a lossless rotation
journal and can miss intermediate rotations. Status indicates committed
location, not guaranteed monitoring coverage or future write success.

The existing single-pair CLI, externally managed deployments and legacy
isolated desktop test remain separate. Ordinary desktop mode does not grant
new network or packet acquisition authority. No extra dependency or privilege
is introduced. No automatic migration or deletion is performed.

## Qualification

Extend the existing native health client test with bounded volume response
validation and the UX18-A executable fixture with role-specific rotation.
Add a disposable ordinary-user rendered desktop/manager fixture covering
startup, both checkbox switches, inspection isolation, notification, restart
and historical queries. Target Qt compilation, strict QML analysis and the
actual fixture must pass before acceptance. Retain 682 configured CTests and
five executions per named test/preset. Expect 122 structural verifiers and
265 full automated local gates (one additional source and one runtime gate).

## Outstanding implementation and physical qualification

Pending-index relocation, write exhaustion after successful preflight,
complete crash-boundary recovery including initial establishment, rotation
with existing direct-layout stores, live authenticated ingress during handoff,
normal desktop ingress composition, authoritative lossless rollover event
history, and missing/invalid historical path editing/recovery UX remain open.
All configured nonempty paths must currently exist at manager startup. The
manager retains its existing bounded development storage policy and fail-closed
behavior. The desktop does not yet arrange a manual switch while pending rows
exist; the request is refused/pending and can be retried after indexing.
Physical storage exhaustion, disconnect and reboot tests remain outstanding
and are tracked privately, not counted as completed software. UX19 filesystem
expansion and UX20 retention remain separate.

## Maintainer acceptance

2026-12-02 UTC: 265 PASS, zero failures/skips/blocked; 26m49s; nine hosted checks on `a8eb166` and manual review/merge reported. Accepted within UX18-B scope. Continue with [UX18-C](UI_REFINEMENT_UX18_C.md).
