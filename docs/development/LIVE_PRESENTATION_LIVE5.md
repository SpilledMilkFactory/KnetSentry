<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# LIVE5 — Operational local presentation and numeric relationships

**Status:** accepted; 221 local gates passed, nine hosted checks passed on `2d4dfe7` and maintainer reported manual GUI review and merge (2026-11-30 UTC).
Accepted baseline: [LIVE4](LIVE_DETECTION_LIVE4.md).

## Authority and source separation

The desktop projects only the latest successful, scope-validated LIVE1 kernel
sample from its existing explicitly approved session. It does not add a
collector, timer, network request, privilege, persistence format or manager
query. The native relationship projection independently checks consent,
valid binding, sorted unique in-scope usable addresses, a maximum of 128
cached entries and 4096 scoped established TCP sockets. It returns the
numeric network and prefix, cached addresses and separate aggregate socket
count. A failed projection clears the session rather than publishing a partial
or stale list. Stop, manager loss, topology invalidation and shutdown clear
the projection; unavailable counts are -1, distinct from observed zero.
The existing two-second sample cadence and topology checks still apply.
No independent watchdog is added: a blocked desktop event loop can delay
sampling and withdrawal. [LIVE6D.1](LIVE_BACKGROUND_EVIDENCE_LIVE6D1.md)
introduces a bounded background evidence writer as a candidate, but does not
provide an independent freshness watchdog.

Assets presents numeric prefix membership, not proof of physical attachment,
reachability, ownership, a per-peer connection, device identity or topology.
A cached entry may outlast actual reachability. The picker is a session-only
view of the latest bounded address list; nothing is persisted by LIVE5.
Registry identities remain independently presented and the fictional graph
remains explicitly opt-in and isolated from live addresses. No identity
correlation or promotion of cached addresses to authenticated assets occurs.
No addresses are added to the LIVE3 evidence schema or diagnostic output.

Dashboard and Wallboard consume the same desktop model: local interface
rates/counts, passive-source status, evidence status and evidence-backed
review status. Alerts and Detections present current local reviews separately
from existing stored results. Stored event and alert pages retain explicit
manual refresh, expiry, bounded pages and independent query authority.
Wallboard attention uses a red, textual REVIEW state for active local findings,
without incrementing stored high/critical counts or claiming a verified
incident. Existing high/critical stored alert emphasis takes headline
precedence; the secondary line still indicates simultaneous local review.
Unknown security posture remains explicit in every state; no green safety
verdict or automatic escalation, acknowledgement, notification or response.

## Security and limitations

Existing TB-01/TB-03 local observation boundaries and KS-NET authorization,
privacy and topology requirements apply. No new egress or capture authority
is introduced. LIVE3 retention consent remains a prerequisite for LIVE4
findings, not for ordinary LIVE1 numeric cache projection. Real cached
addresses and local evidence are private and must not appear in public
artifacts. No changes to the confined helper or durable evidence admission.
Manager-owned ingestion, durable alert ledger integration, authenticated
endpoint/device reports, background storage, production retention and
long-duration qualification remain outstanding. This is partial local
visibility, not a production-wide SOC picture.

## Qualification

The existing native LIVE1 contract tests projection consent, scope, ordering,
uniqueness, empty vs unavailable, and size/count rejection. The administrator-
requested isolated LIVE1 fixture also verifies projection of actual kernel
observations and retains interface withdrawal and evidence/detection checks.
The existing rendered visual test exercises the Wallboard attention component
with synthetic scalar inputs: unknown, zero, positive stored count, local
review, both sources and withdrawal. These inputs are test-only; no production
model injection is introduced. The existing desktop lifecycle test verifies
no numeric projection is exposed before approval or after shutdown.

Manually launch the ordinary desktop; verify Dashboard, Wallboard and Assets
show unavailable before approval. Approve an authorized local scope; verify
numeric cache counts and addresses update without stored-page refresh and
that no verified identity or per-peer edge is asserted. An empty sample is a
valid zero, not absence of coverage. Switch to the demonstration graph and
back; verify the fictional view stays separate. Enable retention separately
if desired; check current review and evidence statuses in Dashboard,
Wallboard, Alerts and Detections. Do not force traffic on a real LAN to
activate a finding; the automated component and LIVE4 contracts cover it.
Stop or stop the manager; ensure local counts, addresses and review findings
withdraw across all views. Restart without approval: unavailable. Confirm
stored-page refresh and clear remain independent, wide/narrow layouts,
fullscreen exit and light/dark themes remain legible, and no review is
presented as a verified incident. Do not upload private network screenshots
or the operational evidence file.

## Corrective follow-up — navigation responsiveness

The first local LIVE5 qualification passed Analysis, sanitizer, Clazy and
Release builds and suites, strict QML analysis, and 60 repeated rendered
GUI executions. The M8.9 repeated Release performance gate stopped on its
second execution: navigation p95 was 201.55 ms at device pixel ratio 1,
above the unchanged 200 ms gate. Filter, query, render interval and memory
metrics were within their limits. The preceding execution passed at both
scale factors. The log does not isolate a particular destination or prove
that the new controls caused the timing variation.

SectionPage is constructed for each top-level navigation. A hidden item
still incurs construction and binding work. The follow-up uses synchronous
conditional Loaders for the optional local review card, the Dashboard
local card, the Detections capability grid, and the live cached address
picker/inspector. The Dashboard and review cards keep their existing
session-enabled semantics, including unavailable messages in ordinary
launches. Only the cached address controls require a current projection;
entering demonstration mode or withdrawing the projection destroys them.
Returning to a valid projection recreates the picker, so its previous
selection is not guaranteed to survive withdrawal or demo switching.
No network source, authority, query, evidence or rule state is changed.
Visible destinations remain synchronous: no asynchronous deferred work is
used to move cost outside the navigation measurement.

The existing M8.9 workload checks actual Loader creation/absence on each
navigation in its non-live fixture. It records the same 37 timed navigation
operations and validates the route sequence, finite timings and agreement
with the aggregate nearest-rank p95. Only fixed destination names and
numeric counts/maxima are published by the fixture parser, including when
the timing gate fails. The 200 ms budget, two scale factors, three local
Release repetitions and all other performance limits are unchanged.
Actual target-host rendering, measured improvement and full qualification
remain outstanding; source checks alone cannot establish performance.

Maintainer follow-up qualification: all six repeated Release navigation workloads
passed at 134.448–144.461 ms p95 against the unchanged 200 ms budget.
The full local run passed 221 gates with no failures, skips or blocks.
