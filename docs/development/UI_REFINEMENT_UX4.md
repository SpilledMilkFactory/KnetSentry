<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX4 — Dedicated SOC Wallboard

**Status:** accepted and merged after corrective qualification; maintainer-directed, no numbered issue.

## Presentation and operation

Dashboard has a fifth, session-only Wallboard tab. The default remains Overview
in a 1920 × 1080 logical-pixel window. The Wallboard uses large aggregate metrics,
a persistent coverage warning, a static attention banner, an active severity
ring and all-outcomes receiver-age histogram, enlarged for wide Wallboard layouts
without changing ordinary Dashboard chart dimensions. Compact layouts wrap and scroll.
Optional fullscreen is entered explicitly with the footer button (relocated in
[UX6](UI_REFINEMENT_UX6.md)); Escape, the exit button or leaving the Wallboard
restores the previous normal/maximized window mode. Primary navigation is hidden
while Wallboard fullscreen is active; Dashboard tabs, coverage and exit remain
accessible. UX6 removes the redundant drawer.
No screen lock, always-on-top behavior or automatic fullscreen is introduced.

The attention banner is red only for positive high/critical **active** counts
on the returned alert page. Zero is not a safety verdict; missing data is
unknown, not zero. Both the banner and persistent header include text, without
flashing or animated severity. The ordinary Dashboard filter preferences are
not changed. The Wallboard activity and active severity projections read the
same authorized, bounded in-memory snapshots independently of those filters.

A new tab selection never queries evidence. Refresh uses the existing explicit
Dashboard request and clear uses the existing cancellation/reset path. Pending
requests hide aggregate values. Partial results are labeled; denied, expired
or cleared values are unavailable. The existing precise 30-second expiry starts
at request initiation, and leaving Dashboard clears the snapshot. No automatic
evidence polling, authorization change, global count, raw evidence, asset IDs,
incident status, live rate or fabricated telemetry is introduced. Existing local
health availability remains distinct from monitoring. Operational storage health
is unavailable; the directory preview is not a substitute. No new backend,
privilege, external dependency or data egress is introduced.

## Qualification

The existing visual and Dashboard integrations require actual tab visibility,
pending and denied states, exact authorized returned-page counts, independence
from the analyst activity filter, unchanged query counts and navigation clearing.
The visual self-test exercises wide and compact mode selection at 1920 × 1080
and 700 × 600 and checks the actual reusable attention component with unknown,
zero and positive synthetic scalar inputs. The sanitized navigation test now
also visits and unloads the new tab. The native summary contract tests
active/resolved and high/critical counts; the real manager fixture currently
produces medium alerts only. End-to-end positive red Wallboard rendering remains
unqualified against a representative high/critical authorized manager fixture.
No test-only production data injection is introduced. The existing 597 configured CTests, 81 structural verifiers,
five repeated sanitized navigation runs, 60 repeated rendered runs and 183
consolidated gates remain required with graphical review (182 without).

Manual review: open Dashboard → Wallboard; inspect unavailable, refresh, clear,
expiry, active count and histogram. Verify normal windowed startup, fullscreen
entry and Escape/exit/tab-change restoration, keyboard focus, 100/125/150% text
scale, light/dark appearance, wide layout fit and compact scroll fallback.
The first-viewport layout and fullscreen behavior require a real desktop.
Performance budgets remain unchanged; dedicated long-running operational
Wallboard qualification is deferred until operational telemetry is available.

## Corrective follow-up — rendered Dashboard qualification

The initial Ubuntu 26.04 Analysis build completed with zero unexpected
compiler diagnostics; 92 of 93 CTests passed. The authorized rendered
Dashboard integration failed after 0.70 seconds with a generic Python
assertion. The captured desktop subprocess output was not reported, so the
exact failing assertion is not established. The consolidated runner stopped
at 4 passed, 1 failed, 1 skipped, 0 blocked gates; later lanes did not run.

The corrective candidate waits for the actual initial Overview and Wallboard
visibility before requesting stored evidence, using the existing bounded
startup helper. Authorized requests still use the Overview button, denied
requests the Wallboard button. No event loop is pumped between refresh and
the pending-state assertions. The authorized scenario now leaves the
populated Wallboard itself, verifies clearing, stops the request timers and
waits for the newly created Dashboard page before re-entering Wallboard.
All previous counts, filter checks, exact audit counts and fixture invariance
remain mandatory. Both scenarios additionally require the pending marker.
Failures report named C++ stages and bounded escaped stdout/stderr tails from
the disposable desktop subprocess; no database or ledger dump is added.
The production QML, models, manager and security policy are unchanged.
Corrected target-host runtime qualification remains pending.

## Final acceptance

Maintainer report: 183/183 local gates, 597/597 configured CTests, nine hosted
checks on `91a5a78`, manual graphical acceptance and merge. The corrected
working tree was based on `62b2b3f`. Operational limitations remain unchanged.
