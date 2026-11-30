<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX1 — Desktop presentation refinement

**Status:** accepted/merged, before M9; no new issue number or operational capability.
UX1 passed 182 local gates, all 597 configured CTests and nine hosted checks; maintainer confirmed manual GUI review and merge. See [UX2](UI_REFINEMENT_UX2.md) for the next candidate.
The M8.10 implemented baseline is accepted. This first iteration uses the
existing Qt Quick/Kirigami palette, models and seven destinations. It is a
native desktop application, not a web dashboard.

## Direction

- Put meaningful current evidence and the primary action above configuration
  and extended explanations. Keep persistent coverage and manager feedback.
- Provide wide-screen navigation and fixed section shortcuts. The latter jump
  within the existing page rather than hide controls in mutually exclusive tabs;
  the compact drawer and existing Ctrl+1–7, F6 and Shift+F6 remained available in UX1.
  [UX6](UI_REFINEMENT_UX6.md) supersedes the drawer with responsive primary navigation.
- Dashboard leads with existing bounded summary cards and actual event-page
  count, then charts; customization and details remain reachable. Charts show
  color plus text, exact counts, and vertical receiver-age buckets when wide.
- The fixed amber coverage band always says monitoring is unavailable. A separate
  Dashboard-only band shows high/critical counts from the current returned
  severity chart and explicitly identifies all lifecycles versus active only.
  A positive count uses a static red accent, unavailable is not zero, and neither
  the count nor coverage changes are animated. No automatic query or new desktop
  attention behavior is introduced. Existing motion opt-in remains unchanged.
- Events, Alerts and Investigations use wide list/inspector pairs, with compact
  stacked layouts. Related record and evidence actions remain explicit.
- Assets prioritizes the registry; health, telemetry, scope and identity cards
  use two-column grids where space permits. Settings provides jump controls
  and paired raw/index candidates, with the existing unsubmitted draft.
- Move long keyboard help and duplicate explanatory prose out of the first
  viewport while preserving the content. Keep system palette and text scaling.

## Boundaries

All storage and manager authority, explicit refresh and search, bounded page
limits, expiry, selection clearing, notification privacy and evidence verification
remain unchanged. No new data, live polling, synthetic production values, network
request, persistent preferences, dependency or operational evidence access is
introduced. The only C++ changes extend existing desktop self-tests. The current
attention band is not an always-on SOC alert subscription. The GUI cannot claim
security coverage or deliver live alerts until authorized production integration
exists. No global counts, actual live rates, threat maps or invented time series
are presented. The current chart bins are receiver age relative to the newest
returned event, not a continuous time series.

## Qualification

Retain all previous 597 configured CTest executions and 81 source verifiers.
Existing visual-system test adds the persistent band, wide navigation action,
and compact fallback; existing Dashboard runtime adds denied/current/cleared
count assertions. The current medium-only fixture checks zero high/critical
counts, not a positive red-band case. Target rendering and real performance
remain required. The local acceptance runner retains 182 successful gates with
visual review and captures all prior repeated workloads and actual timing.

Manual review on the disposable fixture: inspect Dashboard at 1920 × 1080
windowed, without scrolling for the key summaries/primary refresh at ordinary
text scale; verify section jumps, existing workspace presets and saved ratios,
record lists and inspectors, search and evidence actions, Assets/Settings,
independent storage previews, selectable draft, system light/dark appearance,
125/150% text sizes, 700 × 600 compact layout, keyboard focus and reduced motion.
Only use synthetic candidate directories and do not modify real evidence.
At compact sizes, scrolling is expected. Screen geometry and visual quality
must be assessed on the target desktop, not inferred from source checks.

## Subsequent iterations

Based on maintainer visual review, refine panel density, chart proportions,
true dashboard tabs or a customizable grid, severity-specific attention
presentation and a dedicated wallboard layout. Later operational ingestion,
alert subscription, verified asset state and aggregation are separate product
requirements, not fabricated presentation features. Preserve the M8.9
performance budgets and test contracts throughout.
