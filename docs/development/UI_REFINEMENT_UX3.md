<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX3 — Structured analyst workspaces

**Status:** accepted and merged; no numbered issue.

## Scope

Events and Alerts show structured table-like record columns on wide list panels
(600 logical pixels scaled by text size), with full-label fallback for narrow
layouts. The desktop models expose text roles for existing ID, source, outcome,
severity and lifecycle fields; legacy labels are unchanged. No parsing of
formatted records, new fields from IPC or new stored-data copies are necessary.
The alert severity accent is supplementary; lifecycle and severity remain textual.
Each record list keeps keyboard navigation, explicit inspection, bounded pages,
expiry, and palette-matched plain-text display. The framed inspectors retain
all prior metadata and actions. The investigation rail is ordinal only, not
scaled time, asset identity, causal proof or an incident graph.

Assets prioritizes registry status, approved and revoked identities in a responsive
three-column group at wide sizes, retaining all enrollment and telemetry controls.
Detections explicitly separates offline rule foundations, context-only technique
mappings and existing authorized evidence routes. Settings pairs mount and browse
controls on wide screens and labels the existing preferences shortcut more clearly.
Assets and Settings keep section shortcuts rather than exclusive tabs; their
existing lifecycle and focus contracts remain unchanged.

## Boundaries

No live monitoring, auto-refresh, operational permission, new query, evidence
mutation, storage-policy change, external resource, timer or dependency is added.
The existing manager, agent, native storage and detection implementations remain
unchanged. The UX2 Dashboard native ring renderer remains untouched.

## Qualification

The existing keyboard integrations verify actual visible record-cell colors in
focused and unfocused states and exact reconstruction of the legacy labels.
The standalone Events and Alerts integrations resize to 1920 × 1080 and
700 × 600, requiring the actual structured and compact delegate modes on the
same authorized snapshot before restoring the original dimensions.
No runtime test registration, sanitizer suppression or performance budget changes.
All 597 configured CTests, 81 structural verifiers, five repeated sanitized
navigation executions and 183 consolidated gates remain mandatory with graphical
review (182 without). Actual Qt compilation and rendering must be performed on
the target host. Inspect structured rows, compact fallback, long text wrapping,
header alignment, selection, inspectors and chronological rail in both themes,
100/125/150% text scale and ordinary window sizes. Check Assets, Detections and
Settings shortcuts, storage previews and existing UX2 Dashboard.

The local-only runner emits a best-effort terminal bell before existing sudo
authentication checks. It does not keep sudo credentials alive or modify policy.

## Corrective follow-up — Clazy container iteration

Initial maintainer qualification completed 504 of 597 configured CTests, all
504 passing. The Clazy build failed on `record_palette_matches` with
`clazy-range-loop-detach`: iterating the temporary `QList` returned by
`childItems()` could select non-const iterators. The report recorded 166
successful gates, one failure and seven skipped gates. The three UX3 rendered
presentation markers and five repeated sanitized navigation runs passed.

Bind the child list to a named const value before iterating. This retains all
visible-cell filtering, exact label reconstruction, contrast and keyboard
assertions without a diagnostic suppression or production presentation change.
The structural visual verifier requires the const traversal. The local-only
runner now qualifies Clazy after Analysis and sanitizer, before the lengthy
Release repetitions, and stops on a failed Clazy prerequisite. Successful-path
counts and authentication policy remain unchanged. Corrected target-host Clazy compilation, all 597 configured CTests, 183 local
gates, nine hosted checks and maintainer graphical review subsequently passed.
The maintainer reported merge after hosted qualification on `b4c4194`.
