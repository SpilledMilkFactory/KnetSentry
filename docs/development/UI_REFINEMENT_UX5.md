<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX5 — Shared visual and interaction polish

**Status:** accepted and merged; maintainer-directed, no numbered issue.

Maintainer qualification: 183 local gates, 597 configured CTests, 81 source verifiers,
nine hosted checks on `a3ac114`, and manual review/merge reported.

[UX6](UI_REFINEMENT_UX6.md) subsequently refines the shell locations while preserving
this shared visual treatment.

## Presentation

The existing seven destinations and five Dashboard tabs are preserved. Shared
presentation tokens define 16 logical-pixel page insets, 10-pixel panel insets
and panel gaps, and scalable 34-pixel baseline numerical typography. The
40-pixel interactive target token and all semantic severity colors are retained.
Cards and chart panels use consistent 10-pixel radii and neutral palette-based
borders; metric cards separate their headings from the numerical content and
wrap long metrics. Chart counts are emphasized and ring legends stack when
available width is insufficient for the ring and scaled labels.

The Overview KPI grid uses one, two or four columns based on available width
and scale. Page headings share the same typography. Wide navigation gains
standard theme icons, bold selected text, a persistent underline and a selected
accessibility description. Native controls retain their normal focus and hover
behavior. Assets and Settings quick-jump controls use theme icons and spread
across the available width. Neutral dividers distinguish timeline, event and
alert records while preserving the existing matched foreground/background
contrast logic and keyboard interactions. The shared card treatment also
applies to the Wallboard, which retains its separate attention banner and
fullscreen behavior. No new animations or continuous visual effects are added.

## Security and scope

No new authority, data, query, network access, dependencies, or storage changes.
No simulated records or additional polling. Preserve all manual request paths,
page bounds, 30-second expiry, clearing, notifications, session preferences,
reduced motion, and the default windowed Overview. Manager health is not
monitoring coverage. Existing operational gaps remain outstanding.

## Acceptance

Extend the existing visual-system self-test to check real metric-card size and
unknown value, shared chart radius, page inset and selected navigation on
Dashboard and Settings. Require the UX5 marker in focused Analysis, Release
and Clazy runs. Retain 597 configured CTests and 183 consolidated gates with
manual graphical review. Structural checks do not substitute for actual Qt
compilation, QML lint, sanitizer execution or rendering.

Inspect Overview and Wallboard at 1920 × 1080, intermediate window widths and
compact mode; check that key content is visible without unnecessary scrolling.
Inspect Events, Alerts, Investigations, Assets and Settings in light and dark
appearance, including 100/125/150% text scaling, focus and keyboard operation.
Verify the displayed fixture counts, absence of false security verdicts, and
optional fullscreen restoration. Actual layout fit and platform theme behavior
require maintainer review; no full production workload certification is claimed.
