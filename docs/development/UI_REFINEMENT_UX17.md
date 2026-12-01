<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX17 — Storage Settings visual polish

UX16-A/B/C passed the final 259-gate target acceptance and nine hosted checks.
UX17 is a presentation-only refinement of both numbered storage selectors.

- Center the glyph and its subscript as one artwork group. Use an explicit
  six-logical-pixel selection frame margin on every side and zero implicit
  control padding. Preserve the theme highlight and validity colors.
- Reserve responsive tile width for multi-digit labels and accessibility text.
- Dismiss icon help on press and activation; re-arm on a fresh hover or visual
  keyboard focus. Mouse-acquired focus alone must not retain a tooltip.
  Keep keyboard focus indication and accessible names/descriptions.
- Size the add-location tooltip using the rendered font's text advance plus
  popup padding and four logical pixels; retain the existing width cap and
  wrapped long evidence help.
- Apply the platform highlight color to the enabled add-location symbol on
  hover or visual keyboard focus; retain its ordinary text color otherwise.

The persistent location collections, preferred primaries, path validation,
capacity checks, notice history, manager and evidence writer remain unchanged.
Operational primary handoff, rollover and cross-volume queries remain deferred.

## Qualification

Use the existing rendered storage test to verify frame margins in both roles
and dismissal state immediately following icon activation. The existing Python
fixture requires the UX17 marker; no extra CTest is registered. A new targeted
source verifier checks both roles and is included in the early storage preflight.
Keep all 682 configured CTests, the cumulative five-execution cap per named
CTest/preset, 119 structural verifiers and 260 expected full acceptance gates.
Run strict QML analysis and complete target-host qualification. Manually verify
real pointer hover, leave/re-entry, activation dismissal, keyboard focus,
short tooltip width, light/dark themes, wrapping and enlarged text. The source
contract and signal-driven test do not substitute for actual pointer/rendering
review. No dependency or security boundary changes are introduced.

## Acceptance

Final target qualification on 2026-12-01 UTC passed all 260 gates (27m10s),
with no failures, skips or blocked checks. Nine hosted checks on `9de139a`,
manual review and merge were reported. UX18 groups remaining operational
UX16-D/E/F/G work; UX19 and UX20 cover filesystem and retention respectively.
