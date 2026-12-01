<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX6 — Streamlined navigation and global status controls

**Status:** accepted and merged; maintainer-directed pre-M10 UI refinement, no numbered issue.
The accepted [LIVE6D.6](LIVE_UNIFIED_OPERATION_LIVE6D6.md) implementation is the
baseline; physical production-agent, retention, supervision and endurance
requirements remain outstanding. This increment does not close LIVE6.

## Presentation and accessibility

The seven existing primary destination buttons are the first application row.
Remove the redundant global drawer, its toggle and repeated page title; retain
the native window title, selected-tab text, underline and accessibility description.
At width >= 1280 logical pixels adjusted by text scale, show seven columns;
otherwise use four columns at the adjusted 1000-pixel threshold and three
below it. No destination is hidden merely because of a compact window or enlarged
text. Ctrl+1–7 use explicit window shortcuts and the same validated route;
F6 focuses page content and Shift+F6 focuses the selected navigation button
(or the exit button in fullscreen). Page replacement and clearing remain unchanged.

Move Reduce motion into Settings → Notifications & accessibility, under
Accessibility — current session. The application window remains the sole owner
of the session preference. Every new page binds to that value; no persistent
settings are created. Reduced motion defaults on, and platform-disabled motion
remains disabled. The optional decorative navigation accent fades over the
selected tab's persistent underline, without a separate layout row. Existing
request feedback and bounded health pulse semantics remain unchanged.

Move the health indicator and owned-manager Play/Stop controls into the right
side of the global footer, replacing the obsolete M8 UI refinement label.
Retain existing status text, monitoring caveat, notices, tooltips, accessible
names, colors and request feedback. Only the Wallboard exposes a fullscreen
button, now in the footer's left column; Escape and exit/restore behavior are
unchanged. Primary navigation is hidden only in Wallboard fullscreen.

## Security and scope

Presentation-only changes plus desktop self-test extensions. The existing M2.9
controller, TB-05, I-01, KS-NET-012, TH-010 and TH-011 controls are retained:
no privilege change, new IPC command, polling interval, network access, storage
write, authorization or dependency. External manager controls remain disabled.
The heartbeat is a local service health exchange, not a monitoring activity or
security verdict. The existing coverage and high/critical banners remain intact.
No physical or operational qualification is claimed by this UI change.

## Qualification

Extend the existing non-sanitized visual-system self-test: Settings motion
control is re-resolved after page replacement, survives navigation via the
window state, cancels motion immediately, and is not exposed on other pages.
At 700 × 600 with 150% text size, exercise all seven real primary buttons,
selected focus, bounded navigation, footer ancestry and geometry, and the
Wallboard fullscreen button's visibility. Keep the existing manager lifecycle,
external read-only, sanitized navigation, focus, visual feedback and performance
contracts. Require the new UX6 rendered marker in focused Analysis, Release and
Clazy runs. Source verifier inventory 108; configured CTests remain 682;
expected full local gates 247 (248 with optional synthetic GUI review).

Manual review: at ordinary 1920 × 1080 and compact 700 × 600, check all seven
buttons, Ctrl+1–7, F6/Shift+F6 and visible focus at 100/125/150% text size in
light/dark themes. Confirm there is no empty top row, the footer fits and its
controls work on every page, the Settings-only preference persists across
navigation and resets at restart, and external manager lifecycle controls remain
disabled. Check Wallboard fullscreen entry, Escape, exit and restoration.
Maintainer qualification: 247 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; nine hosted
checks on `5950d8b`, manual review and merge reported. [UX7](UI_REFINEMENT_UX7.md)
supersedes the two visible footer status labels and moves Local LAN into Settings.
