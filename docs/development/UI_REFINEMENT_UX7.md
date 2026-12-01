<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX7 — Consolidated status bar and Local LAN settings

**Status:** accepted / merged (248 local gates and nine hosted checks; maintainer visual review reported); maintainer-directed pre-M10 refinement. No numbered issue.
[UX6](UI_REFINEMENT_UX6.md) is accepted and merged. Remaining physical LAN,
retention, supervision and endurance qualification is unchanged.

## Desktop shell

Remove the global observation/control row. The footer's left column displays
actual local observation summary text, wraps at compact widths, and explicitly
states when observation is unavailable in this session. Wallboard retains its
own observation summary. Request progress, session notices and contextual
fullscreen remain in the footer. The right-hand manager indicator and Start/Stop
buttons remain in place. The previous two status labels are replaced with the
combined monitoring caveat and actual daemon status in the heartbeat tooltip
and accessible name. Hover or keyboard focus reveals the tooltip; focus has a
visible outline. Manager health is not monitoring coverage. The persistent
coverage, local review and high/critical attention bands remain under their
existing conditions; no security attention is moved into a tooltip.

## Local LAN authorization

Settings → Network scope contains Local LAN when the existing session model
permits it. Both page instances route the button to the original window-owned
session authorization dialog through a guarded signal. The ordinary graphical
startup prompt is unchanged; navigating to Settings does not grant approval.
Interface refresh, explicit scope selection, optional passive/evidence consent,
Stop, acknowledgement and topology withdrawal remain unchanged. Read-only
manager policy inspection remains separate from desktop session authorization.
No new native commands, storage, polling, network access, permissions or
persistent settings are introduced. External-manager lifecycle restrictions
remain intact. TB-05, I-01, KS-NET-012, TH-010 and TH-011 remain applicable.

## Qualification

Retain all 682 configured CTests and inherited regressions, including UX6.
Extend the existing visual self-test to check footer ancestry and nonoverlap,
combined actual manager status, keyboard focus, Settings-only LAN control,
and denial of dialog opening in a noneligible test session, even on direct
signal invocation. This is not positive physical observation qualification.
Require `UX7 footer observations, combined status and denied-session LAN control: PASS`
in focused visual qualification. Source verifier inventory 109; expected full
local gates 248 (249 with optional synthetic GUI review).

Manual review: ordinary graphical startup and existing approval dialog;
active/stopped summary in the footer; Settings → Network scope opens the same
dialog, Stop withdraws consent, navigation does not restart observation. Check
hover and Tab focus tooltip in running/stopped/unavailable states, Play/Stop,
coverage and review warnings, external-manager read-only controls, light/dark
appearance, 100/125/150% text scale, compact layout and Wallboard fullscreen.
Source verification does not establish actual rendering or target runtime.
