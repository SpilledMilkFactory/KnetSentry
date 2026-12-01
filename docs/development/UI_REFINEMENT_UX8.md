<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX8 — Settings storage selection and footer alignment

**Status:** accepted and merged; maintainer-directed pre-M10 refinement. No numbered issue.
[UX7](UI_REFINEMENT_UX7.md) is accepted and merged; LIVE6 remaining scope is unchanged.

## Settings

[UX9](UI_REFINEMENT_UX9.md) supersedes the chooser preference and adds durable desired locations. The UX8 behavior below describes the accepted historical increment.

Add two theme-aware dividers with 20 logical pixels of padding above and below
between Storage, Network scope and Notifications & accessibility. Existing scroll
anchors and the latter sections' functionality remain unchanged.

Replace the shared mount/child browser with separate raw document and indexed
SQLite database symbols, directory fields and Browse buttons. Qt Quick Dialogs
FolderDialog requests the platform-native directory chooser where supported,
with the Qt fallback otherwise; it is not a separately launched file manager.
The explicit picker may access mounted media and network servers through OS
credentials, including platform-triggered mounts. No mount or storage write is
performed by the bounded inspection worker. Remote URLs and file URLs with a host,
query or fragment are refused; use an already mounted filesystem path instead.
The existing path syntax, symlink and mount checks remain authoritative.

Selecting a folder automatically requests inspection. Typed paths are inspected
on Enter or Check again. Cancellation preserves the previous candidate. Each role
has an independent state: empty/unverified/checking/expired (grey), successful
read-only directory inspection (green), or refused/unavailable (red). Text labels
provide the same information without depending on color. Editing, clearing and
navigation invalidate the respective preview; a successful snapshot expires after
30 seconds. Green is not storage approval, service writability or evidence integrity.
A manual recheck uses the existing worker. The locally prepared review draft remains
unsubmitted, and the native writer policy is unchanged. Distinct and non-nested
paths are still required for the draft. Raw data may fill a drive quickly; indexed
SQLite can retain selected normalized records more compactly than full evidence,
not a general compression guarantee.

## Footer

Use the toolbar's explicit content item and symmetric padding, with vertically
centered observation and lifecycle groups. Existing heartbeat status tooltip,
controls, warning banners, notifications, request feedback and Wallboard remain.
Multi-line feedback can increase footer height; no fixed clipping height is added.

## Qualification

Preserve all 682 configured CTests, 110 structural verifiers and 249 full gates
(250 with optional GUI review). Require both UX8 runtime markers in the relevant
existing rendered storage and visual tests, in addition to inherited markers.
The storage fixture exercises independent icon states, typed path acceptance,
invalid URI rejection, role-specific invalidation, worker cancellation and refusal;
the visual fixture checks footer center geometry. The native chooser itself,
mounted-media interoperability and visual fit require maintainer qualification.
Qt Quick Dialogs is a desktop-only Qt module (DEP-001); its normal packaging and
license obligations remain subject to the existing dependency review policy.
No new manager/agent, privilege, consent, storage activation or network acquisition
capability is introduced. Remaining physical delivery, supervision, retention,
audit continuity and endurance qualification are not waived.
