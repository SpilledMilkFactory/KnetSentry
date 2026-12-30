<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# SOC dashboard and local wallboard

The Dashboard presents observed network and operational evidence, not a security verdict. The nine main tabs, original investigation controls and detailed status remain available; scroll down for the latter. No dashboard action starts discovery, capture, recording, indexing, intelligence downloads or evidence retention. Existing separately authorized operations continue independently.

## Reading the overview

| Card | Source and meaning |
| --- | --- |
| Capture / scope | Active approved input, scope and mode, last live sample age. Physical coverage is unverified. Stopped or stale samples are not live measurements. |
| Observed addresses | Current/restored map address records and overlapping evidence flags; not verified assets. |
| Flows and alerts | Current or explicitly last-session flow/detector counters; current computed saved report only. Review findings are not established attacks. |
| Capture / storage health | Reported kernel drops (unknown when unsupported), rejected frames, queue drops, poll budget, metadata and provenance gaps, recording counts and sampled volume readiness. At most eight configured locations per storage role. |
| Retained alerts and incidents | Newest 200 history rows, with state counts for that sample, not lifetime incident totals. |
| Intelligence / notices | Latest local import receipt per catalog within newest 200 receipts, not upstream completeness/freshness; current unread generic notice count and suppression state. |

## Charts and interaction

Use **Chart window** (5, 15 or 60 minutes), **IP bytes / Packets**, **All directions / Inbound / Outbound / LAN**, and the two source selectors. Live traffic rates are computed from measured counter deltas over actual elapsed intervals; missing intervals, resets and long gaps are not extrapolated. The chart retains at most 3600 intervals and only the current capture session. Live protocol bars are whole-session totals, not window totals. Live detector trend counts emissions per measured interval; rule bars describe its bounded retained snapshot, not lifetime emissions. Lines have different styles as well as colors. Hover charts for textual values; chart descriptions are accessible.

Retained packet charts query the selected available Traffic index, honoring the configured indexed age cutoff, at most 200 newest insertion IDs (not necessarily newest capture timestamps). Protocol bars describe that sample; the retained time chart counts packets per UTC minute regardless of the metric selector. Saved analysis uses the current bounded computed report, while retained alert charts use sampled history rows and session-derived observation times. These sources are separate, not merged or deduplicated across sources. Historical trends end in the latest sampled event minute, not current UTC. Zero-count historical buckets mean no sampled rows, not no network activity. Rule bars use fixed registry identifiers, at most seven plus an other bucket. Unknown values and absent sources are explicitly distinguished from measured zero. Charts are aggregate review aids, not evidence locators.

**Inspect Traffic**, **Inspect Intelligence**, **Storage settings** and **Inspect selected alert source** navigate to the existing authoritative views. Select an exact retained record there or in the unified event explorer. **Refresh retained samples** requests a local aggregate refresh. The display polls at about one second while visible and unpaused; one read-only aggregate worker at a time refreshes retained sources on request or approximately every 15 seconds. Results are timestamped; samples older than 30 seconds or affected by clock changes are marked stale. SQLite reads are bounded by row limits and existing reader behavior, not a hard deadline for arbitrary filesystem stalls. Storage availability probes occur on the GUI thread at the retained refresh cadence. No duplicate aggregate database or export is introduced.

## Wallboard and pause

**Full-screen wallboard** opens a local, aggregate-only secondary view. Source names, endpoint addresses, scope identifiers and index paths are omitted; aggregate operational counts remain potentially sensitive to viewers of the display. It has its own chart selectors and **Pause visual updates** control. Pause freezes the presented sample, not the underlying monitoring, notification, storage, or evidence activity. Changing chart selectors while paused re-renders only the frozen sample. Resume returns to current samples on the next display poll. **Exit wallboard (Esc)** or Escape closes that view without stopping capture. No external display service, network stream or new process is required. Existing evidence operations keep their original authorization requirements.

## Qualification limits

Known fixture bucket totals, session reset/gap handling, bounded sample sizes and GUI integration are regression targets. Real desktop geometry, graphics, capture and responsiveness require maintainer GUI qualification; sustained Raspberry Pi 3B+ and other physical performance testing remains outstanding. Read-only sampling is not an independent audit, and cannot guarantee visibility of all LAN traffic or completeness of retained evidence.

RECLAIM-12: the Dashboard workspace selector can collapse the overview or operational panel and explicitly launch the separate aggregate wallboard. Wallboard cards remain aligned at the top; extra vertical space is assigned to chart rendering. Existing 1-second display / 15-second automatic retained sampling and pause semantics remain. Ordinary Dashboard and wallboard have different privacy guarantees. See [workspace](WORKSPACE.md).
