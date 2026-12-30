<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Investigative timeline

The **Events** tab (Ctrl+4) **View** selector → **Investigative timeline** opens a separate local, read-only view of the unified event explorer's bounded sample. Search/refresh uses the existing authorized stores and memory adapters; it neither starts capture nor grants retention. No new database, dependency, service, network request or privilege is introduced.

## Clocks and lanes

Eight lanes separate traffic, findings/alerts, assets, software, incident decisions, capture checkpoints, imported logs and operational journal entries. The source filter and exact address, family, VLAN, protocol, port, rule, scope and reference filters are those of the explorer. From/Through UTC filter the **observation** timestamp at search time, not the receipt timestamp; leave them blank to include unknown-time records. The displayed clock and zoom window then filter the returned sample locally.

- **Observation UTC** sorts increasing reported event time, preserving capture microseconds for ties within the same millisecond. Ties otherwise use source kind, exact origin scope and record key; this is deterministic presentation, not causal order. The table exposes the actual time basis: capture clock, derived session UTC, inventory observation, operator clock, checkpoint or unverified source clock.
- **Import receipt UTC (logs only)** uses the explicit local import timestamp of imported claims and derived imported findings. This is not the claimed event time. Other sources have no fabricated import time.
- **Unknown / session-relative UTC** lists observations without occurrence UTC, with elapsed time where available; no common UTC axis or cross-session chronology is inferred.

A cross on a marker and CLOCK REVERSAL in the table indicate a sampled decrease in timestamp between increasing PCAP record ordinals within the same saved index and segment, or increasing incident sequence within the same retained incident. Both sampled endpoints are marked. Timestamps are not repaired. Other clock discrepancies may be undetectable. The plot groups at most 64 time bins per lane; a marker can represent several rows. Click repeatedly to cycle, or use the normal table keyboard controls. The table is synchronized to the selected marker, including selection on another 50-row page. Fit, Zoom in/out, Earlier/Later change the displayed range without reading sources again. Empty bins do not establish uninterrupted coverage. The coverage panel reports source availability, omissions and sampling; the timeline is not exhaustive.

## Evidence navigation

Select a row for a normalized preview. Explicit relationships within the current sample include stored alert constituent IDs in the same history/session, incident transitions and their exact parent alert, saved finding example IDs within the same index, and an imported finding and its exact retained log claim. No IP-only, adjacency, or cross-scope identity joins. Unmatched explicit references may be filtered out, outside the bounded sample, unavailable or removed; no missing row is invented. Select a related row with the chooser; a different clock/range is fitted if needed. Recheck uses the existing exact normalized record comparison and refuses changed, unavailable or deleted records, without substituting another row. Saved packet drill-down uses the existing exact Traffic navigation; locating raw PCAP is not byte verification.

**Research selected observation locally...** requires an exact fresh recheck of a supported IPv4 untagged saved packet or alert/finding with an observation UTC and both endpoints. The existing local software/vulnerability research opens with that anchor, distinguishes prior claims from later observations and uses available local catalogs. No CVE is plotted as an observed attack, no automatic vulnerability join, and no Internet synchronization. Unsupported anchors disable the action; empty results are not safety verdicts.

Capture history is the latest retained checkpoint per sampled session, not a reconstruction of every transition. The operational journal contains generic lifecycle entries with independent operator timestamps and no invented session linkage. Memory-only source observations remain temporary. Existing explicitly approved eligible-page export and exact recheck rules remain unchanged (no new export classes). No case management, automated remediation or playbooks.

RECLAIM-12: the timeline and event explorer now share a scrollable body and persisted results/detail split. The font-aware timeline reserves space for all eight lanes, including Operations; use the table for keyboard evidence selection. See [workspace](WORKSPACE.md). Evidence semantics, filters, exact references and capture authorization are unchanged.
