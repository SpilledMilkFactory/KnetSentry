<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Observed communication and asset relationships

Network → **Observed communication graph...** opens a separate, local, read-only investigation dialog. The existing discovery card map and its controls remain intact. A directed edge means an observed source-to-destination relationship in one source sample; it does not prove a physical link, routing path, successful connection, service, compromise or device identity. No acquisition, network request, additional consent or retention is triggered. Ordinary host capture cannot see all switched LAN traffic.

## Sources and scope

| Source | Scope key | Counts and time |
| --- | --- | --- |
| Current / last-session flows | Actual capture session UUID | Directional counts of accepted packets/IP bytes over each sampled tuple lifetime; relative elapsed milliseconds |
| Saved packet sample | Exact traffic index path | Counts of sampled packet rows and IP bytes; capture UTC, possibly historical; legacy index scope is not acquisition scope |
| Retained asset communication claims | Exact acquisition scope of kind-5 observation | Direction bits only; packet and byte counts unknown; derived session UTC; other asset kinds do not create edges |

These sources are never summed or automatically joined. VLAN (0 is the untagged representation), IP family, direction, protocol and scope are part of each relationship. An address is not a persistent device identifier. Scope labels S1, S2 etc. are local to the displayed snapshot, not persistent IDs. Exact source references are retained in memory for displayed edges. No new database or graph persistence.

## Filters and layout

Choose a source, optionally enter an exact IP, VLAN, numeric IP protocol, or exact scope (copy the raw scope column). The observation window is relative to the newest matching sampled relationship, not the current time or proof of coverage. A flow qualifies by its last observation; its lifetime counters are not window deltas. Empty fields are unrestricted. Click Search / refresh graph; edits do not alter the prior sample until search. The sample timestamp shows when the result was displayed; refresh for a new sample. A stopped capture is explicitly last-session, not live. Missing stores, source sample budgets, expired/evicted/unclassified flow observations and omitted nodes/edges are reported. Relative age is measured from the latest matching sampled record; it is not elapsed time since now. Historical data may be old even if a displayed age is zero.

Optional **Group outside CIDR** collapses same-family endpoints outside the operator-entered prefix into one outside-prefix node per scope and VLAN. Other families remain individual. This is only a display grouping, not an authorization change or a claim about which endpoints are remote or on the Internet. Original exact endpoints remain in supporting records. Grouped nodes do not stand for one physical device.

The graph uses a deterministic two-column layout with arrows from observed source to observed destination; an endpoint may appear on both sides. TCP edges are solid, other protocols dashed; precise protocol and direction are in the accessible edge table. Parallel/crossing edges may overlap visually; the table is the authoritative displayed edge selector. Select an edge or a node (selects its first displayed incident edge), or select the corresponding table row. Fit, zoom and pan are local visualization controls. No force layout or packet-driven redraw. Model limits: up to 200 rows per source location, eight indexed locations, 1,600 input events, 48 directed edges and 32 distinct scoped endpoint nodes (up to 64 rendered source/destination copies). Ranking is packet count for counted sources, otherwise number of supporting records, then stable key order. Explicit layout omissions are not evidence loss. Source filters may apply after source sampling; no exhaustive query guarantee.

## Evidence and contextual navigation

Choose an exact record from the selector beneath the edge table. The read-only normalized preview contains the source origin, exact source record, clock basis and original endpoint/port or scoped claim. Recheck selected record refreshes the bounded source query and compares both origin and normalized content; changed, expired, missing or unsampled records are refused without substitution. A live flow can change between refresh and recheck. Opening a saved packet first rechecks and then navigates to the existing Traffic view; if the index changes between checks, Traffic can report the record unavailable. Raw bytes and source authenticity are not verified by graph recheck.

Select either original endpoint from the context selector and choose Research software claims by IP or Research retained alerts by IP. This opens the unified explorer with the source and IP prefilled; press Search / refresh there. These are explicit, address-only contextual searches across scopes and time, not identity, vulnerability applicability or causal attribution. Review source scope and time before interpreting results. For historical identity, use the existing scoped asset history. No graph export, arbitrary query language, remote UI or external research request.

Local path, endpoint and scope details are private; unlike the SOC wallboard this view is not redacted. Only use it where displaying private evidence is appropriate. Source queries use the existing bounded read-only paths with cooperative cancellation; slow/unavailable filesystem operations may delay cancellation or closing. Physical responsiveness and rendered cross-platform behavior require qualification.
