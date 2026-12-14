<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Scoped asset observations and relationships (RECLAIM-04)

This is a local, bounded observation history, not a physical-device registry. It does not merge assets by IP or MAC or establish ownership, installed software, compromise, or full LAN coverage. No new network traffic, privileges, dependencies or external services are introduced. Existing discovery, capture, DHCP and service inspection approvals remain independently required.

## Consent and sources

Dashboard **Retain scoped asset observations on newly approved activity (local disk)** is off on each launch. Request it before separately approving discovery, capture, DHCP import or selected-device inspection. Unchecking stops additional collection and discards pending discovery claims (reported as a gap); it does not erase retained rows. Re-approval is required for discovery/capture. Old inventory, earlier PCAPs, existing DHCP snapshots and software observations are not backfilled. Existing retention and capture settings are unchanged.

| Source | Retained claim | Time / limitation |
| --- | --- | --- |
| Neighbor cache | IPv4, reported MAC, acquisition scope | Cache read time, not learned time; one point per unique claim per sweep |
| Local OS interface | Own IPv4/MAC | Point observation, not verified device identity |
| Authorized DHCP export | IPv4, reported MAC, expiry | Import time, not lease start; no hostname or client ID |
| TCP response | IPv4 and scope | Reachability observation, no MAC inferred |
| Passive flow sample | Canonical A/B IP endpoints, observed VLAN, IP protocol and direction bits | First/last observed session-relative times converted using a session wall-clock anchor; not a connection or packet record |
| Saved software observation | Address, scope and source-local locator | Existing recorded observation time; locator includes original store, ID and scoped key; no new binding or product assertion |

Discovery uses exact interface name/index/MAC/local IPv4/prefix in an opaque D: key. Capture uses a separate C: key containing the management context, actual receive or bridge interface context, mode and approved IPv6/additional scopes. Identical context reused on another network may be indistinguishable; interface changes may split observations. Discovery context VLAN 0 is not proof of an untagged frame. Capture VLAN 0 means observed untagged. IPv6 and tagged capture relationships are retained, but no independent MAC binding is available for them. Never associate a routed endpoint with the gateway or next-hop MAC. No automatic join between D: and C: keys.

## Query and association policy

Dashboard **View scoped asset history and relationships...** or Network card context menu opens the offline viewer. Search by exact scope, address (either endpoint for flow), MAC claim, VLAN/context and inclusive UTC time. Select a row and choose **Query selected event time** to set exact context and time; the MAC filter is cleared to avoid hiding conflicts. Rows are newest inserted first, not globally event-time ordered. Each page has up to 200 rows. Earlier observations only: a flow snapshot whose last time is later than the query is omitted, even if first time is earlier. Future software or lease observations never fill an earlier gap.

Only exact discovery scope + IPv4 + context 0 + unfiltered MAC + complete first page permits a candidate assessment. ARP/local OS/no-expiry DHCP hints expire after five minutes; finite DHCP claims expire at the reported expiry, exclusively. A single retained candidate is not verified identity; overlapping different MACs are a conflict, not a merge. No candidate is not proof of absence. Same MAC at several addresses, including randomized/duplicated MACs, does not join those addresses. A partial page cannot produce a positive association. Sample loss and retention can hide conflicts even in a complete retained page. Capture and software references are never identity claims. Existing vulnerability research still requires explicit historical product selection. No automatic alert-to-packet, packet-to-MAC or vulnerability assignment is performed.

## Storage, resource limits and recovery

`KnetSentry-data/asset_history.sqlite` (application ID 1263741256, schema 1) is separate from existing evidence, created only on a successful requested write path. New Linux file mode 0600. Transactional append, exact-row deduplication, 4096 rows newest by insertion, 30-day age based on last observation, 1024 rows per write, 200 per display page; SQLite main DB page budget 8192 (normally 32 MiB with 4 KiB pages; rollback journal and filesystem overhead extra). Prune at append and existing periodic maintenance when present. No additional per-packet disk writes. Discovery batches flush at existing lifecycle checkpoints; capture samples at existing approximately one-minute checkpoints and stop, up to 200 retained flow rows. Repeated snapshots may overlap, so never sum them as unique flows/bytes. No continuous relationship reconstruction, verified first-ever/last-ever history, or durable pending queue. Refused/incomplete batches are reported; gaps may also result from capture loss, sampling, expiry, retention, clock changes or unsupported sources. Existing free-space reserve remains. Unavailable stores do not imply clean assets. No new daemon.

The history contains private network addresses, MACs, interface names, scopes, source locators and timestamps. It omits payload, DNS names, DHCP hostname/client ID and credentials. Do not publish it. Clear retained history only with collection off and explicit confirmation; this deletes the separate observation rows, not original traffic, software, inventory, incidents, raw evidence or prior exports. It is not a forensic secure-erasure guarantee. Retention and incident protection from RECLAIM-03 are unchanged; this history is not individually pinned.

Portable core and standalone SQLite qualification cover candidate/conflict/expiry isolation, IPv6 VLAN edges, no MAC inference, transactional refusal, pagination, quota and clear. Native desktop acceptance, rendered qualification and physical sustained operation are separate gates. SUSTAIN-01–08 remain deferred.
