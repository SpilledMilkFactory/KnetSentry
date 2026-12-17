<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Documentation

- [Project status](PROJECT_STATUS.md)
- [Architecture and hardware](ARCHITECTURE.md)
- [Portable policy, capabilities and configuration](PORTABLE_POLICY.md)
- [Current threat model and verification matrix](THREAT_MODEL.md)
- [OCSF-aligned event normalization](EVENT_NORMALIZATION.md)
- [Using the network map](USER_GUIDE.md)
- [Offline synthetic-PCAP demonstration](OFFLINE_DEMONSTRATION.md)

This documentation describes the active portable application. Historical implementation documents remain accessible through repository history.


## RECLAIM-03 operational audit and evidence protection

See [Operational audit, evidence integrity and retention](OPERATIONAL_AUDIT.md) for the current bounded local journal, SHA-256 baselines and import receipts, explicit raw protection, conservative active-incident hold and limitations. Existing privacy/authorization and raw/indexed storage contracts remain. Journal failures are visible; raw automatic deletion is refused if protection state is unavailable. Indexed rows are not individually pinned. Native workstation qualification and SUSTAIN-01–08 remain pending as applicable.


## RECLAIM-04 — scoped asset history

See [Scoped asset observations and relationships](ASSET_HISTORY.md). Separate opt-in local bounded history records new acquisition-scoped discovery/DHCP claims and sampled IPv4/IPv6 communication relationships; no IP-only identity, no routed MAC inference, no retroactive backfill, no automatic product attribution. Exact event-time queries preserve ambiguity and expiry. Existing evidence schemas and approval boundaries remain. Native qualification pending; physical campaign unchanged.


## RECLAIM-05 — authorized local log ingestion

Dashboard **Import and review authorized local logs...** offers bounded, explicitly selected RFC 3164/5424 subset and endpoint security TSV v1 files. Preview separately from durable retention. Source, time and outcome are claims, not verified asset identity or compromise. The separate private `local_logs.sqlite` stores only minimized fields and SHA-256 provenance (4096 rows, 30 days by import time, 200 per page); no raw messages, collection service or new privilege. See [authorized local log imports](LOCAL_LOG_IMPORT.md) for exact format, privacy, resource, time and trust contracts. Detection and unified search follow RECLAIM-06/07. Native desktop and sustained physical qualification remain separate.


## RECLAIM-06 — rule registry and detection policy

See [Defensive rule registry and policy](RULE_POLICY.md). Stable version-1 rule identities, validated temporary enable/disable and bounded threshold overrides apply to saved, live and consented DNS review at defined boundaries. Imported endpoint TSV review derives one finding per explicit qualifying retained claim, with separate source/import times and preview-only normalized provenance. No new collector, storage, privilege or automatic incident; historical alert thresholds remain original. Default behavior and documented time-base differences preserved.


### Unified event explorer

Dashboard provides bounded local cross-source search, typed time/provenance labels, exact source recheck and explicitly approved eligible-page export. See [Unified event explorer](EVENT_EXPLORER.md) for limitations, source budgets and privacy boundaries.

### Local notification center

The global status bar provides bounded local notices, independent read/acknowledge/clear state, rate-limited generic attention and private operational history. See [Notification center](NOTIFICATIONS.md) for source, retention and privacy semantics.

SOC overview, bounded live/retained charts and aggregate-only full-screen wallboard: [SOC dashboard and wallboard](SOC_DASHBOARD.md). Existing acquisition and retention authorization is unchanged.

## RECLAIM-10 — communication graph

See [Observed communication and asset relationships](COMMUNICATION_GRAPH.md) for directional samples, filters, graph bounds, evidence recheck and contextual address searches.


### Investigative timeline

[Investigative timeline](INVESTIGATIVE_TIMELINE.md) provides chronological sampled lanes, synchronized evidence selection, separate occurrence/receipt/untimed clocks and exact related record navigation without new acquisition, identity joins or causal inference.

### Workspace and accessibility

[Portable workspace and accessibility](WORKSPACE.md) describes Dashboard presets, persistent presentation preferences, split investigation panes, wallboard sizing and keyboard/reduced-motion behavior.
