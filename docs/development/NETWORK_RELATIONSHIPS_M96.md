<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# M9.6 — Asset relationship and network visualizations (#83)

**Status:** accepted Qt Quick presentation foundation. The desktop currently
has a verified, pin-free enrollment roster, not an operational inventory of
monitored assets, network segments or connections. See [M9.1](ASSET_INVENTORY_M91.md),
[M9.2](ASSET_CORRELATION_M92.md), [M9.3](CONNECTION_TELEMETRY_M93.md), and
[M9.5](PASSIVE_SENSOR_M95.md).

## Assets workspace

Select Assets → Relationships. The top panel is read-only and uses the current
manager-mediated registry and scope summaries. Approved and revoked identities
are separately selectable. A verified empty category differs from unavailable;
no address, segment, session, or relationship is attributed to a registry ID.
Existing enrollment and local telemetry sections and their shortcuts remain.
The scope summary reports only what the lifecycle manager actually publishes.

The registry view reads the existing bounded AGENTS snapshot (maximum 128 IDs).
The new Qt properties are read-only, pin-free, and return empty lists whenever
health or roster validation is unavailable. A distinct readiness property prevents
empty lists being represented as evidence of zero monitored assets. The existing
30-second health/roster polling cadence and authorization remain unchanged;
selection is only an inspector cursor, never a management or monitoring permit.
A registry snapshot is not continuous certificate or session validation.

## Demonstration graph and provenance

The graph is off by default. The operator can explicitly enable a separately
marked demonstration containing fictional examples only; its data are not read
from real adapters, saved, forwarded, or combined with the registry view. The
existing enrollment and telemetry panels below remain real and independent.
The demonstration provides three selectable relationship categories:

| Example | Visual semantics | Inspector semantics |
| --- | --- | --- |
| Direct observation | Solid connector and arrow | Fictional TCP IP metadata, unauthenticated observation; no identity inference |
| Inference | Dotted link label | Fictional numeric CIDR membership; not physical attachment, direction, or authority |
| Unavailable | No connector | No evidence of an identity-to-address link; no relationship asserted |

Documentation-only IPv4 addresses in 192.0.2.0/24 are used. A fictional registry
identity is deliberately not mapped to an address. Source, edge, and destination
controls expose keyboard-selectable details. The view uses platform controls,
text labels in addition to visual cues, theme colors, and no animation or Canvas.
It switches to vertically stacked controls below 820 logical pixels scaled by
text preference. Leaving Assets or disabling the demonstration clears the example
selection; no preferences persist. The real view reports unavailable relationship
information rather than displaying zero relationships or a reassuring empty graph.

## Security and integration boundaries

No additional IPC commands, service permissions, acquisition, external queries,
active scanning, network transmissions, persistence, packet content or credentials
are introduced. Registry IDs are sensitive and remain in the existing authorized
local desktop boundary. The new presentation does not assign identity based on
IP, hostname, prefix, or shared source. The existing M3 monitoring authorization
and M9.2 authenticated correlation rules remain unchanged (TB-01, TB-03 and
KS-NET-001/003/005/032/033/034/035/038/039/040/041 remain applicable).
No new dependency or license obligation is introduced.

## Qualification

- `knetsentry_gui_relationships_runtime`: separate non-sanitized desktop fixture
  with unavailable, verified empty, approved and revoked registry states, real
  manager IPC, read-only registry invariance, no ID or pin in service audit,
  demonstration opt-in, keyboard selection, provenance inspection, compact layout,
  clearing on disconnect and reset on page navigation.
- Existing Qt health model regression checks new read-only properties and the
  unavailable state. Existing sanitized startup/navigation and Qt model tests
  remain mandatory; the new rendered subprocess fixture is not added to the
  sanitizer lane's unqualified external Qt leak scope.
- Run the full local acceptance runner, including five additional Release runs
  of the relationship fixture. Inspect light/dark, keyboard operation, 100/125/150%
  scaling and normal/compact width using the disposable graphical review.

## Remaining #83 scope

A real monitored-asset relationship graph requires a separately authorized,
bounded, freshness-aware manager query contract, actual admitted connection and
segment observations, provenance and explicit confidence, and a stable identity
correlation boundary. No such operational feed is enabled by this increment.
Real graph rendering, larger workload qualification, validated relationship
traversal and deployment monitoring coverage remain outstanding. Do not treat
example edges or a registry identity as real monitored topology.

Maintainer acceptance: 200 local gates, 636 configured CTests, 87 structural
verifiers, nine hosted checks and reported graphical review/merge. Operational
relationship integration remains open.
