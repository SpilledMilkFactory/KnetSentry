<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# RECLAIM-02 — OCSF-aligned evidence projection

## Contract and pin

Reclaims the typed, Qt-independent mapping and provenance objectives of historical
[M6.2 #52](https://github.com/SpilledMilkFactory/KnetSentry/issues/52) and
[PR #200](https://github.com/SpilledMilkFactory/KnetSentry/pull/200/files).
The old KSTD/agent envelope, receipt and enrollment infrastructure is retired.
The schema reference remains [OCSF 1.4.0](https://github.com/ocsf/ocsf-schema/tree/v1.4.0)
with **KnetSentry mapping revision 1**. See the pinned base event, category and
class definitions in that release. The local format is `knetsentry-ocsf-aligned`:
`projection` is a partial OCSF-aligned classification/attribute subset;
`knetsentry` contains source-specific provenance and extensions. It is **not**
a complete conformant OCSF event, validated OCSF JSON, a threat assertion or a
security-control disposition. No upstream schema files or dependency bundled;
no runtime network lookup. A future schema upgrade requires mapping review and
regression qualification. No CVE is mapped as an observed exploit or finding.

`ks::events` in `src/normalized_event.hpp` provides typed lazy adapters and a
variant payload. Callers provide the authorized source and its original evidence
locator. It does not authorize capture, authenticate identity or establish
integrity. No ingestion worker, event database, automatic export, new privileges,
packet payload copy or per-packet JSON persistence. Existing stores remain the
authorities. The adapters do not invoke a parser on arbitrary input files or
scan networks. Future Event Explorer and timeline can consume the same API.

## Supported mapping and retention

| Source | Category/class | Activity | Clock basis | File export |
| --- | --- | --- | --- | --- |
| Saved packet | 4/4001 Network Activity | Unknown | capture UTC, exact microseconds retained | eligible |
| Live packet | 4/4001 | Unknown | capture UTC, exact microseconds retained | no |
| Flow | 4/4001 | Unknown | session-relative first/last, no epoch assumed | no |
| Consented DNS header | 4/4003 DNS Activity | Unknown | session-relative | no |
| Supported HTTP/TLS segment hints | 4/4001 | Unknown | session-relative | no |
| Saved computed finding | 2/2004 Detection Finding | Unknown | last observed capture time; first retained | no |
| Live transport alert | 2/2004 | Create (1) | session-relative plus derived UTC if possible | no |
| DNS-derived live alert | 2/2004 | Create (1), only with separate consent supplied to core | relative/derived | no; GUI refuses this class |
| Persistent transport alert | 2/2004 | Create (1) | session-relative plus derived UTC | eligible |
| Saved asset snapshot | 0/0 Base extension | Unknown | snapshot clock; separate last response if known | eligible |
| Historical software/service claim | 0/0 Base extension | Unknown | observation clock | eligible |
| Retained incident transition | 0/0 Base extension | Unknown | operator/system clock, sequence | eligible |
| Saved capture checkpoint | 0/0 Base extension | Unknown | checkpoint clock | eligible |

`type_uid = class_uid * 100 + activity_id`. Unknown status and severity IDs
are zero; no severity/confidence, allow/deny, handshake, delivery, authentication
or compromise outcome is invented. OCSF fields requiring facts not present in
our sources remain absent. Asset/service claims do not qualify as full device or
software inventory events. An incident state is an operator decision rather
than an independently verified incident finding. `Base extension` is the
explicit fallback, not a new upstream OCSF class. DNS question type/response/base
RCODE are reported header information, not independently verified DNS outcome.
No source receipt timestamp exists for these projections; none is invented.

## Provenance, boundaries and limits

Origin is the tuple `(source_kind, scope, record)`, not a globally unique
packet number. A saved packet records the selected local index path, shard ID,
PCAP segment and record ordinal. A live packet uses capture-session identity
plus live consent/view generation and temporary packet ID. Flows and application
observations use capture-session UUID and source-local IDs. Live alert evidence
retains original accepted ordinals and constituent examples. A saved finding
uses the selected index and a composite snapshot reference (rule, examples,
endpoints, VLAN, count and time); this is computed rather than a durable alert.
Persistent alert identity includes store, capture session, original alert ID
and row key; supporting details remain in the original row. A transition also
includes its own sequence. Asset snapshots use the logical LAN inventory scope,
address and saved snapshot time. Software claims use the logical scoped MAC
inventory key and immutable observation ID. Existing inventory/claim readers
merge configured storage locations; the logical locator does not identify an
exact physical shard. A capture checkpoint uses the session UUID and checkpoint
time. Asset/checkpoint/flow records represent replaceable snapshots, not an
append-only event journal. Current snapshot availability is not guaranteed once
source retention, deletion, relocation or reset occurs. No hashing or cross-store
stable identity claim is made here; RECLAIM-03/04 address those foundations.

VLAN zero is observed untagged, not a native VLAN number. Preserve IPv4 versus
IPv6 and optional transport ports; never map missing ports to zero. Flow A/B
are canonical endpoints, **not** client/server or initiator/responder; directional
packet and IP-byte counts and observed TCP flag unions remain native fields.
Saved findings with multiple destinations omit the unknown example destination.
Preserve exact source capture microseconds and millisecond conversion; session
clock is not epoch. When an alert has a session start, overflow-safe derived UTC
is explicitly labeled, not a capture timestamp. All timestamps remain subject to
clock error. No clock correction or fabricated receipt time.

Validation rejects malformed/bounded input (including invalid UTF-8, empty
locators, oversized text, invalid IP-family pairing, VLAN/port/protocol bounds,
invalid session IDs, reversed time, unsupported source or rule, invalid incident
sequence and unconsented application data). Origin text is capped at 4096 bytes,
saved segment at 512 bytes, software fields at 256 bytes, asset name/manufacturer
at 1024 bytes. JSON escapes control characters, quotes and backslashes; no
truncated identifier is silently substituted. Integers are written in decimal
without floating-point conversion; downstream readers should preserve 64-bit
integers. Native counts have their source semantics, not generic OCSF event
count. Original free-form evidence, raw payloads, DNS names/answers, DNS-SD
free-form reports and HTTP/TLS summaries are not copied. The normalizer does
not claim it verifies the contents of the underlying stores.

## Using previews and explicit export

- Traffic: select a saved/live packet, then **Preview normalized packet...**.
  Saved packets are re-read from the selected available index before preview;
  live rows must still be in the current consented sample/generation.
- Traffic → View current flows / Protocol metadata: select a current row and
  preview its normalized flow/protocol observation. Rows no longer in the
  bounded sample cannot be selected for normalization. Protocol metadata
  requires existing consent; names and free-form summary are omitted.
- Alerts: preview a selected saved finding or live transport alert. DNS-derived
  live alerts are deliberately refused by the UI because it does not establish
  the separate metadata consent proof at that entry point.
- Alerts → history: select a retained transport alert or select one of its
  retained incident transitions. Existing incident state is unaffected.
- Network: right-click a device → **Preview normalized saved asset...**. Reads
  the last retained inventory snapshot for that address and LAN, not a claim
  about the currently selected device. Services → historical software viewer
  offers the retained software-observation preview.
- Dashboard → recent capture sessions: choose a normalized saved checkpoint;
  active saved checkpoint is not live status. Optional counters stay absent.

An eligible retained summary may be exported after separate default-No approval
and explicit selection of an existing directory. Unique `knetsentry-event-*.json`
files contain one local envelope with a trailing newline, with owner-only
permissions where supported. No overwrite or upload. Preview-only sources
cannot use this writer. The exported copy is outside the automatic source
retention policy; protect or delete it separately. It may disclose addresses,
MAC/hostname claims, scoped identities, local paths and defensive findings.
A forced process termination may leave a partial file; there is no crash-atomic
or cryptographic evidence guarantee. The selected directory itself must not be
a symlink; ancestor changes, local hostile users and OS-specific ACL semantics
remain outside this guarantee. Never publish real exports with CI artifacts.

## Qualification

The existing `traffic_core` regression exercises typed positive and negative
mappings, version, source key separation, time conversion, IPv6/VLAN, missing
fields, flow direction, consent/redaction, bounded text and escaping. Existing
`map_refresh` adds synthetic saved/live packet and retained-history preview,
JSON parsing and unique file export/temporary-event refusal checks. No extra
named CTest or repeated execution is required. Full workstation acceptance and
rendered NORM-01/02 are required before merge. Physical resource measurements
remain in the existing SUSTAIN campaign. This is a foundation, not the unified
Event Explorer, audit journal, rule registry, notifications or timeline.


## RECLAIM-06 — rule registry and detection policy

See [Defensive rule registry and policy](RULE_POLICY.md). Stable version-1 rule identities, validated temporary enable/disable and bounded threshold overrides apply to saved, live and consented DNS review at defined boundaries. Imported endpoint TSV review derives one finding per explicit qualifying retained claim, with separate source/import times and preview-only normalized provenance. No new collector, storage, privilege or automatic incident; historical alert thresholds remain original. Default behavior and documented time-base differences preserved.


### Unified event explorer

Dashboard provides bounded local cross-source search, typed time/provenance labels, exact source recheck and explicitly approved eligible-page export. See [Unified event explorer](EVENT_EXPLORER.md) for limitations, source budgets and privacy boundaries.
