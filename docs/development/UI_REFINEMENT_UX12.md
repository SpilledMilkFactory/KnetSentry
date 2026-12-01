<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX12 — Approved split-store event investigation

UX11 scoped acceptance: 254 local PASS, zero failures/skips/blocks; nine hosted
checks on `c6fbf0a`, manual review and merge reported. Sustainable retention is
still outstanding. UX12 accepted within implemented scope (255 local PASS, nine hosted checks and merge reported); see [UX13](UI_REFINEMENT_UX13.md). This increment adds scoped event investigation without
claiming the entire operational SIEM is complete.

## Manager-owned event access

An explicitly approved existing split store now provides the existing bounded
`KSIPC/1 EVENTS` interface via its manager. The same protocol serializer,
strict query decoder, eight-record pages, exact filters, revision/session
checks and response cap apply to both backends. No direct desktop database
access or raw evidence endpoint is introduced. Same UID/GID peer credentials,
persistent audit and authorization before response remain mandatory (TB-05,
TB-07, I-01, I-21, TH-010, TH-011, TH-033). The manager validates the paired
SQLite projection against committed raw evidence before returning summaries;
only indexed records are visible. Pending records, raw rows, binding and
cursor contents are excluded. Failed integrity/location checks return a
non-success response without rows. The split and legacy stores are mutually
exclusive. No alerts, detection or device composition is enabled in split mode.

## Use

Follow [UX10](UI_REFINEMENT_UX10.md) for administrator approval and initialization.
Launch the non-root manager with `--approved-storage-file ABS_FILE --ipc-dir
ABS_DIR --audit-dir ABS_DIR`. This is query-only with respect to evidence
admission/indexing; a previously interrupted raw head may still be recovered
on opening under the existing native contract. Add `--index-pending yes` for
UX11 processing, and supply an authorized ingress profile and registry only
when intended. To inspect events, launch the desktop under the same UID/GID
with `--ipc-dir ABS_DIR` (directory, not the socket). Existing Events,
Dashboard stored event summaries use the same protocol. Investigations offers
an explicit **Refresh events only** action; it uses the validated event page
without requesting alerts and shows that alerts were not requested. Combined
Events + Alerts still requires both valid same-session pages and never falls
back silently. Alert and full coverage information remain unavailable in split mode.
Do not enable `--operational-health` for split mode. Explicit refresh and stale
snapshot behavior remain unchanged. Normal desktop-owned manager and installed
launcher are unchanged. A new manager session invalidates prior continuation.

## Verification

Extend M6.8 explorer native tests to exercise equivalent ordering, pagination,
filters, stale revision/session, pending exclusion, malformed responses and
index location refusal on split storage. Reopen the pair and verify search.
Extend the isolated UX11 ingress fixture to query actual manager IPC, prove
classified summaries, exact filtering, authorization audit, denial of a foreign
UID and malformed query, evidence byte invariance, and stale restart continuation.
The reopened manager has neither ingress nor pending indexing enabled.
The isolated fixture additionally runs the actual desktop offscreen against the
reopened split store, using the Events only action, chronology, detail selection
and navigation clearing. Native event-only chronology rejects duplicate IDs and
failed integrity status. Existing combined timeline tests remain unchanged.

## Limitations

The split backend validates its SQLite projection against the raw store and
reconstructs bounded in-memory summaries; it is not yet a scalable direct SQL
query engine. Current record limits and raw retention are unchanged. GUI-driven
administrator submission, installed activation, cross-boot renewal, sustainable
retention, full packet spool, detection/alert/device composition, physical
qualification, audit continuity and endurance remain outstanding. No direct
payload access, raw deletion, new capture permissions or monitoring authority
are introduced. M10 remains deferred pending operational completion.
