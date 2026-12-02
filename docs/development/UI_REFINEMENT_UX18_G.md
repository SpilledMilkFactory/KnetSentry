<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX18-G — Scalable persistent metadata (work in progress)

This partial implementation addresses the transition-history component of UX18-G on the accepted UX18-F baseline. It is not milestone acceptance or a new roadmap increment. The 128-generation ceiling remains intentionally enforced until ownership, integrity and resource bounds are replaced safely.

## Persistent transition history

V1–V3 manifests remain readable. A nonempty legacy transition journal is imported on the next metadata commit or transition. V4 records the transition count and SHA-256 root rather than the entire ordered journal. The generation catalog, pool pins, handoff intent and namespace identity remain in the existing checksummed manifest. Immutable content-addressed pages under `transition-history` bind level and logical offset, contain at most 32 entries or child hashes, and are at most 2200 bytes. The root and all child references are checked, and the last transition must match the active committed slots. The signed 64-bit count bound follows the cursor representation rather than a development-era history ceiling.

Publication uses the existing private descriptor-relative directory, anonymous temporary inode, synchronized file/link and directory publication. New pages precede authoritative manifest publication; an interrupted write cannot make a transition committed without the manifest. Legacy import verifies the prefix; V4 interrupted extension must reproduce exactly the previous root with one appended transition. Metadata-only changes preserve the root. Unreferenced pages are not automatically removed. They are not acknowledged evidence and reclamation remains UX20.

Ordinary V4 appends and single-record lookups traverse only the affected bounded-depth tree path. Native pages are limited to 32 results. Startup verifies all referenced pages with bounded recursion and per-page allocations, but work is linear in history size. Old pages corrupted after startup are detected when accessed (or at next restart); the implementation does not rescan the complete tree before every operation. Existing generation metadata still uses the original bounded monolithic manifest and all retained native store owners.

The local IPC remains bounded at 64 request bytes and 128 volume-response bytes. Signed 64-bit cursors preserve sentinel values and canonical decimal parsing. Slots remain bounded at 128. Desktop notification history remains an eight-entry presentation bound and is not the persistent journal.

## Verification and remaining scope

The native regression imports a synthetic V3 prefix of 4096 transition records, interrupts an actual handoff, recovers transition 4097, commits transition 4098, reads every ordered entry, checks preserved event identity and exact receipt retry, and rejects corrupted/missing referenced pages. The synthetic prefix is not evidence of 4096 real handoffs. The existing health-client regression checks wide cursors and overflow refusal. The existing executable-manager fixture extends its synthetic history to 4096, executes a real rollover via IPC and checks replay after restart. Target execution remains mandatory.

Still outstanding within UX18-G: a scalable persistent generation catalog, bounded historical store ownership and descriptor lifetime, sealed historical integrity anchors, persistent receipt index with crash-safe publication and exact retry, cross-generation query and revision scalability, migration and qualification beyond 128 actual generations, resource/endurance measurement, and review of the existing generation-child enumeration limit. Do not increase generation ceilings as a substitute. The configured-location and session-notification limits are intentionally retained. No destructive evidence retention is introduced. UX18-H, UX19, and UX20 retain their existing scope. Do not merge or accept UX18-G on the basis of transition-only qualification.
