<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX18-G — Scalable persistent metadata (work in progress)

The initial partial implementation addresses the transition-history component of UX18-G on the accepted UX18-F baseline. UX18-G.1 adds the persistent generation catalog. It is not milestone acceptance or a new roadmap increment. The 128-generation ceiling remains intentionally enforced until ownership, integrity and resource bounds are replaced safely.

## Persistent transition history

V1–V3 manifests remain readable. A nonempty legacy transition journal is imported on the next metadata commit or transition. V4 records the transition count and SHA-256 root rather than the entire ordered journal. The generation catalog, pool pins, handoff intent and namespace identity remain in the existing checksummed manifest. Immutable content-addressed pages under `transition-history` bind level and logical offset, contain at most 32 entries or child hashes, and are at most 2200 bytes. The root and all child references are checked, and the last transition must match the active committed slots. The signed 64-bit count bound follows the cursor representation rather than a development-era history ceiling.

Publication uses the existing private descriptor-relative directory, anonymous temporary inode, synchronized file/link and directory publication. New pages precede authoritative manifest publication; an interrupted write cannot make a transition committed without the manifest. Legacy import verifies the prefix; V4 interrupted extension must reproduce exactly the previous root with one appended transition. Metadata-only changes preserve the root. Unreferenced pages are not automatically removed. They are not acknowledged evidence and reclamation remains UX20.

Ordinary V4 appends and single-record lookups traverse only the affected bounded-depth tree path. Native pages are limited to 32 results. Startup verifies all referenced pages with bounded recursion and per-page allocations, but work is linear in history size. Old pages corrupted after startup are detected when accessed (or at next restart); the implementation does not rescan the complete tree before every operation. The V4 format uses the original inline generation catalog; UX18-G.1 moves this catalog into persistent records as described below. All retained native store owners are still open.

The local IPC remains bounded at 64 request bytes and 128 volume-response bytes. Signed 64-bit cursors preserve sentinel values and canonical decimal parsing. Slots remain bounded at 128. Desktop notification history remains an eight-entry presentation bound and is not the persistent journal.

## Verification and remaining scope

The native regression imports a synthetic V3 prefix of 4096 transition records, interrupts an actual handoff, recovers transition 4097, commits transition 4098, reads every ordered entry, checks preserved event identity and exact receipt retry, and rejects corrupted/missing referenced pages. The synthetic prefix is not evidence of 4096 real handoffs. The existing health-client regression checks wide cursors and overflow refusal. The existing executable-manager fixture extends its synthetic history to 4096, executes a real rollover via IPC and checks replay after restart. Target execution remains mandatory.

The intermediate transition candidate passed all 274 target automated gates (29m26s), including executable-manager wide cursor replay, private mount recovery and installed systemd qualification. Manual GUI review and the intermediate commit were reported; no PR or milestone acceptance.

## UX18-G.1 — Persistent generation catalog

V5 adds a generation count and digest root to the checksummed manifest in place of inline generation records. V1–V4 readers remain supported. Fresh bootstrap remains V1–V3; a subsequent metadata commit with a nonempty paged journal converts the catalog to V5. V4 is imported on a subsequent metadata commit, not rewritten merely by opening a store. The existing private `transition-history` directory now stores both kinds of immutable object: generation records and catalog radix pages have distinct format domains from transition pages. Records bind the ordinal, pair identity, role slots, paths and persistent identity bindings. Each record is capped at 8500 bytes; each catalog page uses at most 32 hashes and 2200 bytes. Digest, ordinal, canonical record encoding, page position, expected cardinality and binding mode are checked. Existing path disjointness, ownership and native pair checks remain in force.

The committed manifest remains the publication authority for both roots. New records and pages are synchronized before manifest replacement. A normal rollover appends only the new generation record and its radix path; active projection replacement updates only the last record and its path. Metadata-only commits preserve the catalog when unchanged. Legacy import and verified first-binding migration can rewrite all records. Pending recovery decodes and verifies both catalogs and compares the prior generation prefix under the existing linked-publication rules; a V5 pending publication may not regress to an older inline format. Unpublished objects are retained for later UX20 reclamation, not treated as committed evidence.

The regression creates 34 actual generations (33 rotations), constructs the exact V4 predecessor from real generation metadata, interrupts a V4-to-V5 rollover, reopens and recovers it, crosses the 32-entry radix boundary, verifies compact manifest size, exact retry and stable evidence, and refuses corrupt or missing referenced generation records. This is not qualification beyond 128 generations. The existing actual-manager wide cursor fixture reads and validates the V5 catalog when constructing its synthetic V3 history. Full target qualification remains required.

Current limitations: all retained generation metadata and native stores remain resident; the readiness pass revalidates every catalog record before evidence access, and restart materializes the bounded catalog. Ordinary metadata publication rewrites only the affected radix path, but end-to-end admission, query and recovery are not yet bounded independently of generation count. The 128-generation guard, ID arithmetic guard and 4096 generation-child enumeration bound remain. The historical catalog shares the existing flat private object directory; unreachable records and pages are retained. No older binary can read V5 after publication; use disposable evidence only until milestone qualification. The digest checks defend integrity relative to the committed root, not rollback of the entire trusted state by a privileged actor.

## Remaining planned work packets

- UX18-G.1: persistent generation catalog and V1–V4 migration/publication (candidate).
- UX18-G.2: sealed persistent historical integrity anchors, bounded on-demand historical ownership, safe ID arithmetic and removal of the 128-generation guard and generation-child lifetime bound; demonstrate more than 128 real generations with measured descriptor bounds.
- UX18-G.3: crash-safe persistent receipt lookup and scalable cross-generation search/pending/revision handling; exact and conflicting retry semantics, truthful availability and bounded working memory.
- UX18-G.4: operational manager integration, migration/restart/interrupt/corruption/recovery qualification and resource/endurance measurements; close UX18-G before UX18-H.

The configured-location and session-notification limits are intentional. No destructive evidence retention is introduced. UX18-H, UX19 and UX20 retain their existing scope. Do not merge or accept UX18-G until these software requirements are complete and qualified; none are physical testing deferrals.
