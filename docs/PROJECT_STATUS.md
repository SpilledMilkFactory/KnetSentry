<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# Project status

**Accepted baseline: UX20-F sustained local evidence retention and capacity reuse (scoped; PR #291 merged), including the accepted LIVE6D.6, UX18 and UX19 local-drive foundations. Positive physical agent delivery and final LIVE6 sign-off remain outstanding.**

**Current checkpoint: UX20-A, B.1, B.2, B.3, C, D, E and F accepted within the local software scope. Documentation closeout complete in supplied source. [LIVE7](development/LIVE_LAN_PACKET_METADATA_LIVE7.md) is accepted for isolated authorized LAN IPv4 metadata acquisition (PR #292). [LIVE8](development/LIVE_NETWORK_EVIDENCE_LIVE8.md) is accepted for explicit manager-owned packet admission and indexing (PR #293). [LIVE9](development/LIVE_NETWORK_VISIBILITY_LIVE9.md) is accepted (PR #294); capture accounting, addressless/coordinated sensors, ARP, scoped IPv6/NDP, single-tag VLAN provenance, bounded IPv4/IPv6 discovery, service greeting signatures and distinct host coverage are implemented within documented limitations. [LIVE10](development/LIVE_DEVICE_INTELLIGENCE_LIVE10.md) is in development (initial routine qualification and nine hosted checks passed; PR #295 open); the three-commit intermediate revision passed routine acceptance and nine hosted checks. The completion candidate adds an incrementally maintained retained-index catalog, immutable publication paging and detailed historical peer/protocol/port/minute breakdowns; full target qualification remains pending. See the [LIVE/THREAT roadmap](development/LAN_THREAT_ROADMAP.md) before resuming M10/M11. Network filesystem evidence storage remains deferred and refused. Physical endurance and release qualification remain outstanding.**

LIVE8 target full storage checkpoint completed 2026-12-05T07:25:14Z: 291 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 0 DEFERRED_CHECKPOINT, 682 distinct CTest/preset executions, maximum one per test/preset, installed-manager equality and live systemd. Maintainer reports GUI review, nine successful hosted checks and merge of PR #293. Physical LAN deployment remains outstanding.

LIVE7 target acceptance completed 2026-12-05T03:57:01Z (46m39s): 289 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 131 structural verifiers, 682 distinct CTest/preset executions, maximum one per test/preset, actual isolated foreign-unicast packet acquisition and confinement, installed manager equality and live systemd. Maintainer reports manual GUI review, nine successful hosted checks and merge of PR #292; the supplied screenshot shows the successful checks on `bf72e9e`. Physical LAN deployment remains outstanding.

Final UX20-F target acceptance completed 2026-12-05T01:52:27Z (46m30s): 287 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 130 structural verifiers and 682 distinct CTest/preset executions, maximum one per test/preset; all seven build presets, mounted local storage fixtures, installed manager equality and live systemd passed. Maintainer reports nine hosted checks on `1d51b4d` and merge of PR #291. The full ext4, NTFS-3G, FAT32 and exFAT retention-enabled workloads recovered 245,760, 24,576, 15,360 and 73,728 raw available bytes respectively, including restart and exact receipt reconciliation. See [UX20 final acceptance and measurements](development/UI_REFINEMENT_UX20.md#final-ux20-acceptance--2026-12-05-utc). These finite tests establish evidence-space reuse, not indefinitely bounded authority metadata. Retention remains disabled by default. Earlier candidate/failure descriptions are historical.

Network storage is not supported for evidence selection, preview or writing. The scoped NFSv4 authority and network capability fixtures are removed from active code and qualification, not declared passed. The previous NFSv4.1 attempt mounted two clients, passed forward publication and record locking, but failed reverse visibility with EREMOTEIO (121); root-squash, scoped authority and restart qualification were not reached. NFSv4.2, NFSv3, SMB/CIFS and configured network integration remain unqualified. No kernel or server change is required for local-drive development. Local native/direct driver verification and LAN monitoring are unchanged. Historical UX19.3 entries below describe earlier revisions only. The deferral revision has completed target acceptance and hosted checks; see the final closeout record below.

UX19.2 including direct NTFS-3G accepted (2026-12-03 UTC): final timing corrective target ran 39m06s, 286 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 682 distinct CTest/preset executions. The run began on `da2d436` with the nine corrective source files modified; the maintainer reports final `6a54bdd` hosted checks (9/9), visual review and merge. Actual direct NTFS-3G/FAT32/exFAT executable desktop/manager and authenticated operational workloads passed with 160 unique reconciled records each, verified rollover/recovery and cleanup. Debug GUI navigation p95 156.845/150.134 ms (scales 1.0/1.5), sanitizer-core-only split storage 63.14 s, installed systemd passed. Earlier candidate/failure entries below are historical, not remaining local-driver software requirements. Physical qualification remains outstanding. See [UX19](development/UI_REFINEMENT_UX19.md).

UX19.3-A adds a read-only network mount metadata profile (not writer approval), bounded option parsing, mounted network automount topology recognition only for metadata, early remote writer-preview refusal, and a disposable two-view capability probe with local controls. Actual isolated NFS/Samba servers, remote lease/durability/reconnect and blocking-I/O containment, configured manager integration and final operational qualification remain required. No production network allowlist change.

UX19.3-A accepted on `9dcb995` (2026-12-03 UTC): 287 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 682 distinct test/preset executions, 38m18s; local network capability controls, inherited actual direct local drivers and installed systemd passed. Maintainer reports hosted checks, GUI review and merge. Stage B first candidate adds explicit scoped NFSv4.1/4.2 immutable object publication with a persistent owner token and writable-file server-visible lock, preserving the native direct authority's atomic raw/head commitment. Two independently provisioned client network/UTS namespaces, a private Ganesha export, distinct native control and server ext4 backing, clean restart/remount, and independent server-side reconciliation are mandatory target fixtures. NFSv3 NLM/statd, live outage/lock reclaim fencing, full raw/indexed pair and configured manager/Settings integration remain outstanding. No network production selection enabled.

Combined configured direct integration target acceptance (2026-12-03 UTC): 282 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED (29m10s), 682 distinct test/preset executions, complete analysis/sanitizer/Clazy matrices, actual NTFS-3G/FAT32/exFAT configured rotation/reconstruction/remount and installed systemd passed. Final qualification candidate adds a real desktop/manager and two-sender TLS workload on each direct driver, with actual capacity pressure, missing-media/substitution refusal, abrupt restart, independent committed-authority and raw/index/IPC reconciliation and protected disposable fixture cleanup. Existing native workload remains mandatory; no production changes or new CTest registrations. See [UX19](development/UI_REFINEMENT_UX19.md).

Final operational preflight (maintainer report): independent authority and projection verifier checks and all three actual-driver read-only preview, missing unbound destination refusal, rendered Settings handoffs, history, restart and committed authority checks passed. The separate authenticated workload stopped before receipt delivery on each driver because its live reader assumed V5 rather than the production initial bound V3 inline manifest. Corrective candidate normalizes the single-generation V3 bootstrap only before the first committed handoff; final reconciliation requires V5. Full actual authenticated workload, final visual/CI acceptance and UX19.3 remain pending. See [UX19](development/UI_REFINEMENT_UX19.md).

The corrected target fixtures passed actual NTFS-3G, FAT32 and exFAT configured direct rotation, reconstruction, detached-media refusal, remount receipt continuity and inherited native-container checks. The subsequent full run stopped during linux-analysis compilation (2m00s; 5 PASS, 1 FAIL, 2 SKIPPED, 0 BLOCKED): clang-analyzer-core.DivideZero at the fragment-size division and clang-analyzer-unix.StdCLibraryFunctions at the named-publication fstat. Explicit throwing branches now guard failed capacity queries, zero fragment size, read-only mounts and negative descriptor acquisition; the named-publication reopen is explicitly checked before using the descriptor. No analyzer suppression or policy relaxation. A test-only zero-fragment-size injection requires unavailable activation with both evidence directories empty; inherited named-publication and recovery tests remain. The same structural verifier and existing split-storage CTest require the new marker. Full target analysis and acceptance remain mandatory (129 structural verifiers, 682 test/preset combinations, 282 gates, maximum one execution per named test/preset). Actual configured-driver results refer to the preceding fixture revision; final executable-manager/desktop and authenticated operational qualification remain outstanding. UX19.3 held. See [UX19](development/UI_REFINEMENT_UX19.md).

Direct Object Authority accepted: target 282 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED (28m41s), 682 unique test/preset executions, actual NTFS-3G/vfat/exFAT direct object preparation and authority remount, installed systemd, maintainer-reported GUI review, hosted checks and merge. Scoped split-pair integration adds atomic raw/head commitment, independent direct/native roles and projection publication; configured manager/catalog and Settings integration still outstanding. See [UX19](development/UI_REFINEMENT_UX19.md).

The portable direct-pair corrective passed 282 local gates, 682 single-execution test/preset combinations (30m14s), actual three-driver pair and container qualification and installed systemd. Maintainer reports corrective commit pushed; merge not asserted. Configured direct integration introduces trusted native parent/generation authority directories, tagged marker-based bindings, mixed-role handoffs, sealed leases, recovery and desktop candidate selection. Final actual-driver configured and executable-manager/desktop qualification remains pending. See [UX19](development/UI_REFINEMENT_UX19.md).

UX19.2 native container accepted: target log 282 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED (27m21s), 682 unique test/preset executions, actual FAT32 and exFAT native containers and installed systemd qualification, maintainer-reported GUI review, hosted checks and merge. Maintainer requires direct NTFS-3G/FAT32/exFAT directory storage before UX19.3. The direct immutable object and native authority component is an intermediate implementation; no operational allowlist change. See [UX19](development/UI_REFINEMENT_UX19.md).

UX19.1 combined NTFS-family continuation accepted (target log 2026-12-03 UTC): 281 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED (27m55s), 682 unique test/preset executions; actual NTFS3, legacy read-only refusal, NTFS-3G native container publication/remount and verified teardown, installed systemd, nine hosted checks on `9724fff`, GUI review and merge reported. Direct NTFS-3G remains unsupported. UX19.2 adds protected FAT32/exFAT-backed native container qualification; direct FAT writes remain refused. Actual target fixture pending. See [UX19](development/UI_REFINEMENT_UX19.md).

UX19 initial and corrective accepted (2026-12-02 UTC, hosted checks on `595751e`): 279 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED (27m10s), exactly 682 named CTest/preset executions; actual ext4/XFS/Btrfs/F2FS matrix, isolated systemd parser, installed systemd, GUI review and merge reported. The initial UX19.1 revision added the kernel NTFS3 named-publication candidate before actual driver qualification. The focused actual NTFS3 fixture formatted and mounted its disposable image but failed during initial split-store activation. Linux NTFS3 does not supply inode counts in statfs; reproducing that all-zero inventory with the original policy produces the same activation refusal. The corrective candidate permits only this unspecified inventory for NTFS3, preserves real capacity checks, and adds regression/fixture diagnostics. Actual driver qualification was required and subsequently passed as recorded below.

UX19.1 NTFS3 corrective accepted (2026-12-02 UTC): 280 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED (27m44s); 682 test/preset executions, actual NTFS3 publication, handoffs and remount, installed systemd, maintainer-reported GUI review, hosted checks and merge. Legacy Linux 7.0 `ntfs` alias is read-only when present. NTFS-3G 2022.10.3 does not provide the required atomic replacement contract, and FUSE statfs lacks a stable filesystem ID. The candidate qualifies an externally provisioned fixed-size native ext4 container on an explicitly mounted NTFS-3G volume, not direct FUSE writer support. Actual alternative fixture and acceptance of its scope remain outstanding. See [UX19](development/UI_REFINEMENT_UX19.md).

UX19.1 NTFS-family continuation corrective: focused target preview, actual direct NTFS-3G refusal, legacy read-only refusal and all three inner ext4 operational phases passed; final outer loop association remained after detach request. Bounded association-specific teardown now handles deferred detach and retains images on uncertainty. Complete actual fixture and target acceptance remain pending. Direct NTFS-3G writing remains unsupported.

UX19 initial target qualification (2026-12-02 UTC): 260 PASS, 1 FAIL, 6 SKIPPED, 0 BLOCKED (38m07s). All seven builds and CTest configurations passed; unrelated installed XFS scrub unit parser diagnostics blocked remaining privileged fixtures. Corrective parser isolation and the maintainer-directed one-execution-per-test/preset cap are implemented; actual native matrix and final target qualification subsequently passed as recorded above. See [UX19](development/UI_REFINEMENT_UX19.md).

UX18-H and overall UX18 operational software closure accepted (2026-12-02 UTC; hosted checks on `fc32a16`): 276 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 42m19s; nine hosted checks, GUI review and merge reported. Two independently authenticated senders drained 160 distinct receipts, with conflicting receipt retained, exact raw/index/IPC reconciliation, lost-ACK restart, manual and automatic handoffs and degraded recovery (182.899s; sampled FD 4/20 and RSS 1256/14196 KiB). Strict history-dependent verification and deferred physical deployment/media/endurance remain documented limitations, not claims of arbitrary-history throughput or universal hardware qualification. See [UX18-H](development/UI_REFINEMENT_UX18_H.md) and [UX19](development/UI_REFINEMENT_UX19.md).

UX18-G maintainer acceptance (2026-12-02 UTC, hosted checks on `51e72ad`): 274 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 39m06s; nine hosted checks, manual GUI review and merge reported. The extended target manager fixture passed 131 actual generations, 127 additional handoffs (23.176s), sampled FD 12/12 and RSS 11820/11832 KiB. Strict admission readiness and explicit complete-history verification still traverse retained history; this is not a constant-time admission guarantee. H evaluates sustained delivery under the existing integrity contract.

UX18-G.3 maintainer qualification (2026-12-02 UTC): 274 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 38m18s; manual GUI review and intermediate commit reported, no PR. No G.3 corrective patch is required. Remaining G.3 engineering is included in G.4.

UX18-G.2 maintainer qualification (2026-12-02 UTC): 274 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 39m35s; manual GUI review and intermediate commit reported, no PR. G.3 extends the catalog with cumulative receipt roots and counts; see the [UX18-G roadmap](development/UI_REFINEMENT_UX18_G.md).

UX18-G.1 maintainer qualification (2026-12-02 UTC): 274 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 29m20s; manual GUI review and intermediate commit reported, no PR. G.2 introduces sealed catalog records and scoped historical access; see the [UX18-G roadmap](development/UI_REFINEMENT_UX18_G.md).

UX18-G intermediate maintainer qualification (2026-12-02 UTC): 274 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 29m26s; manual GUI review and intermediate commit reported. No PR or milestone acceptance. UX18-G.1 introduces V5 persistent generation metadata; see the [UX18-G roadmap](development/UI_REFINEMENT_UX18_G.md).

UX18-F maintainer acceptance (2026-12-02 UTC; hosted checks on `79ea3c1`): 273 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 26m32s; actual private mount recovery and installed systemd qualification passed; nine hosted checks, manual GUI review and merge reported. See [UX18-F](development/UI_REFINEMENT_UX18_F.md). See [UX18-G](development/UI_REFINEMENT_UX18_G.md) for the partial transition candidate and unresolved scope.

UX18-E maintainer acceptance (2026-12-02 UTC; hosted checks on `116923b`): 271 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 27m18s; nine hosted checks and manual review/merge reported. UX18-F adds verified filesystem/directory binding, degraded manager operation, read-only rollover and derived index reconstruction. See [UX18-F](development/UI_REFINEMENT_UX18_F.md). Remaining planned UX18 work: UX18-G scalable persistent metadata; UX18-H sustained concurrent authenticated ingestion and operational closure; then UX19 filesystem compatibility and UX20 sustainable retention.

UX18-D maintainer acceptance (2026-12-02 UTC; hosted checks on `aa30487`): 269 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 26m56s; nine hosted checks and manual review/merge reported. UX18-E introduces durable intent, ordered transition replay, initial establishment recovery, direct-layout rotation, emergency capacity reserve and explicitly provisioned desktop ingress. See [UX18-E](development/UI_REFINEMENT_UX18_E.md).

UX18-C maintainer acceptance (2026-12-02 UTC; hosted checks on `a81dbe9`): 266 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 30m53s; nine hosted checks and manual review/merge reported. UX18-D recovers verified linked pending head/index images, queues manual switches during indexing, and adds isolated distinct-device automatic rollover qualification. See [UX18-D](development/UI_REFINEMENT_UX18_D.md).

UX18-B maintainer acceptance (2026-12-02 UTC; hosted checks on `a8eb166`): 265 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 26m49s; nine hosted checks and manual review/merge reported. UX18-C adds pending active index relocation, verified manifest replacement recovery and pre-publication capacity handling. Complete runtime and remaining recovery qualification remain outstanding. See [UX18-C](development/UI_REFINEMENT_UX18_C.md).

UX18-A maintainer acceptance (2026-12-02 UTC; hosted checks on `05fef1e`): 263 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 27m15s; nine hosted checks and manual review/merge reported. UX18-B connects normal desktop startup and verified primary switching to the volume manager; pending-index relocation, complete crash recovery, live ingress qualification and physical testing remain outstanding. See [UX18-B](development/UI_REFINEMENT_UX18_B.md).

UX18 native candidate maintainer acceptance (2026-12-01 UTC; hosted checks on `bf19575`): 261 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 27m13s; nine hosted checks and maintainer-reported manual review and merge. Native candidate scope only. UX18-A connects an explicitly configured volume manager to the native owner and IPC, including bounded rotation and recoverable canonical pending manifest extensions. Normal desktop integration, pending-index relocation and physical qualification remain outstanding. See [UX18-A](development/UI_REFINEMENT_UX18_A.md).

UX17 maintainer acceptance (2026-12-01 UTC; hosted checks on `9de139a`): 260 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 27m10s; nine hosted checks, GUI review and merge reported. UX18 groups former UX16-D/E/F/G; native manifest, rotation, receipt and cross-generation query candidate delivered, but manager/desktop integration and physical crash/overflow qualification remain outstanding. UX19 is expanded operational filesystem compatibility; UX20 is sustainable retention. See [UX18](development/UI_REFINEMENT_UX18.md).

UX16-A/B/C maintainer acceptance (2026-12-01 UTC; hosted checks on `92d2452`): 259 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 25m55s; nine hosted checks and manual GUI review confirmed. The numbered configuration, preferred primary and capacity history scope is accepted; actual writer handoff and rollover remain outstanding. UX17 refines selection geometry and tooltip/hover presentation only. See [UX17](development/UI_REFINEMENT_UX17.md).

Initial UX16 target acceptance (2026-12-01 UTC): 10 PASS, 1 FAIL, 2 SKIPPED, 0 BLOCKED; 7m59s. Analysis and sanitizer builds and CTest suites passed, including the UX16 native and rendered markers in Analysis. Clazy rejected non-const iteration of `QQuickItem::childItems()` in the rendered test. UX16.1 corrects the iteration and strengthens the early source contract; final target qualification remains pending. UX16-A/B/C scope is unchanged.

UX16.1 target acceptance (2026-12-01 UTC): 14 PASS, 1 FAIL, 1 SKIPPED, 0 BLOCKED; 11m20s. Analysis, sanitizer and Clazy builds and CTest suites passed, as did the Release build. Strict QML analysis refused duplicate `row` and `glyph` IDs in StoragePanel.qml. UX16.2 assigns unique role-specific IDs, updates tooltip assertions and checks duplicate declarations during preflight. Final UX16.2 target qualification subsequently passed. UX16-A/B/C scope is unchanged.

UX15 maintainer acceptance (2026-12-01 UTC; hosted checks on `c5277ad`): 258 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 27m31s; nine hosted checks and manual review and merge reported. UX16 adds numbered storage preferences and per-slot capacity notices. Automatic evidence rollover remains unavailable. See [UX16](development/UI_REFINEMENT_UX16.md).

UX14/UX14.1 maintainer acceptance (2026-12-01 UTC; hosted checks on `7a702a0`): 257 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 116 structural verifiers, 682 configured CTests, nine hosted checks, manual review and merge reported. Elapsed 27m05s. UX15 adds independent read-only capacity sampling and globally visible storage pressure warnings. See [UX15](development/UI_REFINEMENT_UX15.md).

UX13/UX13.1 maintainer acceptance (2026-12-01 UTC, hosted checks on `75e0e68`): 256 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; nine hosted checks, manual review and merge reported. UX14 replaces the ordinary desktop's administrator approval and preview workflow with automatic same-user storage selection. See [UX14](development/UI_REFINEMENT_UX14.md).

Initial UX14 host acceptance: 252 PASS, 1 FAIL, 2 SKIPPED, 0 BLOCKED. UX14.1 corrects the rendered storage field lookup, adds fixed-stage diagnostics, and clarifies filesystem compatibility without expanding writer eligibility. Final UX14.1 target qualification subsequently passed.

UX12 maintainer acceptance (2026-12-01 UTC, applied working tree based on `c6fbf0a`; hosted checks on `f24cfcb`): 255 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 114 structural verifiers, 682 configured CTests, nine hosted checks and merge reported. Elapsed 26m34s. See [UX13](development/UI_REFINEMENT_UX13.md).

UX11 maintainer acceptance (2026-12-01 UTC, working tree based on `bb0489e`; hosted checks on `c6fbf0a`): 254 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 113 structural verifiers, 682 configured CTests, nine hosted checks, manual review and merge reported. Elapsed 26m18s. See [UX12](development/UI_REFINEMENT_UX12.md).

UX10 maintainer acceptance (2026-12-01 UTC, working tree based on `dfde5ba`; hosted checks on `bb0489e`): 252 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 112 structural verifiers, 682 configured CTests, nine hosted checks, manual review and merge reported. Elapsed 26m26s. See [UX11](development/UI_REFINEMENT_UX11.md).

UX9 maintainer acceptance (2026-12-01 UTC, working tree based on `2bcc4a3`; hosted checks on `dfde5ba`): 250 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 111 structural verifiers, 682 configured CTests, nine hosted checks and manual review/merge reported. See [UX10](development/UI_REFINEMENT_UX10.md).

UX8 maintainer acceptance (2026-12-01 UTC, applied working tree based on `3c77fc3`; hosted checks on `2bcc4a3`): 249 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 110 structural verifiers, 682 configured CTests and nine hosted checks. Manual GUI and merge reported. See [UX9](development/UI_REFINEMENT_UX9.md).

UX7 maintainer acceptance (2026-12-01 UTC, applied working tree based on `5950d8b`; hosted checks on `3c77fc3`): 248 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 109 structural verifiers, 682 configured CTests and nine hosted checks. Manual GUI and merge reported. See [UX8](development/UI_REFINEMENT_UX8.md).

UX6 maintainer acceptance (2026-11-30 UTC, applied working tree based on `7495e03`; hosted checks on `5950d8b`): 247 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 108 structural verifiers, 682 configured CTests and nine hosted checks. Manual GUI and merge reported. See [UX7](development/UI_REFINEMENT_UX7.md).

LIVE6D.6 maintainer acceptance (2026-11-30 UTC, applied working tree based on `2f1a005`; hosted checks on `7495e03`): 246 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 107 structural verifiers, 682 configured CTests, composed manager and isolated classified/device integration, installed manager equality and systemd confinement passed. Manual GUI and merge reported. Physical production-agent, independent supervision, sustainable retention and endurance remain outstanding. See [UX6](development/UI_REFINEMENT_UX6.md).
Milestones 0–3 are complete. M4.7's implemented read-only scope is qualified and
merged; issue #40's remaining operational GUI capabilities remain outstanding.
M4.8 and M5.1–M5.8 are merged (M5.5 offline foundation only). M5.9 local aggregate agent status in Dashboard and Assets is qualified and merged. Multi-endpoint authenticated status integration remains outstanding (#50).
Issue #46 operational network/manager integration remains outstanding.
M6.1 bounded offline authenticated event ingestion is qualified and merged; operational and generic envelope integration (#51) remain outstanding.
M6.2 typed OCSF-aligned normalization of the KSTD subset is qualified and merged.
M6.3–M6.8 storage, integrity, search, quotas, explicit cleanup and opt-in manager-mediated stored event exploration foundations are qualified and merged. M6.9 composed failure-recovery regressions are qualified and merged. M6.10 independently approved split-storage foundation is qualified and merged, including actual mount replacement and distinct local filesystem tests. Persistent cross-boot approval and operational integration remain outstanding (#148).
M7.1 bounded offline deterministic rule evaluation is qualified and merged. M7.2 versioned rule schema and validation are qualified and merged. M7.3 bounded offline authentication-pattern detection is qualified and merged. M7.4 offline Audit record-type detection foundation is qualified and merged; remaining #63 scope open. M7.5 caller-driven persistent scheduling foundation is qualified and merged; remaining #64 scope open. M7.6 persistent alert lifecycle foundation is qualified and merged; remaining #65 scope open. M7.7 opt-in same-user stored alert interface, exact linked evidence inspection and explicitly authorized acknowledgement are qualified and merged; remaining #66 scope open. M7.8 composed offline detection and alert regressions are qualified and merged. M7.9 versioned context-only technique mappings qualified and merged (#68). M8.1 read-only SOC dashboard foundation qualified and merged (#69 remains open for operational coverage). M8.2 bounded interactive stored visualizations qualified and merged (#70 remains open for operational scale). M8.3 configurable workspace qualified and merged (#71 remaining scope); M8.4 read-only investigation timeline qualified and merged (#72 remaining asset attribution); M8.5 motion and feedback qualified and merged (#73 remaining scope); M8.6 bounded search presets and session-saved views qualified and merged (#74 remaining scope); M8.7 keyboard accessibility qualified and merged (#75 remaining scope; light-theme row defect addressed in accepted M8.8); M8.8 configurable notifications and alert presentation qualified and merged (#76 remaining scope); M8.9 bounded GUI performance and interaction regression qualified and merged (#77 remaining W-05 scope); M8.10 storage location preview and administrator-review drafts qualified and merged (#149 remaining operational scope). No automatic operational detection or response authority is enabled.
UX1 maintainer acceptance (2026-11-28 UTC, applied working tree based on `4d44182`; hosted checks on `ecf7b0f`): 182 consolidated gates, 597 configured CTests, 81 structural verifiers, six performance measurements across two pixel ratios, nine hosted checks and reported manual review/merge. Navigation p95 84.51–92.04 ms; filter initiation 0.41–2.36 ms; query 64.54–68.57 ms; render interval 20.65–20.78 ms; peak RSS 123144–134672 KiB. Existing drawer and portal warnings remain; the previous Breeze TextArea diagnostic was absent from the visual run.

UX2 maintainer acceptance (2026-11-29 UTC, revision `470ed6ce56b5fa6bc3550b7ee74e05b1a814860f`): 183 local gates, 597 configured CTests, five additional sanitized navigation executions, 81 structural verifiers, nine hosted checks and reported manual review/merge. Navigation p95 102.19–127.60 ms; filter initiation 0.44–2.66 ms; query 64.55–83.25 ms; render interval 20.60–20.98 ms; RSS 125452–137156 KiB. No production monitoring authority is added.

UX3 maintainer acceptance (2026-11-29 UTC, corrected working tree based on `4f76b368`; hosted checks on `b4c4194`): 183 local gates, 597 configured CTests, 81 structural verifiers, five repeated sanitized navigation executions, 60 repeated rendered executions, nine hosted checks and reported manual review/merge. Navigation p95 91.89–96.17 ms; filter initiation 0.21–2.10 ms; query 66.18–85.96 ms; render interval 20.28–20.60 ms; RSS 125952–137576 KiB. No production monitoring authority is added.

UX4 maintainer acceptance (2026-11-29 UTC, corrective working tree based on `62b2b3f`; hosted checks on `91a5a78`): 183 local gates, 597 configured CTests, 81 structural verifiers, nine hosted checks and reported manual review/merge. Navigation p95 96.21–107.90 ms; filter initiation 0.36–2.53 ms; query 66.74–70.11 ms; render interval 20.56–20.69 ms; peak RSS 127956–139036 KiB. No production monitoring authority is added.

UX5 maintainer acceptance (2026-11-29 UTC, applied working tree based on `91a5a78`; hosted checks on `a3ac114`): 183 local gates, 597 configured CTests, 81 structural verifiers, nine hosted checks and reported manual review/merge. Navigation p95 102.347–111.962 ms; filter initiation 0.328286–2.6478 ms; query 67.139–85.6286 ms; render interval 20.5445–20.6492 ms; peak RSS 129012–140024 KiB.

M9.1 maintainer acceptance (2026-11-29 UTC, corrective working tree based on `ea33396`; hosted checks on `bce3cc9`): 186 local gates, 604 configured CTests, 82 structural verifiers, nine hosted checks and reported manual review/merge. Navigation p95 103.254–106.893 ms; filter initiation 0.369558–1.94687 ms; query 65.947–69.5802 ms; render interval 20.2925–20.5982 ms; peak RSS 128680–139896 KiB. M9.1 adds an accepted native inventory API for authenticated enrolled endpoint metadata. It does not enable an operational report transport, discovery, GUI inventory or verified monitoring coverage. See [M9.1](development/ASSET_INVENTORY_M91.md).

M9.2 maintainer acceptance (2026-11-29 UTC, applied working tree based on `bce3cc9`; hosted checks on `536ed1d`): 189 local gates, 611 configured CTests, 83 structural verifiers, nine hosted checks and reported manual review/merge. Navigation p95 113.006–125.754 ms; filter initiation 0.373968–2.28185 ms; query 67.099–70.2738 ms; render interval 20.5781–20.7194 ms; peak RSS 128032–140004 KiB. Only current authenticated enrollment grants identity attribution; numeric addresses and hostnames never merge assets. See [M9.2](development/ASSET_CORRELATION_M92.md).

M9.3 maintainer acceptance (2026-11-29 UTC, applied working tree based on `536ed1d`; hosted checks on `ff32cc3`): 192 local gates, 618 configured CTests, 84 structural verifiers, nine hosted checks and reported manual review/merge. The native connection metadata collector for explicitly supplied approved local TCP sockets is accepted; operational collection, ingestion and GUI remain unavailable. See [M9.3](development/CONNECTION_TELEMETRY_M93.md).

M9.4 maintainer acceptance (2026-11-29 UTC, applied working tree based on `ff32cc3`; hosted checks on `22cede8`): 195 local gates, 625 configured CTests, 85 structural verifiers, nine hosted checks and reported manual review/merge. The native bounded IPv4 UDP syslog adapter is accepted; no production listener or event integration is enabled. See [M9.4](development/SYSLOG_INGESTION_M94.md).

M9.5 maintainer acceptance (2026-11-29 UTC, corrective working tree based on `258a96d`; hosted checks on `5564e3d`): 198 local gates, 632 configured CTests, 86 structural verifiers, zero unexpected Analysis diagnostics, nine hosted checks and reported manual review/merge. The native passive sensor processing foundation is accepted; no operational capture is enabled. See [M9.5](development/PASSIVE_SENSOR_M95.md).

M9.6 maintainer acceptance (2026-11-29 UTC, applied working tree based on `5564e3d`; hosted checks on `0a7873e`): 200 local gates, 636 configured CTests, 87 structural verifiers, nine hosted checks and reported manual review/merge. The read-only registry relationship workspace and explicitly isolated fictional demonstration graph are accepted. Operational asset topology and connection/segment feeds remain unavailable. See [M9.6](development/NETWORK_RELATIONSHIPS_M96.md).

M9.7 maintainer acceptance (2026-11-29 UTC, applied working tree based on `0a7873e`; hosted checks on `f46dd08`): 203 local gates, 643 configured CTests, 88 structural verifiers, nine hosted checks and reported manual review/merge. The bounded offline evaluator is accepted; operational ingestion and alert publication remain outstanding. See [M9.7](development/NETWORK_ACTIVITY_M97.md).

M9.8 maintainer acceptance (2026-11-29 UTC, applied working tree based on `f46dd08`; hosted checks on `e519a60`): 206 local gates, 650 configured CTests, 89 structural verifiers, nine hosted checks and reported visual review/merge. See [M9.8](development/NETWORK_INTELLIGENCE_TESTS_M98.md).

LIVE1 accepted implementation adds a separate session-only local kernel observation view (IPv4 neighbor cache, scoped established TCP count, interface counters/rates) and automatic desktop-owned manager startup. No live SIEM admission, detection or remote endpoint coverage is claimed. See [LIVE1](development/LIVE_LAN_INTEGRATION_LIVE1.md).

LIVE1 maintainer acceptance (2026-11-29 UTC, corrected working tree based on `abed36a8`; hosted checks on `d5260e8`): 210 local gates, 661 configured CTests, 90 structural verifiers, nine hosted checks and reported manual LAN review/merge. LIVE2 adds a separately authorized and provisioned passive header helper; LIVE3 provides separate local aggregate evidence; LIVE4 supplies accepted limited local review findings; LIVE5 is accepted partial presentation. See [LIVE2](development/LIVE_PACKET_ACQUISITION_LIVE2.md).

This is an unreleased development baseline, not a v1.0.0 security qualification.

M8.3 maintainer acceptance (2026-11-28 UTC, applied working tree based on `4eef955`): 159 consolidated gates, 573 configured CTests, 74 structural verifiers, 190 repeated Release and 95 repeated sanitized executions, 20 repeated rendered workspace/dashboard executions, 12 focused desktop and eight GUI/IPC regressions. Strict QML and compiler diagnostic review passed. Manual GUI qualification and merge reported; nine hosted checks on `81b6a57`. Remaining #71 customization scope stays open.

M8.4 maintainer acceptance (2026-11-28 UTC, applied working tree based on `81b6a57`): 160 consolidated gates, 584 configured CTests, 75 structural verifiers, 200 repeated Release and 100 repeated sanitized executions, 30 repeated rendered integrations, 14 focused desktop and nine GUI/IPC regressions. Strict QML and compiler diagnostic review passed. Manual GUI qualification and merge reported; nine hosted checks on `1535187`. Remaining #72 verified asset attribution stays open.

M8.5 maintainer acceptance (2026-11-28 UTC, applied working tree based on `1535187`): 161 consolidated gates, 584 configured CTests, 76 structural verifiers, 200 repeated Release and 100 repeated sanitized executions, 40 repeated rendered integrations, 14 focused desktop and nine GUI/IPC regressions. Strict QML and compiler diagnostic review passed. Manual GUI qualification and merge reported; nine hosted checks on `fe86ec5`. Broader #73 performance and accessibility scope remains outstanding.

M8.6 maintainer acceptance (2026-11-28 UTC, applied working tree based on `fe86ec5`): 162 consolidated gates, 584 configured CTests, 77 structural verifiers, 200 repeated Release and 100 repeated sanitized executions, 40 focused sanitized search and 60 repeated rendered executions. Nine hosted checks on `6407ed5`, manual GUI qualification and merge reported. The known Qt-generated cache-loader QHash diagnostic remains narrowly scoped. Broader #74 persistent views and search integration remain outstanding.

M8.7 maintainer acceptance (2026-11-28 UTC, `6efe70f`): 177 consolidated gates, 584 configured CTests, 78 structural verifiers, 200 repeated Release, 100 repeated sanitized, 40 focused sanitized search and 60 repeated rendered executions. Strict QML, installed systemd preflight and live confinement, and synthetic GUI fixture passed following deliberate daemon reload. Nine hosted checks, manual keyboard/GUI verification and merge reported. Light-theme unselected investigation rows were reported unreadable; M8.8 corrects the palette pairing, with visual requalification subsequently reported successful in M8.8.

## Available today

| Area | Implemented behavior |
| --- | --- |
| Desktop | Seven Qt 6/Kirigami sections; global health indicator and heartbeat; owned-manager Play/Stop and cleanup; Dashboard health, read-only Settings scope and Assets enrollment roster; explicit local agent status in Dashboard/Assets; bounded stored event exploration through an explicitly selected foreground manager; opt-in stored alert inspection and acknowledgement; M8.1 bounded operator-requested stored summaries and registry counts; M8.2 accepted page-local charts and filters; M8.3 accepted persistent presentation-only workspace layouts; M8.4 accepted bounded investigation timeline; M8.5 accepted opt-in decorative motion and request feedback; M8.6 accepted reusable categorical search views and cross-view routes; M8.7 accepted keyboard list inspection, focus routes and scalable typography; M8.8 accepted session-only generic notices and authorized page indicator, with paired record colors; accepted configured local storage and opt-in retention Settings (UX18–UX20) |
| Manager | Non-root lifecycle, strict lifecycle-only v1 configuration, opt-in same-UID/GID authenticated Unix IPC (`STATUS`, `HEALTH`, `AGENTS`, opt-in audited `EVENTS` and development `ALERTS`), bounded health and protected audit logging; explicitly configured authenticated ingress, local evidence ownership, scheduled retention and revision-checked protection IPC (LIVE6D/UX18–UX20) |
| Deployment | Explicit development systemd deployment under a dedicated non-login identity with confinement; ordinary desktop IPC remains separate |
| Network security | Default-deny preflight, strict IPv4/IPv6 prefixes and interface binding, Linux effective/FIB route checks, sticky authorization invalidation, optional dedicated-UID deny-all nftables profile |
| Agent protocol | KSAP 1.0 bounded HELLO/HEARTBEAT codec and separate KSTD 1.0 bounded telemetry/ACK exchange; explicitly configured authenticated foreground delivery (qualified scope). |
| Cryptographic identity | Offline Ed25519 key generation, protected role-specific storage and explicit X.509 trust/role/pin validation; no issuance or enrollment |
| TLS transport | TLS 1.3 mutual identity, explicit root and role/pin validation, bounded encrypted byte stream and policy-bound connected TCP adapter (accepted LIVE6B/6D scope). |
| Endpoint enrollment | Offline registry, TLS-backed admission, explicit rotation/revocation and live validity rechecks; explicit local read-only roster selection; explicit configured admission; no automatic enrollment |
| Endpoint agent | Independent foreground process, strict v1 startup configuration, bounded static collector lifecycle and non-root capability checks; opt-in selected journal metadata, authentication categories and journal-mediated audit records and explicit file integrity polling under mandatory explicit privacy policy; explicitly authorized foreground delivery in qualified isolated workloads; physical deployment remains unqualified |
| Event ingestion | Bounded per-source authenticated KSTD receipt pipeline, canonical validation, reject/overload counters and explicitly configured manager ingress with durable receipt reconciliation in the qualified local workloads; no general production deployment claim. |
| Event normalization | OCSF 1.4.0-aligned internal projection, native provenance, explicit mapping disposition and post-commit typed result; typed indexed persistence in qualified stores; no general OCSF export |
| Event storage | Database-independent storage interface, SQLite indexed evidence and immutable raw evidence; configured local native/direct multi-volume authority, verified handoffs and recovery (UX18/UX19); opt-in independent raw/index expiry, capacity pressure, holds, receipt continuity, crash-safe reclamation and storage reuse (UX20-A–F). Network evidence storage refused; finite workload qualification, retained authority growth and physical endurance limitations remain. |
| Telemetry delivery | Explicit protected FIFO outbox and bounded authenticated receipt/retry contract; opt-in composed manager ingress and enrolled-agent TLS delivery qualified in isolated actual-manager workloads, including sustained local retention and restart. Physical production LAN deployment remains unqualified. |
| Agent health | Offline TLS-backed KSAP reporting, current enrollment rechecks, bounded health snapshots and reconnect scheduling; no deployed agent |
| Alerts | Offline single-scope durable alert ledger, evidence references, acknowledgement, resolution and bounded notes; separate accepted LIVE4 session-only review findings and explicitly composed LIVE6D stored authentication detection and durable alert publication; complete incident handling remains unqualified |
| Verification | Mandatory compiled regressions, static analysis, sanitizer configurations, strict QML diagnostics, isolated dual-stack kernel firewall and topology fixtures |

The policy engine does not grant operational transport authority. The manager
does not publish active network approvals or network denial events. Local IPC
rejection counters are not network incidents. The production firewall profile
is not installed automatically; test-only positive permissions are not deployment
rules. LIVE1 and LIVE2 offer limited local kernel observations and optional separately provisioned passive sampling. LIVE3 adds opt-in local aggregate evidence persistence; LIVE4 adds bounded local review findings; full monitoring is unavailable, and the explicitly authorized foreground manager/agent and configured local evidence stores are qualified within the documented scope, not as a complete production SIEM. Complete detection, incident workflow, public feed client and AI inference remain outside that accepted scope.

## Accepted verification snapshot

LIVE5 maintainer acceptance (2026-11-30 UTC, corrected working tree based on `1391cbc`; hosted checks on `2d4dfe7`): 221 local gates, 682 configured CTests, 94 structural verifiers, six repeated navigation workloads at 134.448–144.461 ms p95, nine hosted checks and reported manual review/merge. LIVE6A adds a reusable authenticated-receipt storage bridge without a network listener. See [LIVE6A](development/LIVE_ENDPOINT_RECEIPT_LIVE6A.md).

LIVE6A maintainer acceptance (2026-11-30 UTC, applied working tree based on `2d4dfe7`; hosted checks on `8bd28d1`): 224 local gates, 682 configured CTests, 95 structural verifiers, nine hosted checks and reported manual review/merge. Six navigation workloads measured 139.418–145.315 ms p95. [LIVE6B.1](development/LIVE_ENDPOINT_TCP_LIVE6B1.md) adds connected TCP driving and a real loopback receipt fixture without enabling operational remote transport.

LIVE6B.1 maintainer acceptance (2026-11-30 UTC, hosted checks on `1a2edaf`): 225 local gates, 682 configured CTests, 96 structural verifiers, nine hosted checks and reported manual review/merge. [LIVE6B.2 outbound owner](development/LIVE_ENDPOINT_OWNER_LIVE6B2.md) was a partial candidate, not a deployed service.

LIVE6B.2 outbound maintainer acceptance (2026-11-30 UTC, hosted checks on `059116b`): 226 local gates, 682 configured CTests, 97 structural verifiers, nine hosted checks and reported manual verification/merge. Authenticated manager ingress remains outstanding. [LIVE6C device ingress owner](development/LIVE_DEVICE_INGRESS_LIVE6C.md) was a separate candidate, not an activated service.

LIVE6C maintainer acceptance (2026-11-30 UTC, hosted checks on `6b3c32b`): 228 local gates, 682 configured CTests, 98 structural verifiers, actual isolated UDP ingress and withdrawal, nine hosted checks and reported manual review/merge. [LIVE6D.1](development/LIVE_BACKGROUND_EVIDENCE_LIVE6D1.md) was the background local evidence candidate; remote executable integration remains outstanding.

LIVE6D.1 maintainer acceptance (2026-11-30 UTC, hosted checks on `179d387`): 229 local gates, 682 configured CTests, 99 structural verifiers, both isolated background admission fixtures, nine hosted checks and reported manual review/merge. [LIVE6D.2](development/LIVE_EVIDENCE_ROTATION_LIVE6D2.md) adds bounded segmented rotation without automatic deletion; production retention remains open.

LIVE6D.2 maintainer acceptance (2026-11-30 UTC, hosted checks on `0a7cb43`): 230 local gates, 682 configured CTests, 100 structural verifiers, nine hosted checks and reported manual review/merge. [LIVE6D.3](development/LIVE_REVIEW_JOURNAL_LIVE6D3.md) integrates a bounded local review journal with the desktop detector and evidence worker; manager alert integration remains open.
LIVE6D.3 maintainer acceptance (2026-11-30 UTC, hosted checks on `b3908b6`): 231 local gates, 682 configured CTests, 101 structural verifiers, nine hosted checks and reported manual review/merge. Positive GUI acknowledgement opportunity was not separately reported. [LIVE6D.4.1](development/LIVE_MANAGER_INDEX_LIVE6D4_1.md) introduces scoped manager-owned pending indexing; remote ingress remains open.

LIVE6D.4.1 maintainer acceptance (2026-11-30 UTC, hosted checks on `65143e3`): 234 local gates, 682 configured CTests, 102 structural verifiers, nine hosted checks and reported manual review/merge. [LIVE6D.4.2](development/LIVE_MANAGER_INGRESS_LIVE6D4_2.md) adds scoped foreground inbound transport; positive isolated qualification is required.

LIVE6D.4.2 maintainer acceptance (2026-11-30 UTC, hosted checks on `f025eed`): 236 local gates, 682 configured CTests, 103 structural verifiers, isolated manager ingress, nine hosted checks and reported manual review/merge. [LIVE6D.4.3](development/LIVE_AGENT_DELIVERY_LIVE6D4_3.md) adds explicit foreground agent delivery; positive physical-LAN qualification is outstanding.

LIVE6D.4.5 acceptance: 244 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; repeated Release and sanitized detection runtime, inherited isolated ingress and installed manager confinement; nine hosted checks (`2f1a005`), maintainer-reported GUI review and merge. [LIVE6D.6](development/LIVE_UNIFIED_OPERATION_LIVE6D6.md) composes the remaining operational paths; no final LIVE6 sign-off is claimed.

LIVE6D.4.4 maintainer acceptance: full local acceptance, manual GUI review, all hosted PR checks and merge reported successful. Latest log and commit identifier could not be uploaded; no independent verification of the latest run or exact gate counts is claimed. The previous delivered source candidate is the assumed baseline. [LIVE6D.4.5](development/LIVE_MANAGER_DETECTION_LIVE6D4_5.md) adds explicit stored authentication detection.

LIVE6D.4.3 maintainer acceptance (2026-11-30 UTC, applied working tree based on `f025eed`; hosted checks on `4e690da`): 239 local gates, 682 configured CTests, 104 structural verifiers, isolated actual-agent virtual attachment refusal, positive native fixture manager receipt, nine hosted checks and reported manual review/merge. [LIVE6D.4.4](development/LIVE_MANAGER_DEVICE_LIVE6D4_4.md) adds device-only manager ingress and a separate durable typed ledger. Positive physical agent delivery remains outstanding.

LIVE4 maintainer acceptance (2026-11-30 UTC, working tree based on `36b52eb`; hosted checks on `00f3131`): 220 local gates, 682 configured CTests, 93 structural verifiers, both isolated acquisition-to-detection fixtures, nine hosted checks and reported manual operational review/merge. LIVE5 presents existing local sources without new collection or verified identity claims. See [LIVE5](development/LIVE_PRESENTATION_LIVE5.md).

LIVE3 maintainer acceptance (2026-11-29 UTC, working tree based on `af916b7`; hosted checks on `36b52eb`): 217 local gates, 675 configured CTests, 92 structural verifiers, genuine isolated kernel and passive aggregate admission/reopen. Manual operational GUI review, nine hosted checks and merge reported. LIVE4 evaluates only new durable evidence; see [LIVE4](development/LIVE_DETECTION_LIVE4.md).

LIVE2 maintainer acceptance (2026-11-29 UTC, corrected working tree based on `b8b19ae`; hosted checks on `af916b7`): 214 local gates, 668 configured CTests, 91 structural verifiers, actual isolated inbound/outbound acquisition, capability drop, confinement and withdrawal. Manual GUI review, nine hosted checks and merge reported. LIVE3 subsequently introduced a separate local typed aggregate evidence stream; manager journal queries and operational remote admission remain unavailable. See [LIVE3](development/LIVE_EVIDENCE_ADMISSION_LIVE3.md).

M8.10 maintainer acceptance (2026-11-28 UTC, second follow-up working tree based on `6148e6d`; hosted checks on `4d44182`): 182 consolidated gates, 597 configured CTests, 81 structural verifiers, three repeated rendered storage-preview and three repeated two-scale performance integrations. Actual eligible local filesystem inspection, sequential completion, filesystem identification and fixture invariance passed. Nine hosted checks and merge reported successful. Additional filesystem interoperability and actual operational storage authorization remain open (#148/#149). The visual run logged the existing Kirigami drawer/portal warnings and a Breeze TextArea type warning; UX1 replaces that styled draft control with a read-only Qt Quick TextEdit, pending target review.

M8.9 maintainer acceptance (2026-11-28 UTC, corrected working tree based on `3cc5e5a`; hosted checks on `4a9a8a0`): 180 consolidated gates, 588 configured CTests, 80 structural verifiers, 60 repeated rendered and three repeated two-scale performance integrations. All nine hosted checks, manual GUI review and merge reported successful. Release navigation p95 70.28–75.33 ms, frame p95 20.44–20.64 ms, peak RSS 119108–130840 KiB; full W-05 remains outstanding.

M8.8 maintainer acceptance (2026-11-28 UTC, corrected working tree based on `39d529e`): 178 consolidated gates, 584 configured CTests, 79 structural verifiers, 60 repeated rendered, 200 repeated Release and 100 repeated sanitized executions, 40 focused sanitized search executions. Corrected notification default-denial and exact authorized query checks, strict QML, live systemd and synthetic fixture passed. Nine hosted checks, manual notification/contrast qualification and merge reported. Remaining #76 desktop notification and live delivery scope stays open.

M8.1 maintainer acceptance (2026-11-28 UTC, corrected working tree based on `7b91261`): 157 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 562 configured CTests, 72 structural verifiers, 180 repeated Release and 90 repeated sanitized executions, 15 additional Qt health repetitions, seven GUI/IPC regression contracts and installed manager equality. Nine hosted checks on `410dca6` passed. Manual synthetic dashboard verification passed after using the correct IPC directory; screenshot confirmed eight events, eight active alerts, one represented rule and explicit unavailable monitoring. Maintainer reported remaining manual checks and merge successful. Remaining #69 scope stays open.

M7.7 maintainer acceptance (2026-11-27 UTC, applied working tree based on `804035d`): 151 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 537 configured CTests, 69 structural verifiers, focused Release and analysis alert/Explorer 6/6 and composed group 15/15, 150 repeated Release and 75 repeated sanitized executions, clean Release/analysis/Clazy diagnostic inspection, installed manager equality, original evidence database unchanged across acknowledgement and restart, and nine hosted checks (`cc46b58`). Manual GUI review and merge were reported successful. Remaining #66 scope stays open.

M7.9 maintainer acceptance (2026-11-28 UTC, corrected working tree based on `b5f9d6a`): 155 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 551 configured CTests, 71 structural verifiers, 170 repeated Release and 85 repeated sanitized executions, eight focused analysis contracts, six GUI/IPC regression contracts, installed manager equality, native GUI independence, clean Release/analysis/Clazy diagnostic inspection. Nine hosted checks on `7c17915`, manual GUI review and merge reported successful. The numeric-code follow-up preserves the context-only mapping semantics.

M7.8 maintainer acceptance (2026-11-28 UTC, corrected working tree based on `57de6bb`): 153 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 544 configured CTests, 70 structural verifiers, 160 repeated Release and 80 repeated sanitized executions, seven focused native analysis contracts, five repeated focused sanitized executions, six GUI/IPC regression contracts and installed manager equality. Follow-up fixture alignment qualified; nine hosted checks (`dafa816`), manual GUI review and merge reported successful.

M7.6 maintainer acceptance (2026-11-27 UTC, applied working tree based on `8449e77`): 149 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 519 configured CTests, focused Release and analysis 13/13, installed manager equality, nine hosted checks (`804035d`), reported GUI verification and merge. Remaining #65 scope open.

M7.5 maintainer acceptance (2026-11-27 UTC, applied working tree based on `02fca55`) recorded 147 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 512 configured CTests, 67 structural verifiers, 100 repeated Release and 50 repeated sanitized executions, focused analysis 10/10, installed manager equality and nine green hosted checks (`8449e77`). Manual GUI review and merge were reported successful. Remaining #64 scope stays open.

M7.4 maintainer acceptance (2026-11-27 UTC, `02fca555ab2f3e7df7c331775891303b0969b263`) recorded 145 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 505 configured CTests, 66 structural verifiers, 90 repeated Release and 45 repeated sanitized executions, six persistent storage/Explorer regressions, clean Release/analysis diagnostic inspection, GUI independence, installed manager equality and nine green hosted checks. The initial installed binary mismatch was resolved by the documented binary-only refresh, with no source correction. Manual GUI review and merge were reported successful. Remaining #63 scope stays open.

M7.3 maintainer acceptance (2026-11-27 UTC, applied working tree based on `d780fd7`) recorded 143 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 498 configured CTests, 65 structural verifiers, 80 repeated Release and 40 repeated sanitized executions, clean Release/analysis diagnostic inspection, installed manager equality, GUI independence, and nine green hosted checks (`45b01f7`). Manual GUI review and merge were reported successful.

M7.2 maintainer acceptance (2026-11-27 UTC, applied working tree based on `a71d775`) recorded 141 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 491 configured CTests, 64 structural verifiers, 70 repeated Release and 35 repeated sanitized executions, clean Release/analysis diagnostic inspection, installed manager equality, GUI independence, and nine green hosted checks (`d780fd7`). Manual GUI review and merge were reported successful.

M7.1 maintainer acceptance (2026-11-27 UTC, applied working tree based on `bd03c2c` with the two corrective files modified) recorded 139 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 484 configured CTest executions, 63 structural verifiers, 60 repeated Release and 30 repeated sanitized executions, clean Release/analysis-build diagnostics, GUI independence, installed manager equality, actual private mount regression and nine green hosted checks (`a71d775`). Manual GUI regression and merge were reported successful.

M6.10 maintainer acceptance (2026-11-27 UTC, applied working tree based on `5518bef`) recorded 137 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 477 configured CTest executions, 62 structural verifiers, 140 repeated Release and 70 repeated sanitized executions, zero warning/error diagnostics in the analysis build section and nine green hosted checks (`148a5d9`). Actual private bind mount detachment/replacement and independent local filesystem persistence/restart passed. Synthetic raw and index files had mode 0600. Manual GUI regression and merge were reported successful. Cross-boot UUID authorization and operational integration remain outstanding (#148).

M6.9 maintainer acceptance (2026-11-27 UTC, applied working tree based on `87a5c87`) recorded 134 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 470 configured CTest executions, 61 structural verifiers, 130 repeated Release and 65 repeated sanitized executions, zero warning/error diagnostics in the analysis build section, and nine green hosted checks (`5518bef`). Direct recovery, authenticated ingestion and preceding transport checks passed; manual GUI review and merge were reported successful.

M6.8 maintainer acceptance (2026-11-27 UTC, applied working tree based on
`10359f9`) recorded 132 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 456 configured
CTest executions, 60 structural verifiers and nine green hosted checks
(`87a5c87`). Native explorer, persistent SQLite manager, rendered GUI,
nine prior storage/security tests, 110 repeated Release and 55 repeated sanitized
executions passed. Analysis-build inspection found no warning/error diagnostics.
Manual screenshots demonstrate ascending pages 1–8, 9–16, 17–20,
filtered descending failures, selected normalized event details and disabled
next-page controls at the end. Remaining GUI tests and merge were reported
successful. Operational receipt-to-store integration, production roles and
storage-volume authorization remain outstanding.

M6.7 maintainer acceptance (2026-11-27 UTC, applied working tree based on
`265058e`) recorded 130 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 438 configured
CTest executions, 59 structural verifiers and nine green hosted checks
(`10359f9`). Focused Release 12/12, analysis 6/6, 90 repeated Release and 45
repeated sanitized executions passed; a further captured sanitized rerun
also passed 45/45. Direct storage, integrity, normalization and receipt
regressions passed. Analysis diagnostics, installed manager byte comparison,
independent agent lifecycle and reported GUI review and merge passed.
Production volume quotas and retention authorization remain open.

M6.6 maintainer acceptance (2026-11-27 UTC, applied working tree based on
`ad603ef`) recorded 128 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 431 configured
CTest executions, 58 structural verifiers and nine green hosted checks
(`265058e`). Focused Release 11/11, analysis 5/5, 80 repeated Release executions,
and direct search, integrity, storage and receipt tests passed. The supplementary
sanitized transcript ends during the last search repetitions (37 completed
successful executions visible); consolidated sanitizer suites passed. Analysis
log inspection found no warning/error diagnostics. GUI review and merge were
reported successful. Operational query authorization and production placement remain open.

M6.5 maintainer acceptance (2026-11-27 UTC, applied working tree based on
`1f9f538`) recorded 126 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 424 CTest
executions, 57 structural verifiers and nine green hosted checks (`ad603ef`).
Focused Release 10/10 and analysis 3/3, 70 repeated Release executions and
direct integrity and prior storage/receipt regressions passed. The supplementary
sanitized transcript ends mid-run (32 completed successful executions visible);
the consolidated sanitizer suites passed. Analysis log inspection found no
warning/error diagnostics. GUI review and merge were reported successful. Independent integrity trust anchors and operational
storage integration remain open.

M6.4 maintainer acceptance (2026-11-27 UTC, applied working tree based on
`0822ed2`) recorded 124 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 417 CTest
executions and nine green hosted checks (`1f9f538`). SQLite 3.46.1, focused
analysis 2/2 and Release 9/9, 60 repeated Release and 30 repeated sanitized
executions, installed manager comparison and agent lifecycle passed. Analysis
log inspection found no warning/error diagnostics. GUI review and merge were
reported successful. Production placement and manager integration remain open.

M6.3 maintainer acceptance (2026-11-26 UTC, applied working tree based on
`77304f7`) recorded 121 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 410 configured
CTest executions and nine green hosted checks (`0822ed2`). Eight focused tests,
50 repeated Release and 25 repeated sanitized executions, manager comparison,
independent agent lifecycle, GUI review and merge were successful. The analysis
build emitted an EnumCastOutOfRange warning from the deliberate invalid-mode
cast in the M6.2 test; M6.4 replaces that cast with checked decoding and promotes
Clang analyzer diagnostics to errors. Corrected Ubuntu qualification passed during M6.4.


M6.2 maintainer acceptance (2026-11-26 UTC, applied working tree based on
`f70966f`) recorded 119 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 403 CTest
executions, 54 structural verifiers and nine green hosted checks (`77304f7`).
Focused seven-test verification, direct normalization/ingestion/delivery,
40 repeated Release and 20 repeated sanitized executions, installed manager
comparison and independent agent lifecycle passed. Maintainer reported GUI
qualification and merge. Operational issues #40/#46/#50/#51 remain outstanding.

M6.1 maintainer acceptance (2026-11-26 UTC, applied working tree based on
`11149c3`) recorded 117 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 396 CTest
executions, 53 structural verifiers and nine green hosted checks (`f70966f`).
Direct ingestion and delivery tests exited 0; 30 repeated Release and 15 repeated
sanitized ingestion/delivery/recovery executions passed. Independent agent
lifecycle exited 0. Maintainer reported visual qualification and merge.
Operational issues #40/#46/#50/#51 remain outstanding.

M5.9 maintainer acceptance (2026-11-26 UTC, applied working tree based on
`d6677a5`) recorded 115 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 389 CTest
executions, 52 structural verifiers and nine green hosted checks (`11149c3`).
Focused seven-test Release run, strict QML lint and installed-manager comparison
passed. Manual metadata-only FIM observed a change, suspension/resumption was
exercised, unsafe substitution exited 1, and buffered authentication stopped
with exit 0. Maintainer reported visual qualification and merge; no exact
manual queue occupancy or rate was recorded. Existing desktop diagnostics and
operational issues #40/#46/#50 remain outstanding.

M5.8 corrected maintainer acceptance (2026-11-26 UTC, applied working tree
based on `743dd54`) recorded 113 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all
371 CTest executions, 51 structural verifiers and nine green hosted checks
(`d6677a5`). The Clazy correction passed. Direct recovery execution exited 0;
20 repeated Release and 10 repeated sanitized recovery/delivery executions
passed. Installed-manager binary comparison passed. Maintainer reported GUI
verification and merge. Issues #40/#46 and prior desktop diagnostics remain open.

M5.7 maintainer acceptance (2026-11-26 UTC, applied working tree based on
`06fb6d8`) recorded 111 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 364 CTest
executions, 50 structural verifiers and nine green hosted checks (`420215f`).
Focused eight-test run and installed-manager binary comparison passed. Manual
metadata-only and full FIM, missing/denied/conflicting policy rejection, and
redacted restart retaining 63 unique records were demonstrated. Changed-policy
startup returned exit 1 without mutating the outbox. Maintainer reported GUI
verification and merge. Previously documented desktop warnings remain unresolved.

M5.6 maintainer acceptance (2026-11-26 UTC, applied working tree based on
`b4e787f`) recorded 109 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 357 CTest
executions, 49 structural verifiers and nine green hosted checks (`06fb6d8`).
Focused seven-test run and installed-manager binary comparison passed. Manual
FIM verified content and metadata changes, replacement, deletion, creation,
independent slots, no observation for unrelated sibling changes, startup and
runtime symbolic-link rejection, wildcard rejection and clean shutdown. The
maintainer reported GUI functionality and merge. The Kirigami drawer and
portal application-ID warnings recurred; neither is marked resolved.

M5.5 maintainer acceptance (2026-11-25 UTC, applied working tree based on
`ca888d5`) recorded 107 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 350 CTest executions,
48 structural verifiers and nine green hosted checks (`b4e787f`). Manual
restart retained 63 queued records with destination binding, unique cursors
and checkpoint consistency. Invalid binding and destination substitution
were rejected; focused authenticated delivery passed. Maintainer reported GUI
verification and merge. Kirigami drawer bottomMargin binding-loop and portal
application-ID warnings recurred and remain unresolved. Issue #46 operational
agent-to-manager delivery is still outstanding.

M5.4 maintainer acceptance (2026-11-25 UTC, applied working tree based on
`a6802ec`) recorded 105 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 343 CTest executions,
47 structural verifiers and nine green hosted checks (`ca888d5`). Maintainer
reported manual GUI verification and merge. No live audit-mode terminal
record count or unavailable-source demonstration was supplied; only synthetic
native positive/negative audit coverage is independently evidenced by the log.
Previously documented desktop diagnostics are not marked resolved.

M5.3 maintainer acceptance (2026-11-25 UTC, applied working tree based on
`010b788`) recorded 103 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 336 CTest executions,
46 structural verifiers and nine green hosted checks (`a6802ec`). Live collection
retained 63 records (14 recognized session removals, 49 unclassified), validated
permissions and metadata structure, and retained 63 unique cursors after restart.
Unsupported source, wildcard and missing directory were rejected. The maintainer
reported manual GUI functionality and merge; the previously reported desktop
diagnostics remain unresolved (no new diagnostic evidence supplied).


M5.2 maintainer acceptance (2026-11-25 UTC, applied working tree based on
`b25cf83`) recorded 101 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 329 CTest executions,
45 structural verifiers, libsystemd-dev 259.9-0ubuntu0.1, and nine green hosted
checks (`010b788`). Live verification retained 54 records, verified timestamps
and provenance, and retained 54 unique cursors after restart. Invalid wildcard
and missing-directory configurations were rejected. The maintainer reported
merge and manual GUI functionality; manual output contained a Kirigami drawer
bottomMargin binding loop and desktop portal app-ID registration warning.
These remain unresolved desktop diagnostics, not journal qualification failures.


The maintainer's M3.8 acceptance run (2026-11-25 UTC, applied working tree
based on `635c14b`) reported 77 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED.
The maintainer subsequently reported manual GUI acceptance and merge after
nine green hosted checks for the M3.8 implementation (`120840f`).

| Configuration | Passing CTests |
| --- | ---: |
| Release / Debug / Clazy / clang-tidy (each) | 38/38 |
| Full ASan/UBSan | 33/33 |
| Core-only Release | 26/26 |
| Core-only ASan/UBSan | 27/27 |

The subsequent documentation refresh reported 78 PASS, 0 FAIL, 0 SKIPPED,
0 BLOCKED and nine green hosted checks (`35574f2`); no application changes.

The M4.1 maintainer acceptance (2026-11-25 UTC, working tree based on
`35574f2`) reported 81 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, with 39/34
desktop and 27/28 core-only CTests (normal/sanitized), 36 structural verifiers,
and nine green hosted checks (`c1f5d0b`); manual GUI checks and merge were
reported successful.

The M4.2 maintainer acceptance (2026-11-25 UTC, corrected working tree based
on `43a4697`) reported 84 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, desktop 40/35
and core-only 28/29 CTests (normal/sanitized), matching OpenSSL 3.5.5 headers
and runtime, and nine green hosted checks (`79072f9`). The maintainer reported
manual GUI verification and merge.

The M4.3 maintainer acceptance (2026-11-25 UTC, working tree based on
`79072f9`) reported 86 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, desktop 41/36
and core-only 29/30 CTests (normal/sanitized), matching OpenSSL 3.5.5 headers
and runtime, and nine green hosted checks (`e2a9018`). The maintainer reported
manual GUI verification and merge.

The M4.4 maintainer acceptance (2026-11-25 UTC, working tree based on
`e2a9018`) reported 88 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, desktop 43/38
and core-only 31/32 CTests (normal/sanitized), and nine green hosted checks
(`8dc778f`). The maintainer reported manual GUI and offline administrative
verification and merge.

The M4.5 maintainer acceptance (2026-11-25 UTC, working tree based on
`8dc778f`) reported 90 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, desktop 44/39
and core-only 32/33 CTests (normal/sanitized), matching OpenSSL 3.5.5 headers
and runtime, and nine green hosted checks (`a1cf0b0`). The maintainer reported
manual GUI verification and merge.

The M4.6 maintainer acceptance (2026-11-25 UTC, working tree based on
`a1cf0b0`) reported 92 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, desktop 45/40
and core-only 33/34 CTests (normal/sanitized), and nine green hosted checks
(`779e8a5`). The maintainer reported manual GUI verification and merge.

The M4.7 follow-up maintainer acceptance (2026-11-25 UTC, working tree
based on `931bd1b` with the follow-up changes) reported 94 PASS, 0 FAIL,
0 SKIPPED, 0 BLOCKED, desktop 47/42 and core-only 35/36 CTests
(normal/sanitized), strict QML and installed systemd success. The maintainer
reported manual GUI verification and merge after nine green hosted checks
(`8634c76`). This accepts only the implemented read-only foundation.

The M4.8 maintainer acceptance (2026-11-25 UTC, working tree based on
`8634c76` with M4.8 changes) reported 96 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED,
desktop 48/43 and core-only 36/37 CTests (normal/sanitized), 43 structural
verifiers, strict QML, installed systemd and isolated network checks. The
maintainer reported manual GUI verification and merge after nine green hosted
checks (`79c7a49`). This is composed library-level authentication evidence,
not operational socket or release qualification.

The M5.1 follow-up maintainer acceptance (2026-11-25 UTC, working tree
based on `e98a7b5` with the corrective changes) reported 98 PASS, 0 FAIL,
0 SKIPPED, 0 BLOCKED and all 322 CTest executions (50/45 desktop, 38/39
core-only, normal/sanitized). The caller had inheritable-only capabilities;
removal with unchanged caller passed. The maintainer reported independent
foreground execution, clean Ctrl+C exit, rejection of invalid configuration,
manual GUI verification and merge following nine green checks (`b25cf83`).
The initial 87 PASS, 8 FAIL, 3 SKIPPED, 0 BLOCKED run is superseded, not erased.

The earlier M3.8 run included 34 structural verifiers; official REUSE, strict QML checks, installed systemd,
and the isolated M3.5–M3.7 live regressions passed. This snapshot is historical
evidence, not an assertion about any subsequent revision or environment.
No independent audit, release artifact qualification or comprehensive threat
closure is claimed. See the [toolchain matrix](development/TOOLCHAIN_TEST_MATRIX.md)
and [evidence guide](development/VERIFICATION_EVIDENCE.md).

### UX19.2 final local timing and diagnostic corrective

Maintainer-reported preflights on `da2d436` passed all three actual direct NTFS-3G, FAT32 and exFAT desktop/manager, concurrent authenticated delivery, abrupt lost-ACK restart, media substitution refusal, indexed reconstruction, actual capacity rollover, exact reconciliation and verified cleanup workloads. Each reconciled 160 unique records (480 total); elapsed 190.008/183.515/184.418 s, peak FD 24/23/23 and peak RSS 14300/14284/14348 KiB respectively. All nine hosted checks passed per maintainer. The final local run on `da2d436` failed in 26m44s (219 PASS, 2 FAIL, 13 SKIPPED, 0 BLOCKED); 680 of 682 CTests passed. Debug GUI navigation p95 was 269.416 ms against 200 ms, while filter/query/frame/RSS passed. The sanitized core-only split-storage contract exceeded its 75 s ceiling (75.17 s) without phase output. The preceding complete target run measured 152.926 ms debug navigation and 61.13 s sanitized core-only storage; other native storage lanes also slowed in the failed run. Host contention is plausible, not established.

The GUI test now observes scheduler sleep overshoot and optional Linux CPU PSI before each scale-factor process, seeking three consecutive quiet half-second samples (delay <=20 ms and available PSI <=15%) within 24 observations / nominal 12 seconds per scale. Missing PSI is reported; a busy deadline still executes the actual benchmark exactly once. Aggregate workload PSI is reported when available, never used to excuse a failed measurement. All original timings, sample inventories, scales, workload, query/audit/evidence requirements and process/CTest deadlines remain unchanged. The existing 200 ms navigation/filter budget is not relaxed. The split-storage aggregate test alone receives a 150 s ceiling in sanitizer presets (75 s otherwise), retaining all assertions and sanitizer settings; immediate output and fixed heavy-phase labels improve timeout diagnosis. No production C++ or QML changes, warning suppressions, test retries or skipped performance gates. This is a qualification timing/diagnostic correction, not a proven production performance repair. The target must requalify both failing tests and then the full 286 gates, 129 verifiers and 682 single-execution CTests; the previously passed operational workloads do not replace final same-run evidence. UX19.3 held until acceptance and merge.

## Development roadmap

| Stage | Status |
| --- | --- |
| M0 — requirements, threat model, architecture and governance | Complete |
| M1 — C++/Qt foundation, testing and CI | Complete |
| M2 — manager, IPC, audit, health, systemd and desktop lifecycle | Complete |
| M3 — LAN scope policy, firewall, isolated tests and GUI inspection | Complete through M3.8 |
| M4 — identity, PKI and secure agent enrollment | M4.8 accepted; issue #40 remaining capabilities open |
| M5–M7 — functional SIEM foundations | M7.9 mapping accepted; #63/#64/#65/#66 remaining scope open; later UX18–UX20 accepted local storage and retention integration |
| M8–M12 — advanced security operations | M8.1–M8.10 implemented foundations accepted; UX1–UX5 accepted; M9.1 native inventory accepted; M9.2 correlation foundation accepted; M9.3 connection telemetry foundation accepted; M9.4 syslog adapter accepted; M9.5 passive sensor foundation accepted; M9.6 relationship presentation accepted; M9.7 offline network detection accepted; M9.8 network intelligence regression accepted; LIVE1 local observation accepted; LIVE2 passive acquisition accepted; LIVE3 local aggregate evidence accepted; LIVE4 local review accepted; LIVE5 live presentation accepted; LIVE6A receipt adapter accepted; LIVE6B.1 connected TCP accepted; LIVE6B.2 outbound owner accepted (scoped); LIVE6C device ingress owner accepted (scoped); LIVE6D.1 background evidence accepted; LIVE6D.2 segmented rotation accepted; LIVE6D.3 local review journal accepted; LIVE6D.4.1 manager indexing accepted; LIVE6D.4.2 single-peer ingress accepted; LIVE6D.4.3 explicit agent delivery accepted (scoped); LIVE6D.4.4 device-only manager accepted (maintainer-reported); LIVE6D.4.5 stored authentication detection accepted; LIVE6D.6 composed operational integration accepted (scoped); UX6 shell refinement accepted; UX7 status bar refinement accepted; UX8 Settings accepted; UX9 durable desired storage accepted; UX10 native activation accepted (scoped); UX11 split processing accepted (scoped); UX12 event investigation accepted (scoped); UX13/UX13.1 accepted; UX14–UX18 accepted within delivered scope; UX19 local-drive compatibility accepted (network deferred); UX20-A–F local operational retention and sustained finite reuse accepted; physical LAN, endurance and full release qualification outstanding |
| M13–M15 — qualification, packaging and v1.0.0 | Planned |
| M16 — possible KDE community adoption | Post-v1.0 aspiration |

[GitHub milestones](https://github.com/SpilledMilkFactory/KnetSentry/milestones)
are the live issue-tracking authority. See [release objectives](development/RELEASE_OBJECTIVES.md)
for the detailed release bar and [documentation index](README.md) for the technical
contracts. No future issue is marked accepted by this roadmap.

### UX19 local-drive acceptance and UX20-A

Target closeout corrective acceptance finished 2026-12-04 UTC: 286 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 682 distinct CTest/preset executions, guarded installed manager refresh and live systemd passed. Maintainer reports nine successful hosted checks on `153ffb5`, GUI review and PR #282 merge. UX20-A adds a read-only sealed generation age assessment; no automatic retention, deletion or persistent format change. See [UX20](development/UI_REFINEMENT_UX20.md). Target qualification pending.

### UX20-A acceptance and UX20-B.1

Target UX20-A acceptance completed 2026-12-04 UTC: 287 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 682 distinct CTest/preset executions; installed manager equality and live systemd passed. Maintainer reports all nine hosted checks on `2077320`, manual GUI review and merge. UX20-B.1 introduces versioned catalog-bound sealed receipt commitments and read-only content comparison, preserving legacy receipt reads and interrupted manifest recovery. Existing V1 leaves require later backfill; protected references and expiry authority remain open. No automatic retention or production ACK changes. See [UX20](development/UI_REFINEMENT_UX20.md). Target candidate qualification pending.

### UX20-B.1 acceptance and UX20-B.2

Target UX20-B.1 acceptance completed 2026-12-04 UTC: 287 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 682 distinct CTest/preset executions; installed manager refresh/equality and live systemd passed. Maintainer reports nine hosted checks on `0c97f61`, GUI review and merge. UX20-B.2 introduces explicit generation-local legacy receipt backfill through catalog-bound V4 records and verified pending publication recovery, without changing production acknowledgments or enabling deletion. See [UX20](development/UI_REFINEMENT_UX20.md). Target qualification of this candidate remains required.


### UX20-B.2 acceptance and UX20-B.3.1

Target UX20-B.2 acceptance completed 2026-12-04T05:57:34Z: 287 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 682 distinct CTest/preset executions; installed manager refresh/equality and live systemd passed. Maintainer reports nine hosted checks on `ab1e2a3`, GUI review and merge of PR #285. UX20-B.3.1 adds catalog-bound, independent raw/index generation hold flags with a shared compare-and-set revision, verified interrupted publication and no deletion or production ACK changes. Protected reference integration and per-role expiry authorization remain active follow-up. See [UX20](development/UI_REFINEMENT_UX20.md). Target candidate qualification pending.

### UX20-B.3.1 acceptance and UX20-B.3.2 protected reference candidate

Target acceptance completed 2026-12-04T07:01:55Z: 287 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, all 682 distinct CTest/preset executions; installed manager equality and live systemd passed. Maintainer reports nine hosted checks on `b7d3845`, GUI review and merge of PR #286. UX20-B.3.2 adds a bounded catalog-bound V6 independent protected reference state, revision-checked mutation and verified interrupted recovery. Durable expiry authorization and operational case integration remain outstanding; no evidence deletion or ACK changes. See [UX20](development/UI_REFINEMENT_UX20.md). Target candidate qualification pending.


### UX20-B.3.2 corrective candidate — complete original UX20-B.3

Initial target acceptance failed at GCC 15.2 `linux-analysis` compilation (`-Werror=dangling-pointer` in a temporary reference-vector comparison); 6 PASS, 1 FAIL, 2 SKIPPED, 0 BLOCKED, remaining qualification not executed. The correction uses explicit scalar comparisons and establishes V7 durable policy/time/protection-revision-bound expiration decisions, cancellation, stale-decision refusal and verified pending recovery. Physical reclamation, independent post-expiry index verification and operational scheduling remain disabled. Focused strict compilation and native-development/direct-volume/legacy recovery tests passed on the corrective candidate; full target qualification remains mandatory. Once accepted, proceed directly to UX20-C, then D, E and F, with no new B.3 subdivision. See [UX20](development/UI_REFINEMENT_UX20.md).


### UX20-B.3 acceptance and UX20-C independently verifiable sealed index candidate

Target B.3 corrective acceptance completed 2026-12-04T15:51:34Z: 287 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 682 distinct CTest/preset executions; installed manager equality and live systemd passed. Maintainer reports nine hosted checks on `509a47d`, GUI review and merge. UX20-C adds a bounded catalog-bound V8 immutable indexed summary on the index volume, verified publication and recovery, independent sealed-index search and existing sealed receipt proof continuity without raw bytes. Ordinary search still requires expected evidence; no intentional expiry state, deletion, production ACK change or automatic migration yet. UX20-D owns the durable expiry and reclamation boundary; E and F follow without further subdivisions. See [UX20](development/UI_REFINEMENT_UX20.md). Target candidate qualification pending.

### UX20-C acceptance and UX20-D crash-safe evidence reclamation candidate

Target UX20-C acceptance completed 2026-12-04T16:53:20Z: 287 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 682 distinct CTest/preset executions; installed manager equality and live systemd passed. Maintainer reports nine hosted checks on `42f3bd2`, GUI review and merge of PR #288. UX20-D adds explicit V9 catalog-bound intent/completion and exact local role deletion inventories, native/direct safe cleanup and restart recovery, ordinary search and receipt continuity after authorized expiry. Automatic production scheduling remains disabled; UX20-E supplies operational configuration, capacity policy and protection reconciliation, UX20-F sustained qualification. Focused strict compilation and native/direct development regressions passed; actual mounted-driver and full target qualification pending. No additional milestone subdivision or network storage work.

### UX20-D corrective candidate

Initial target run stopped in `linux-analysis` with seven enum-cast and one private-structure padding analyzer diagnostics (6 PASS, 1 FAIL, 2 SKIPPED, 0 BLOCKED). The correction validates named enum values before producing typed summaries, reorders private owner members while retaining control-lock lifetime, and checks malformed retained-index domains after authorized raw expiry. Focused GCC 14.2 strict compilation and reclamation/index/age regressions passed; complete target acceptance remains mandatory. No change to V9 persistence, deletion authorization, network deferral or the UX20-E/F roadmap. See [UX20](development/UI_REFINEMENT_UX20.md).


### UX20-D acceptance and UX20-E operational retention candidate

Target UX20-D corrective acceptance completed 2026-12-04T18:19:46Z: 287 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED, 682 distinct CTest/preset executions, 46m56s; installed manager equality and live systemd passed. Maintainer reports nine hosted checks on `a09f6b6`, GUI verification and merge of PR #289. UX20-E adds opt-in independent age and role-local capacity pressure policies, private KSP3 persistence, stopped-manager Settings, audited serialized scheduling and revision-checked same-user protection IPC. Focused GCC 14.2 native/direct and simulated role pressure, policy persistence and status decoding passed. Full Ubuntu target, mounted-driver and GUI qualification remain required. Metadata growth, protection bounds and proactive pressure limits are documented in [UX20](development/UI_REFINEMENT_UX20.md). UX20-F remains sustained operational qualification; network storage stays deferred.

### UX20-E corrective candidate

Initial target acceptance (2026-12-04T19:10:10Z) passed all seven preset builds and 682 distinct CTest/preset executions, including analysis, Clazy, sanitizer and UX20-E focused contracts. It stopped at the inherited UX18-F actual manager recovery fixture's audit preflight (`NameError: name 'retention' is not defined`); summary 276 PASS, 1 FAIL, 9 SKIPPED, 0 BLOCKED. No mounted UX20-E operational verdict was reached. Correct the accidental retention argument in the audit-only helper, explicitly separate configured-volume command construction, and run a mocked no-mount startup/argv regression through the existing UX20 verifier before builds. The mounted fixture and all skipped downstream gates remain mandatory. No production policy, evidence mutation, persistent format or privilege changes; UX20-F remains next after successful acceptance. See [UX20](development/UI_REFINEMENT_UX20.md).

### UX20-E second corrective candidate

First corrective target acceptance finished 2026-12-04T20:35:33Z: 282 PASS, 1 FAIL, 3 SKIPPED, 0 BLOCKED, all seven builds and 682 distinct CTest/preset executions passed. Actual UX20-E manager protection, scheduled expiry and historical IPC passed, as did actual native/direct retention tests and the ext4 concurrent workload. NTFS-3G final concurrent ingress failed during automatic quota-rollover status observation; the manager was still running and the old client discarded its underlying error. Add bounded framed transport diagnostics and a 20-second read-only observation budget within the unchanged 400-second phase, preserving ordinary five-second requests and all workload/evidence checks. Timeout is a hypothesis, not a confirmed root cause; no production timeouts or behavior change. The new no-mount socket regression is integrated into the existing early reference preflight. Full target qualification and responsiveness investigation remain required; no new subdivision. See [UX20](development/UI_REFINEMENT_UX20.md).

### UX20-E third corrective candidate

Second corrective target acceptance finished 2026-12-04T21:40:08Z: 283 PASS, 1 FAIL, 2 SKIPPED, 0 BLOCKED; all seven builds and 682 CTest/preset executions passed. Actual retention and NTFS-3G final concurrent ingress passed. FAT32 failed during live native head observation after manual raw handoff; exFAT final ingress and live systemd were skipped. A real rename-over-open race is reproduced in a disposable local regression; target metadata was not logged, so the cause remains provisional. Bound live-only authority reopening to verified replacement in a pinned parent; preserve strict final reconciliation and report metadata on refusal. No production changes or timeout increase. Full target acceptance remains required. See [UX20](development/UI_REFINEMENT_UX20.md).


UX20-E final target acceptance completed 2026-12-04T22:50:25Z: 287 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 682 distinct single-execution CTest/preset combinations, actual local storage/manager fixtures, installed manager equality and live systemd passed. Maintainer reports nine hosted checks on `1d56eab`, GUI verification and merge of PR #290. UX20-F candidate extends the existing native/direct driver and authenticated manager workloads with sustained retention and corrects reclaimed-slot reuse. Focused native/direct development reuse and pressure contracts passed; full target acceptance remains required. Finite evidence-space reuse is distinct from indefinitely bounded authority metadata. See [UX20](development/UI_REFINEMENT_UX20.md).

### UX20-F corrective candidate

Initial target acceptance finished 2026-12-04T23:49:13Z: 277 PASS, 1 FAIL, 8 SKIPPED, 0 BLOCKED. All seven preset builds and 682 distinct CTest/preset executions passed, including four-cycle native/direct reuse and the actual UX20-E manager protection/expiry fixture. The ext4 combined workload reached its new aged retention seed but the retention manager exited 5 before readiness. Reproduce non-reusing TCP bind refusal after an active close; isolate independent fixture ports (35484 inherited, 35485 retention), keep the same retention port on restart, check binding once as the ordinary fixture user and report bounded startup audit labels on failure. Original target errno was not captured, so residual TCP state is a hypothesis; full target acceptance remains required. No production socket reuse, fallback, timeout relaxation, persistent-format change or additional milestone. See [UX20](development/UI_REFINEMENT_UX20.md).

### UX20-F second corrective candidate

First corrective target acceptance finished 2026-12-05T00:45:57Z: 282 PASS, 1 FAIL, 3 SKIPPED, 0 BLOCKED; all seven builds and 682 distinct CTest/preset executions passed. The complete actual ext4 retention-enabled ingress, pressure, expiry and restart passed (available raw bytes 17698816 to 17944576). NTFS-3G inherited ingress and initial new manager expiry/protection checks passed, but the raw available-space increase assertion failed. FAT32/exFAT final operational workloads and live systemd were skipped. Tiny resident NTFS evidence objects are a plausible explanation; actual block counts and failing capacity samples were not logged. Use shared long legal fixture cursors, require actual allocated raw record data before manager startup, log capacity samples, preserve strict positive free-space gains and reconcile the measured records against committed deletion inventories. Full mounted-driver and target acceptance remain required; no production changes or new milestone. See [UX20](development/UI_REFINEMENT_UX20.md).
