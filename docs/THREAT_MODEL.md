<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Current portable threat model and verification matrix (RECLAIM-01)

Supersedes the distributed threat-model assumptions of historical [M0.3 #3](https://github.com/SpilledMilkFactory/KnetSentry/issues/3) and [PR #146](https://github.com/SpilledMilkFactory/KnetSentry/pull/146). Reclaim protected assets, boundaries, abuse cases, risk tracking and verification ownership; the old agent/daemon trust boundaries are not active. This is a maintainer engineering assessment, not independent audit, formal assurance, or release sign-off. See [portable policy](PORTABLE_POLICY.md) for concrete platform, configuration and resource requirements. IDs below use the current `TB-P*`/`TH-P*` namespace; historical IDs remain in Git and are not silently reassigned.

## Assets and adversaries

Protect scope/authorization and configuration, capture availability, local evidence (raw PCAP, packet index, session provenance, software history, transport alerts/incident transitions), memory-only observations and names, local intelligence catalogs and their provenance, operator decisions, executable/dependency integrity, and network forwarding availability. Protect confidentiality, integrity and availability separately. Untrusted LAN endpoints, spoofed traffic and hostile peers can supply crafted headers, false identities and high volume. An operator can accidentally authorize the wrong input, type private data into a public search, enable retention or delete evidence. Imported local files/catalogs may be crafted or stale. A malicious local user/process or removable-media provider may replace writable settings, databases or paths; administrator/OS compromise is outside the application's ability to contain. A malicious upstream, DNS/proxy, CA compromise or dependency update may affect source trust. Power/network loss and full/slow storage need not be malicious. Future logs, event export and AI add trust boundaries only when implemented.

## Trust boundaries

| ID | Boundary and data flow | Enforcement / residual |
|---|---|---|
| TB-P01 | Operator → scope, capture/discovery and independent consent | Explicit confirmation; in-memory authorization, no silent resume; operator error remains possible |
| TB-P02 | Network/NIC → libpcap → accepted metadata | BPF plus structural and exact scope/VLAN parsing; no packet injection; spoofing and incomplete visibility remain |
| TB-P03 | Acquisition → bounded memory/recording/history consumers | Bounded queues, separate counters and joined shutdown; same process, no privilege separation |
| TB-P04 | Portable INI/local storage → application | Version/shape/range/path validation, per-volume identity, prepared SQL; no hostile-local-writer or concurrent-replacement guarantee |
| TB-P05 | Explicitly selected evidence/import → local parser/index | Bounds, source identity and read-only paths where applicable; input is not proof of capture authorization |
| TB-P06 | Public NVD/MITRE → TLS/import → catalogs | Explicit authorization, fixed providers, bounded import, no automatic private evidence egress; trust store and upstream content untrusted |
| TB-P07 | Historical/derived data → UI, clipboard and operator | Source/uncertainty labels, consent boundaries; clipboard/screenshots and operator choices can disclose data |
| TB-P08 | OS, administrator, binary and dependencies → whole process | Ordinary user, reviewed fixed executable, external access provisioning; no daemon sandbox, full process retains capability |
| TB-P09 | Physical Linux bridge → gateway/LAN forwarding | Read-only topology and input validation; kernel forwarding independent of app but not power/hardware loss |
| TB-P10 | Future explicit logs/normalization/export/AI → data and UI | Not implemented here; require bounded parsing, provenance, privacy and separate review in assigned milestones |

## Risks and verification ownership

Status is for the **accepted PR #335 baseline** or the new candidate as stated. Existing CTests/fixtures are mapped to evidence, not a claim of exhaustive adversarial coverage. All new desktop tests and the full native run are pending maintainer qualification. Physical IDs refer to the private ledger, not public network details.

| Threat ID / boundary | Abuse case | Mitigation / invariant | Verification owner and evidence | Remaining risk / tracking |
|---|---|---|---|---|
| TH-P01 / TB-P01,04 | Corrupt, oversized or future-version configuration silently activates retention, recording, schedule or new identity | Reject unsupported security settings before normal startup; preserve valid ID/pools and legacy approvals | RECLAIM-01 `storage_pool`, `map_refresh`, CFG-01/02; new tests pending desktop | Qt codec and local writer trust; no authenticated configuration or live reload |
| TH-P02 / TB-P01,02 | Unauthorized probe or out-of-scope capture, incorrect tag/family | Active scope validation, source binding, selected input/topology and independent passive classification | `discovery_core`, `loopback_probe`, `pcap_filter`, `traffic_core`, full-inline; baseline accepted | OS route selection, address spoofing and topology races; SUSTAIN-02, M13 |
| TH-P03 / TB-P02,03 | Crafted Ethernet/IPv4/IPv6/TCP/UDP/DNS or truncated headers | Structural length checks, bounded extension parsing, unsupported data unknown, no reassembly/injection | `traffic_core`, `packet_index`, `pcap_filter`, isolated DNS and sanitizer fixtures | Parser defects, encrypted traffic and new formats; M13 fuzz/adversarial review |
| TH-P04 / TB-P02,07 | Spoofed addresses, banners or historical identity cause false attribution | Scope separation, weak claims labeled, version and product evidence separated | `identity_core`, `cve_applicability`, `storage_db`, `map_refresh`; VULNCTX-01/02 | Event-time MAC/VLAN/IPv6 binding missing; RECLAIM-04, M10 |
| TH-P05 / TB-P03,09 | Flood exhausts CPU/RAM/queues, blocks forwarding or hides detection pressure | Collection bounds, refusal/drop/eviction counters; one approved capture handle; kernel forwards independently | `traffic_core` pressure/concurrency, isolated forwarding/loss; baseline accepted | Not hard total RSS/latency/throughput limits; SUSTAIN-02/03/05/06, public M14 |
| TH-P06 / TB-P04 | Changed mount, symlink, wrong database, full disk or partial write | Private portable root, per-role device/root checks, reserve, SQLite prepared transactions and schema checks | `storage_pool`, `storage_db`, `packet_index`, `offline_demo` | TOCTOU, local tampering, sudden disconnect and OS ACL differences; RECLAIM-03, SUSTAIN-04/06/07 |
| TH-P07 / TB-P04,05,07 | Retained artifact tampered/deleted or false provenance inferred | Original IDs/time and explicit missing/partial evidence; current database integrity checks | `storage_db`, `packet_index`, history and observation tests | No cryptographic custody guarantee; RECLAIM-03, public M11 |
| TH-P08 / TB-P01,03,07 | Sensitive payloads/names/alerts retained or disclosed without consent | Separate recording/full frame/live metadata/history controls; memory-only DNS clearing and no DNS-derived history | `traffic_core`, `storage_db`, `map_refresh`, inline worker history fixture | Memory not securely erased, raw headers may contain data; clipboard and backups; RECLAIM-02/03/08, M13 |
| TH-P09 / TB-P06,07 | Private data sent to intelligence provider or malicious redirect/record execution | Explicit public terms/dates/offsets, no automatic device-to-feed join, manual redirects and plain-text source refs | `cve_intelligence`, `cpe_intelligence`, `cve_applicability`, `attack_intelligence`, `map_refresh` | Operator may type sensitive search; system reverse DNS and public HTTPS proxy/CA risks; M13 |
| TH-P10 / TB-P04,06 | Corrupt/stale/untrusted catalogs or unsupported version interpreted as confirmed exploit | Bounded transactional imports, source provenance, explicit product/version interpretation | `cve_intelligence`, `cpe_intelligence`, `cve_applicability`, `attack_intelligence`; VULNCTX-01 | Catalog freshness, backports/configurations and external trust; M13 |
| TH-P11 / TB-P03,04,07 | Repeated events or overlapping correlation cause false incident or stale state overwrite | Bounded deduplication, exact scope, distinct examples; operator-managed incidents and version checks; protect active incidents | `traffic_core`, `defensive_findings`, `storage_db`, `map_refresh`, inline fixture | Fixed thresholds/windows, false negatives/positives; RECLAIM-06, public M10/M11 |
| TH-P12 / TB-P03,04,09 | Abrupt exit, hardware failure, topology change or storage loss drops evidence or disrupts LAN | Worker stop/join/drain, checkpoint, pending diagnostics, topology refusal; no automatic bridge modification | `loopback_probe`, `storage_pool`, `map_refresh`, full-inline; DETECT-02 | Crash/power failure and physical inline availability not certified; SUSTAIN-04/06 |
| TH-P13 / TB-P08 | Local privilege misuse or compromised supply chain | Normal-user GUI, administrator-installed root-owned capture executable, no agent/daemon/NET_ADMIN; pinned checkout, strict builds | Existing CI, manual capability/hash identity, security review | Process-level raw access, package/driver/ABI/license review outstanding; M13/M15 |
| TH-P14 / TB-P05,10 | Malformed imported logs or normalized events, export/notification leak, later AI injection | Not implemented; require explicit local import, typed source/unknowns, bounded export, consent and adversarial fixtures before release | RECLAIM-02/03/05/07/08, M12/M13 (planned) | Do not claim protections for unimplemented features |
| TH-P15 / TB-P07,09 | Quiet/no-match or green status mistaken for secure network or full coverage | Explicit unavailable/partial/observed labels; no exploit verdict | Existing saved/live viewer and GUI regressions; RECLAIM-09/10/11/12 future | Human interpretation and unobservable paths; SUSTAIN-02/05 |

## Verification gates

Every implementation PR preserves existing strict warnings, named CTest inventory, isolated namespace fixture, negative consent/scope behavior, privacy and source evidence labels. Full-inline runs use early sudo only for the disposable Linux namespace fixture; never scan the production LAN to manufacture a positive alert. Reuse the one execution of each named CTest per preset in one acceptance run. Qualification must distinguish portable-core Windows/macOS jobs from native desktop and physical tests. Record exact source revision, tested executable bytes, actual observed results, unexecuted tests and failures. Evidence for RECLAIM-01 requires existing 16+16 desktop CTests including config and schedule regressions, isolated fixture, rendered CFG-01/02, seven hosted jobs; sustained physical performance remains explicitly deferred. Independent audit and adversarial fuzzing remain public M13 rather than a claim of present verification. No new security feature is accepted merely by documenting an intended mitigation.


## RECLAIM-02 verification update

TB-P07/10, TH-P04/08/15: lazy typed projection is now implemented for supported existing sources. `traffic_core` checks source identity/time semantics, bounds, unknowns, IPv6/VLAN, consent and redaction. `map_refresh` covers retained and live previews and explicit local file writer eligibility. The [normalization contract](EVENT_NORMALIZATION.md) documents remaining local export, stale evidence and incomplete-schema risks; normalized output is not an attack verdict. Workstation and hosted qualification pending; log import, cryptographic integrity and full adversarial validation remain subsequent work.


## RECLAIM-03 operational audit and evidence protection

See [Operational audit, evidence integrity and retention](OPERATIONAL_AUDIT.md) for the current bounded local journal, SHA-256 baselines and import receipts, explicit raw protection, conservative active-incident hold and limitations. Existing privacy/authorization and raw/indexed storage contracts remain. Journal failures are visible; raw automatic deletion is refused if protection state is unavailable. Indexed rows are not individually pinned. Native workstation qualification and SUSTAIN-01–08 remain pending as applicable.


## RECLAIM-04 — scoped asset history

See [Scoped asset observations and relationships](ASSET_HISTORY.md). Separate opt-in local bounded history records new acquisition-scoped discovery/DHCP claims and sampled IPv4/IPv6 communication relationships; no IP-only identity, no routed MAC inference, no retroactive backfill, no automatic product attribution. Exact event-time queries preserve ambiguity and expiry. Existing evidence schemas and approval boundaries remain. Native qualification pending; physical campaign unchanged.

Identity ambiguity and stale claims: exact acquisition scope, source type, time bounds and independent MAC claims; incomplete query, absent evidence and conflict do not establish identity. Resource exhaustion: bounded rows, transactions, sampling and page budgets, with gaps surfaced. Sensitive data: separate session-local opt-in, no names or payload, private local history and explicit clear. Hostile local administrator, identical reused acquisition context, dropped/expired evidence and clock changes remain outside proof guarantees.


## RECLAIM-05 — authorized local log ingestion

Dashboard **Import and review authorized local logs...** offers bounded, explicitly selected RFC 3164/5424 subset and endpoint security TSV v1 files. Preview separately from durable retention. Source, time and outcome are claims, not verified asset identity or compromise. The separate private `local_logs.sqlite` stores only minimized fields and SHA-256 provenance (4096 rows, 30 days by import time, 200 per page); no raw messages, collection service or new privilege. See [authorized local log imports](LOCAL_LOG_IMPORT.md) for exact format, privacy, resource, time and trust contracts. Detection and unified search follow RECLAIM-06/07. Native desktop and sustained physical qualification remain separate.


## RECLAIM-06 — rule registry and detection policy

See [Defensive rule registry and policy](RULE_POLICY.md). Stable version-1 rule identities, validated temporary enable/disable and bounded threshold overrides apply to saved, live and consented DNS review at defined boundaries. Imported endpoint TSV review derives one finding per explicit qualifying retained claim, with separate source/import times and preview-only normalized provenance. No new collector, storage, privilege or automatic incident; historical alert thresholds remain original. Default behavior and documented time-base differences preserved.


### Unified event explorer

Dashboard provides bounded local cross-source search, typed time/provenance labels, exact source recheck and explicitly approved eligible-page export. See [Unified event explorer](EVENT_EXPLORER.md) for limitations, source budgets and privacy boundaries.

### RECLAIM-08 notification boundary (TH-P14 / TB-P05,10)

Fixed enum-only categories and numeric counts are distinct from underlying evidence. DNS-derived alerts are excluded and live transport notice rows cannot be persisted. Explicit opt-in Qt window attention has no message body and resets off at launch. Generic durable rows reside in the existing private audit database with bounded age/count, fail-closed writes and independent lifecycle; clearing a notice never changes incident state. No external delivery or verified safety verdict. Physical performance and native desktop qualification remain separate.

### RECLAIM-09 dashboard boundary (TH-P14 / TB-P05,10)

The dashboard reads authorized existing aggregates and bounded retained rows, without new acquisition, export or persistence. Local wallboard hides source/scope/path identifiers; aggregates remain sensitive to observers. No safety verdict follows from empty or incomplete observations. Distinct time bases, sample ceilings, stale labels, gaps and independent pause prevent misleading continuity. Read-only worker connections return aggregate values; filesystem stalls and sustained physical resource use remain qualification limitations.

### RECLAIM-10 communication graph (TH-P11, TH-P15 / TB-P03,04,07,09)

Independent source samples, scope/VLAN/family keys, observed direction bits, explicit omissions and unknown asset counts prevent fabricated topology/identity or combined counts. Graph detail is private; context searches are address-only unbound leads. Source recheck is point-in-time; no export, new acquisition, persistence or network requests. See [Communication graph](COMMUNICATION_GRAPH.md). Physical responsiveness and desktop qualification remain pending.


### Investigative timeline

[Investigative timeline](INVESTIGATIVE_TIMELINE.md) provides chronological sampled lanes, synchronized evidence selection, separate occurrence/receipt/untimed clocks and exact related record navigation without new acquisition, identity joins or causal inference.

RECLAIM-11 specifically requalifies TB-P04/P05/P07 and TH-P04/P05/P07/P08/P11: only exact normalized source rechecks, bounded snapshot layout, scope-bound references, separate clock bases and no automatic acquisition or export. Clock reversal is an observed source-order discrepancy, not a corrected clock or causal assertion. Existing process-level privileges, local-writer/TOCTOU and non-authenticity limitations remain.

### RECLAIM-12 presentation preferences (TB-P04/P07; TH-P01/P05/P08/P15)

Bounded optional layout values restore only view visibility and the investigation split. Invalid presentation fields default without overriding valid security-sensitive configuration or authorization; existing malformed/unsupported configuration refusal remains. The wallboard is still a separate explicit redacted projection. Hidden panels can be restored from always-accessible controls. No network, raw storage, retention consent, evidence export, or identity semantics change. Tests extend dashboard_model, storage_pool and map_refresh; rendered native and physical qualification are distinct.
