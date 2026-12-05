<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# KnetSentry — Release Objectives and Acceptance Strategy

**Status:** Release criteria remain prospective; development is accepted through
LIVE5 (accepted local acquisition, passive sampling, consented aggregate evidence, deterministic local review and partial live presentation; M9.8 foundations accepted). LIVE6A is an accepted authenticated receipt integration foundation. LIVE6B.1 is an accepted connected TCP transport foundation. LIVE6B.2 outbound ownership is an accepted scoped increment; LIVE6C device ingress ownership is accepted (scoped); LIVE6D.1 background evidence execution is accepted; LIVE6D.2 bounded evidence rotation is accepted; LIVE6D.3 local review journal and acknowledgement is accepted; LIVE6D.4.1 explicit manager pending indexing is a candidate; manager ingress, executable integration and operational qualification remain required. See [current project status](../PROJECT_STATUS.md). Release success requires
implementation and repeatable evidence against the intended artifacts.

## 1. Release target

The first stable target is **KnetSentry v1.0.0** for **Ubuntu 26.04 LTS
AMD64/x86-64**. Planned deliverables include a Qt 6/Kirigami desktop, a
manager service, an agentless network-sensor capability, and an **optional**
endpoint agent, packaged with appropriate dependencies.
The desktop must operate under GNOME and KDE Plasma on the supported OS.

M0 established documentation; M1 established the [CMake foundation](BUILD_FOUNDATION.md)
and [hardening](HARDENING_AND_ANALYSIS.md). M2 added the lifecycle-only manager,
authorized local IPC, health, audit and desktop controls. M3 added tested network
policy and isolated firewall foundations plus read-only scope inspection.
Operational monitoring and production release qualification remain future work.
A core-only build does not qualify the desktop or production security requirements.

## 2. Roadmap stages

| Stage | Milestones | Target outcome |
| --- | --- | --- |
| Foundation | M0–M3 | Documented requirements, Qt shell, manager, tested network boundary |
| Functional SIEM | M4–M7 | Agentless sensor/gateway events, optional enrolled agents, storage, deterministic alerts |
| Advanced security operations | M8–M12 | SOC dashboards, assets, correlation, incidents, optional offline AI |
| Production qualification | M13–M15 | Security review, long-run reliability, Ubuntu packages, v1.0.0 release |
| KDE community adoption | M16 | Separate post-v1.0 Incubation/Review effort, subject to KDE approval |

## 3. Functional release criteria

1. Install and operate the manager and Qt desktop on Ubuntu 26.04 AMD64;
   validate both supported desktop environments.
2. Approve local monitoring network/sensor scopes and ingest observable
   network telemetry from a device **without software installed on that
   device**. Passive identification of unknown devices within approved scope
   is supported; optional agent enrollment remains explicitly authorized.
3. Collect selected real network/gateway telemetry, and optional host telemetry,
   using secured sensor transport where applicable, with source attribution,
   device identity confidence, coverage limitations, and fault reporting.
4. Validate, normalize, attribute, retain, search, and inspect events.
5. Run reproducible deterministic detection rules and generate alerts linked
   to supporting records; preserve source and confidence limitations.
6. Correlate supported multi-host events without inventing data from devices
   that do not provide authorized telemetry.
7. Create an incident, attach evidence, document an investigation, and export
   an appropriately authorized and accurate report.
8. Repeat the core workflow **with AI disabled**; if AI is enabled, validate
   local execution, process isolation, and visible AI attribution.
9. Verify installation, upgrade, and removal behaviors on clean supported
   Ubuntu systems using the exact intended release packages.

The **required agentless integration demonstration** is a smart-home device or
printer within an approved local network communicating with a simulated or
legitimate external destination, with the traffic delivered by a configured
sensor or gateway export and an evidence-backed behavior alert produced **with
no software installed on the monitored device**. The GUI must show which
networks/devices are covered and which are not. A separate optional-agent
scenario exercises a controlled SSH authentication sequence. Neither test
probes unrelated remote systems. Optional external-intelligence feeds must
be separately authorized and are not required for core SIEM operation.

## 4. Security release criteria

- Explicit monitoring-source boundaries, authenticated LAN transport, and
  optional provider-restricted HTTPS intelligence egress; IPv4/IPv6 and
  host-level enforcement must fail closed for the affected operation.
- Local monitoring must function without Internet connectivity and without
  transmitting private evidence to external providers by default.
- Tested enrollment, credentials, mutual authentication, authorization,
  revocation, privilege isolation, and secure administrative IPC.
- Bounded processing of untrusted inputs, source-attributed evidence, privacy
  controls, retention limits, and authorized report export.
- Relevant unit/integration tests, sanitizers, static analysis, fuzzing,
  adversarial network checks, and dependency/supply-chain review.
- Documented security assessment supporting the actual release candidate.
- No unresolved release-blocking security findings at publication.

## 5. Reliability and capacity planning

M0.5 defines [54 traceable engineering qualification targets](PERFORMANCE_REQUIREMENTS.md),
[workload scenarios W-00–W-09](WORKLOAD_PROFILES.md), a
[28-test benchmark plan](BENCHMARK_PLAN.md), an
[evidence template](BENCHMARK_RESULT_TEMPLATE.md), a
[resource/retention capacity model](RESOURCE_CAPACITY_MODEL.md), and a
[recovery/degradation matrix](RELIABILITY_RECOVERY_PLAN.md).

The initial v1.0.0 reference targets include 10 reporting sources (with
at least one agentless source), 100 normalized events/s sustained for 60 min,
1,000 events/s burst for 60 s, separate packet-capture scenarios at 2,000
PPS sustained and 10,000 PPS burst, bounded latency/CPU/RSS, truthful loss
reporting, and 24-hour soak testing. Administrators must be able to choose a mounted local drive for raw event
records independently of the indexed SQLite database. The GUI must provide a
filesystem folder browser and the manager must validate mount identity,
permissions, raw-first durability, and failure behavior without silent fallback
onto the OS disk. See the [storage placement contract](../architecture/STORAGE_PLACEMENT_CONTRACT.md).

Seven days of event retention at these
rates can require hundreds of GiB once indexes and headroom are included;
retention must be explicitly sized rather than universally guaranteed.

**These are declared targets, not tested performance or product capabilities.**
M14 must collect reproducible release-relevant evidence. Security, source
attribution, privacy and network-scope requirements remain binding under load.

## 6. Release deliverables

Before v1.0.0 publication, require a reviewed source revision, tested Ubuntu
packages, installation and administration guidance, third-party notices,
license and redistribution evidence, artifact integrity hashes, dependency
inventory/SBOM, release notes, and passing qualification checks.

The release must correspond to the exact verified source and dependencies;
no untested staging artifact should be promoted implicitly.

## 7. KDE strategy and licensing

Using Qt 6, Qt Quick/QML, KDE Frameworks 6, and Kirigami from the beginning
supports KDE-style integration and GNOME compatibility, but **does not confer
official KDE status**. Incubation, KDE Invent infrastructure, localization,
and KDE Review are separate M16 objectives.

M0.6 adopts [MIT for KnetSentry-authored application code](LICENSING_POLICY.md)
while retaining the unchanged root MIT license. Revised Markdown documents use
CC-BY-SA-4.0; future CMake files use BSD-2-Clause. Per-file SPDX identifiers,
`LICENSES/` texts and REUSE metadata make those decisions explicit; earlier MIT
documentation grants are not revoked. [Dependency approval](DEPENDENCY_APPROVAL_POLICY.md)
and [distribution clearance](THIRD_PARTY_NOTICE_POLICY.md) remain mandatory
for each actual version and released artifact; no external Qt module, feed or
model is implicitly approved. [KDE integration criteria](KDE_COMPATIBILITY_POLICY.md)
remain separate from official KDE adoption.

## 8. Decisions to be closed by later issues

- **M0.2 (defined):** First-class agentless monitoring, approved LAN sensor
  and gateway sources, coverage/attribution limits, IPv4/IPv6 and
  routed-local-network authorization, encrypted LAN agent transport, opt-in
  outbound intelligence, privacy policy, and a
  [future verification matrix](../security/NETWORK_SCOPE_VERIFICATION_PLAN.md).
  Implementation of external feed synchronization must be tracked as a
  dedicated later issue; this documentation alone does not supply a client.
- **M0.3 (defined):** [Initial threat model](../security/THREAT_MODEL.md),
  [threat register](../security/THREAT_REGISTER.md), and
  [verification matrix](../security/THREAT_VERIFICATION_MATRIX.md);
  residual risk remains unassessed pending implementation and evidence.
- **M0.4 (defined):** [System architecture](../architecture/SYSTEM_ARCHITECTURE.md),
  [component catalog](../architecture/COMPONENT_CATALOG.md),
  [interface contracts](../architecture/INTERFACE_CONTRACTS.md), and
  [traceability map](../architecture/ARCHITECTURE_TRACEABILITY.md)
  establish proposed process boundaries, transport direction, typed envelopes,
  storage ownership, separate public-feed egress and Qt presentation rules.
  Interface encodings, exact privileges and implemented controls are deferred
  to their owning issues.
- **M0.5 (defined):** Test workloads, resource budgets, latency and capacity
  thresholds; implementation, measurements and final baselines remain M14 work.
- **M0.6 (defined):** Source/documentation/build licensing and dependency approval policy; actual package and redistribution audits remain future work.
- **M0.7 (defined):** [Stage-aware secure development contract](../../DEVELOPMENT_CONTRACT.md),
  [planned 30-gate verification matrix](VERIFICATION_MATRIX.md),
  [CI policy](CI_SECURITY_POLICY.md), and [evidence requirements](VERIFICATION_EVIDENCE.md);
  the real CMake/Qt/CI/security tests remain future implementation work.
- **M0.8 (defined):** [Contribution and governance rules](../../GOVERNANCE.md),
  [vulnerability reporting](../../SECURITY.md), repository templates and
  [owner setup steps](REPOSITORY_ADMIN_CHECKLIST.md). GitHub security intake
  enablement, notifications and rulesets are manual/future tasks, not passed checks.
- **M13:** Security sign-off supported by evidence.
- **M14:** Performance and resilience qualification.
- **M15:** Distribution verification and release publication.

Any change to these objectives must be explicitly reviewed and reflected in
its acceptance evidence, not implemented as a silent reduction in scope.

## M1.4 primary navigation (implementation scope)

The Qt desktop now provides a seven-section Kirigami shell with an explicit
non-operational state and headless route-testing gate. No collected security
telemetry, fake detections, network capture, or manager privileges are added.
See [M1.4 navigation requirements](GUI_NAVIGATION.md).

## M1.5 design foundation (development only)

The seven-section Qt/Kirigami GUI gains reusable visual tokens, cards,
platform-driven light/dark coloring, accessible semantic badges and responsive
scrolling. [Visual design standards](VISUAL_DESIGN_SYSTEM.md) and the offline
verifier are defined; full Ubuntu 26.04 acceptance remains required. No SIEM
monitoring, operational severity, or distributor approval is implied.

## M1.6 initial structured diagnostics (non-authoritative)

A Qt-independent, bounded JSONL diagnostic publisher with allowlisted codes,
private-context redaction, concurrency/sink-failure checks, and an optional
C++ desktop lifecycle integration is implemented. See
[the M1.6 diagnostics contract](STRUCTURED_DIAGNOSTICS.md).
This is **not** a persistent security-event store, an authorized audit trail,
or proof of complete privacy for raw third-party Qt diagnostics. M2.5 and M6
remain responsible for durable, authorized audit/evidence storage controls.


## M1.7 initial executable test suites (foundation only)

The [M1.7 CTest/Qt Test plan](TEST_SUITE_FOUNDATION.md) adds a Qt Test
read-only navigation model, real headless CLI/QML subprocess checks,
Qt-independent negative security units, and an executed CTest configuration
inventory gate. These are first-party test foundations and do not verify
SIEM runtime authorization, network monitoring, sensor coverage or durable
audit storage. Passing core-only tests is not full desktop qualification.

## M2.1 independent manager lifecycle (non-operational)

The first `P-01` / `C-01` management daemon starts independently of the GUI,
rejects root execution, exposes explicit lifecycle transitions, and exits
cleanly after SIGTERM/SIGINT. The only output is fixed-code non-authoritative
JSONL diagnostics. [M2.1 contract](MANAGER_DAEMON_M21.md) documents its scope.
No authenticated IPC, sensors, database, feed client, agent, privilege policy,
background service installation or audit store exists at this stage.


## M2.2 manager configuration foundation

A strict versioned schema-v1 config reader, owner-only file gate, and
fail-closed manager integration are implemented. They cannot activate any
operational network or security-monitoring capability. See the
[M2.2 configuration contract](MANAGER_CONFIGURATION_M22.md).

LIVE6D.4.1 indexing is accepted; [LIVE6D.4.2](LIVE_MANAGER_INGRESS_LIVE6D4_2.md)
is the scoped single-peer foreground ingress candidate, not deployed agent
collection or complete LIVE6 qualification.

### LIVE6D.4.3 explicit foreground agent delivery (scoped accepted)

LIVE6D.4.2 is accepted. Require 104 structural verifiers, 682 configured CTests
and 239 full automated gates (240 with optional GUI review). Run the private
acceptance runner with `--full --refresh-installed-manager`; the shared journal
library may change the qualified manager binary, and the existing guarded
refresh only applies if it differs. The production outbound topology
policy still rejects virtual links. The isolated fixture verifies actual agent
refusal, not positive agent delivery. See [LIVE6D.4.3](LIVE_AGENT_DELIVERY_LIVE6D4_3.md).

### LIVE6D.4.4 explicit manager device ingress (maintainer-reported accepted)

Device-only foreground manager mode, bounded unauthenticated UDP evidence and
separate durable ledger. No automatic activation or authenticated device claim.
Full acceptance uses `--full --refresh-installed-manager`: 682 configured CTests,
105 structural verifiers and 241 expected gates. See
[LIVE6D.4.4](LIVE_MANAGER_DEVICE_LIVE6D4_4.md). Physical agent delivery remains open.

### LIVE6D.4.5 explicit stored authentication detection (candidate)

Require 106 structural verifiers, 682 configured CTests and 244 expected full
automated gates (245 with optional GUI review). Use `--full --refresh-installed-manager`.
The existing alert interface runtime now exercises actual manager-owned stored
detection, partial coverage, exact replay, metadata exclusion and withdrawal.
See [LIVE6D.4.5](LIVE_MANAGER_DETECTION_LIVE6D4_5.md). No deployed continuous
remote detection or independent freshness watchdog is claimed.


### LIVE6D.6 unified operational integration (accepted scope)

See [LIVE6D.6](LIVE_UNIFIED_OPERATION_LIVE6D6.md). Retain the inherited full
qualification matrix, add composed runtime and isolated classified/device
qualification, and use the explicit installed-manager refresh. Physical
endpoint and endurance qualification remain separate mandatory closure evidence.


### UX6 streamlined navigation and global status controls (accepted)

See [UX6](UI_REFINEMENT_UX6.md). Retain all 682 configured CTests, 108 structural
verifiers, and 247 full consolidated gates (248 with optional GUI review).
Require `UX6 compact navigation, Settings motion and global footer controls: PASS`
in the existing visual-system test and focused Analysis, Release and Clazy checks.
Use the updated private runner with `--full --refresh-installed-manager`; no
manager implementation changes or additional authorization are introduced.
Manual rendered layout and real fullscreen behavior remain separate.

### UX7 consolidated status bar and Local LAN settings (accepted)

See [UX7](UI_REFINEMENT_UX7.md). Retain 682 configured CTests, 109 structural
verifiers, and 248 full consolidated gates (249 with optional GUI review).
Require `UX7 footer observations, combined status and denied-session LAN control: PASS`
in focused visual runs. Positive graphical Local LAN consent remains a manual
check; no synthetic session is granted monitoring authority.

### UX8 Settings storage selection and footer alignment (accepted)

See [UX8](UI_REFINEMENT_UX8.md). Retain 682 configured CTests; require 110 structural
verifiers and 249 full consolidated gates (250 with optional GUI review).
Require `UX8 independent storage controls, URL refusal and preview states: PASS`
in the repeated storage runtime and `UX8 vertically centered global footer: PASS`
in focused visual qualification. Install `qml6-module-qtquick-dialogs` as part of the
existing Qt desktop prerequisites. Native chooser integration, real mounted media,
visual spacing and footer fit remain separate maintainer checks. No storage activation.

### UX9 native chooser and durable desired locations (candidate)

See [UX9](UI_REFINEMENT_UX9.md). Retain 682 configured CTests, require 111 structural
verifiers and 250 consolidated gates (251 with optional GUI review). Require
`UX9 saved storage locations and invalid selection refusal: PASS` in the repeated
storage runtime. Native helper integration requires manual review; KDE users may
install `kdialog`, GNOME users `zenity`. Saved preferences are not active manager
storage approval or packet retention configuration.

### UX10 explicit storage approval (accepted within scope)

See [UX10](UI_REFINEMENT_UX10.md). Retain 682 configured CTests; 112 structural
verifiers and 252 consolidated full gates (253 with optional GUI review). The private
runner caps each named CTest at five total executions per preset and reuses
same-run verified evidence for overlapping groups. Preserve privileged scenario
coverage and hosted CI. Native activation is separate from operational ingestion.

### UX11 authenticated split-store processing (accepted within scope)

See [UX11](UI_REFINEMENT_UX11.md). Retain 682 configured CTests, 113 structural
verifiers and 254 full local gates (255 with optional GUI review). Retain five
executions per named CTest/preset, add the split receipt marker and isolated
manager split-storage fixture. Sustainable retention and investigation remain
outstanding; no implicit deletion or additional capture authority.

### UX12 approved split-store event investigation (accepted within scope)

See [UX12](UI_REFINEMENT_UX12.md). Retain 682 configured CTests, 114 structural
verifiers and 255 standard local gates (256 with optional GUI). Reuse the
five-execution per-test/preset budget. Extend the existing explorer CTest and
isolated split ingress fixture with protocol, authorization, revision, restart
and index-outage cases. No new capture or retention authority.

### UX13 approved desktop storage and persistent pair identity (candidate)

See [UX13](UI_REFINEMENT_UX13.md). Retain 682 configured CTests, 115 structural
verifiers and the five-execution cumulative per-preset CTest cap. Extend the
existing M6.10 contract and isolated split-store fixture to verify pinned pair,
prior-boot rebinding, matching saved paths, refusal and actual desktop-owned
query/stop/restart. Full host, rendered, physical reboot and CI qualification
remain required. Sustainable retention and independent index search remain
mandatory before storage integration closure; no raw deletion is enabled.

### UX14 automatic personal storage (accepted)

See [UX14](UI_REFINEMENT_UX14.md). Retain 682 configured CTests, 116 structural
verifiers, a cumulative cap of five executions per test/preset, and 257 expected
full local acceptance gates. Qualify independent automatic saving and clearing,
stable icons, native personal initialization and reopening without administrator
approval, and automatic manager reconfiguration. Preserve native evidence integrity
and separate network authorization; sustainable retention remains outstanding.


### UX15 storage capacity information (candidate)

See [UX15](UI_REFINEMENT_UX15.md). Retain 682 configured CTests, 117 structural
verifiers and a cumulative maximum of five executions per named CTest/preset.
Extend the existing native storage and rendered Settings tests; require
`UX15 bounded capacity response and pressure thresholds: PASS` and
`UX15 rendered capacity, separator and selection isolation: PASS`.
Full qualification expectation: 258 PASS; visual and hosted CI remain separate.

### UX16 numbered storage pools (candidate)

See [UX16](UI_REFINEMENT_UX16.md). Retain 682 configured CTests and the five-execution cumulative per-preset cap; 118 structural verifiers and 259 full acceptance gates expected. Require `UX16 ordered storage pools, legacy migration and bounds: PASS` and `UX16 rendered storage slots, primary isolation and notice history: PASS`. Preferred-primary configuration does not change the active writer; automatic rollover and cross-volume evidence queries remain outstanding.

### UX20 local retention acceptance checkpoint

The [UX20 final acceptance](UI_REFINEMENT_UX20.md#final-ux20-acceptance--2026-12-05-utc)
records 287 passing gates, 130 structural verifiers and 682 distinct CTest/preset
executions (maximum one per named test/preset), including actual local-driver
retention, authenticated ingress, restart and capacity reuse. Earlier milestone
retention and test-inventory statements describe their historical revisions.
Physical endurance and indefinitely bounded authority metadata remain unestablished;
network storage remains deferred. This does not constitute release sign-off.
