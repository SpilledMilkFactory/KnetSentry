<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# KnetSentry — Toolchain, Build Presets and Test Strategy

**State:** M6.10 split-storage foundation accepted (including actual mount and distinct-filesystem tests); M7.1 detection accepted; M7.2 rule schema accepted; M7.3 authentication patterns accepted; M7.4 Audit detection foundation accepted (#63 remains open); M7.5 scheduling foundation accepted (#64 remains open); M7.6 alert ledger accepted (#65 remains open); M7.7 alert interface foundation accepted (#66 remains open); M7.8 regression accepted; M7.9 mapping accepted (#68); M8.1 dashboard foundation accepted (#69 remaining scope); M8.2 visualizations accepted (#70 remaining scope); M8.3 workspace accepted (#71 remaining scope); M8.4 timeline accepted (#72 remaining scope); M8.5 motion and feedback accepted (#73 remaining scope); M8.6 search and filtering accepted (#74 remaining scope); M8.7 keyboard accessibility accepted (#75 remaining scope); M8.8 notification foundation accepted (#76 remaining scope); M8.9 bounded GUI performance accepted (#77 production scope open); M8.10 storage preview accepted (#149 remaining scope); issues #40/#46/#50/#51/#148 remaining capabilities open; Ubuntu 26.04 AMD64.
Seven mandatory build/test presets and nine hosted CI checks are active. Current
CTest inventories are 95 Release/Debug/Clazy/analysis, 82 full ASan/UBSan,
74 core-only and 75 sanitized core-only. See [project status](../PROJECT_STATUS.md) for recorded
acceptance and the [build guide](BUILD_FOUNDATION.md). Historical milestone
sections below describe earlier inventories, not today's totals.

## Planned build and analysis matrix

| Gate | Proposed mechanism | Owner | Preconditions and limits |
| --- | --- | --- | --- |
| Build | GCC C++23, CMake + Ninja, compiler warning flags | M1.1/M1.2 | Pin actual compiler and CMake minimum after local check; do not assume a GitHub runner image version |
| Release | `linux-release` configure/build/test presets | M1.1/M1.2 | First-party warnings-as-errors and ELF hardening active; final packaging inspection remains M15 |
| Sanitizer | `linux-sanitize` ASan + UBSan with symbols | M1.2/M1.7 | Presets qualified for M3.8 on Ubuntu 26.04; dynamic third-party libraries may not be instrumented |
| Static C++ | opt-in `linux-analysis` clang-tidy | M1.2/M1.8 | Preset configured; mandatory CI checks active |
| Static Qt C++ | opt-in `linux-clazy` compiler preset | M1.2/M1.8 | Requires installed Clazy; CI integration active |
| QML | `qmllint` and `qmlformat` | M1.8 | Require module import paths; validate available versions |
| C++/Qt unit | CTest and Qt Test | M1.7 | Synthetic deterministic fixtures, unique test IDs |
| GUI interaction | Qt Quick Test and offscreen smoke tests | M1.7/M8.9 | Headless result is not KDE Plasma/GNOME human acceptance |
| Integration | Unix IPC, agent TLS, daemon restart | M2–M7 | Isolated loopback/namespaces, unauthorized peer cases |
| Network | nftables, route/interface, capture | M3.6/M5.10/M13.5 | Isolated disposable network namespaces; never alter default host firewall during PR tests |
| Storage | raw-first, mount loss, SQLite recovery | M6.9/M14.4 | Synthetic filesystems and explicit mount IDs, no home-telemetry fixtures |
| Fuzzing | bounded parser/rule/IPC fuzz targets and seed corpora | M13.2/M13.3 | Use supported Clang/libFuzzer or other reviewed engine; deterministic regression corpus always runs |
| Packaging | installed artifacts, ELF hardening, dependencies, licensing | M15.5/M15.7 | Test exact produced artifacts on fresh supported environments |
| Performance | M0.5 W-00..W-09 workloads | M14 | Record packet/s and normalized event/s separately; report drops and limitations |

## Compiler and runtime hardening

Evaluate flags on actual Ubuntu 26.04 toolchains, not blindly on every
library: high-signal warning families, `-Werror` on project-owned targets,
`-fstack-protector-strong`, appropriate `_FORTIFY_SOURCE` levels, PIE/PIC,
linker RELRO and `-z now` where applicable. Verify the final ELF properties
and effective process privileges; a flag in CMake is not proof of hardening.
Debug/sanitizer and production flags serve different purposes. Avoid running
ASan-instrumented tests against production secrets or normal capture
interfaces. AddressSanitizer and ThreadSanitizer cannot simply be combined;
TSan or other concurrency tooling should be a separately verified job.

## Test-label taxonomy and coverage rules

Use stable CTest labels such as `unit`, `integration`, `security`, `qml`,
`regression`, `fuzz-smoke`, `performance`, and `requires-isolation`. Labels
must not replace executing required tests. A PR check must fail if required
new tests are missing or if CTest unexpectedly discovers zero tests. Qt GUI
smoke tests must verify exit status and absence of QML load errors, not just
that a window appeared. Performance tests should be run on dedicated or
recorded hardware and not cause flaky PR failures due to unknown runners.

## Example commands after M1 activation

```bash
cmake --preset linux-release
cmake --build --preset linux-release --parallel
ctest --preset linux-release --output-on-failure
cmake --preset linux-sanitize
cmake --build --preset linux-sanitize --parallel
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ctest --preset linux-sanitize --output-on-failure
```

The `linux-release` configure/build/test commands are now usable after
installing Qt/KDE build dependencies on Ubuntu 26.04. The `linux-sanitize` preset is implemented by M1.2; run and verify the
full desktop on Ubuntu 26.04 before accepting that gate.
See [verification cases](VERIFICATION_MATRIX.md) for activation and evidence.

## Authoritative reference links

- [CMakePresets manual](https://cmake.org/cmake/help/latest/manual/cmake-presets.7.html)
- [Qt 6 CMake integration](https://doc.qt.io/qt-6/cmake-manual.html)
- [Qt Test](https://doc.qt.io/qt-6/qttest-index.html)
- [Qt Quick Test](https://doc.qt.io/qt-6/qtquicktest-index.html)
- [qmllint](https://doc.qt.io/qt-6/qtqml-tooling-qmllint.html)
- [KDE Clazy](https://github.com/KDE/clazy)
- [GCC instrumentation options](https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html)

See the [M1.2 hardening guide](HARDENING_AND_ANALYSIS.md) for current commands, flags, and evidence requirements.


## M1.7 executable test foundation

M1.7 adds a compiled Qt-independent diagnostic boundary test, a production
read-only section catalog with Qt Test model-contract coverage, Qt Test
application initialization via actual desktop QProcess, and a configured
CTest inventory gate. Full desktop builds **require** Qt6::Test; a missing
package is a configuration failure, not a skipped test. Expected inventories:
M1.7 historical totals were Release/Debug/Clazy/analysis 13; sanitizer 10;
core-only 5; sanitized core-only 6. M2.1 adds two manager tests to every
configuration: desktop 15, sanitizer 12, core-only 7, sanitized core-only 8. See [M1.7 test-suite contract](TEST_SUITE_FOUNDATION.md).
All counts are targets until CTest has run on the intended revision.

## M1.8 hosted CI implementation

The [Ubuntu 26.04 workflow](../../.github/workflows/ubuntu-26-04.yml) covers the seven accepted M1.7 presets, source policy verification and Qt-generated QML lint. The maintainer reported nine passing M1.8 hosted checks; see the current status for later evidence. See [CI implementation details](CI_IMPLEMENTATION_M18.md).

## M2.1 manager lifecycle verification

The independent `knetsentryd` executable and explicit state machine are built
with every configuration, including core-only. `knetsentry_manager_state_contract`
rejects illegal transitions; `knetsentry_manager_signal_lifecycle` launches
a real non-root process and verifies SIGTERM/SIGINT, fixed JSON diagnostics,
unsupported arguments and root rejection. See [manager lifecycle](MANAGER_DAEMON_M21.md).

## M2.2 manager configuration tests

`knetsentry_manager_configuration_contract` and
`knetsentry_manager_configuration_runtime` verify strict schema v1 parsing,
unsafe-file rejection, no-fallback behavior and clean configured shutdown.
New expected counts: desktop Release/Debug/Clazy/analysis **17**, full
sanitizer **14**, core-only **9**, core-only sanitizer **10**.
See [manager configuration](MANAGER_CONFIGURATION_M22.md).

### M2.3 local IPC qualification

M2.3 registers `knetsentry_local_ipc_authorization_contract` and
`knetsentry_local_ipc_runtime` across all configurations. Expected counts:
19 Release/Debug/Clazy/analysis; 16 full ASan/UBSan; 11 core-only Release;
12 core-only sanitizer. All nine CI jobs are unchanged. Source-only checks
are not proof of actual peer-credential enforcement; use compiled tests and
Linux runtime negative tests. The read-only `TB-05` subset must not be
represented as a completed management authorization implementation.

### M2.4 service health qualification

`knetsentry_service_health_contract` and `knetsentry_service_health_runtime`
are mandatory across all seven presets. Expected counts: 21 desktop
Release/Debug/Clazy/analysis; 18 full ASan/UBSan; 13 core-only Release;
14 core-only sanitizer. See [health contract](SERVICE_HEALTH_M24.md).
The nine hosted checks are unchanged; actual execution remains required.

### M2.5 service audit verification

Mandatory `knetsentry_service_audit_contract` and `knetsentry_service_audit_runtime`
run across all seven presets. Expected 23/20 desktop (normal/sanitized),
15/16 core-only (normal/sanitized).
See [audit contract](SERVICE_AUDIT_M25.md).

### M2.6 desktop health verification

Two new native client tests run across all seven presets. The Qt health model
contract runs in every desktop preset; live embedded QML with daemon stop and
restart runs in non-sanitized desktop configurations. Existing scoped QML LSan
suppressions remain unchanged. Expected desktop 27/23 (normal/sanitized),
core-only 17/18 (normal/sanitized). See [desktop health](DESKTOP_HEALTH_M26.md).

### M2.7 systemd service hardening

One mandatory source-policy regression CTest is added in every preset. Expected
counts: desktop 28/24 (normal/sanitized), core-only 18/19 (normal/sanitized).
Systemd parser and separate privileged installed-unit qualification are described
in [the service contract](SYSTEMD_SERVICE_M27.md); hosted source-only CI is not
proof of live isolation.

### M2.8 service lifecycle and IPC integration

One new mandatory real-process CTest runs in every preset, including both
sanitizer presets. Expected counts: desktop 29/25 (normal/sanitized),
core-only 19/20 (normal/sanitized). See
[the lifecycle integration contract](SERVICE_LIFECYCLE_IPC_M28.md).
The M2.7 live systemd gate and M2.6 actual QML lifecycle regression remain
separate; hosted CI does not claim installed-service qualification.

### M2.9 desktop toolbar

See [M2.9 toolbar contract](DESKTOP_DAEMON_TOOLBAR_M29.md). The existing explicit
IPC endpoint remains read-only; desktop-owned foreground lifecycle is separate.
The new desktop CTests are `knetsentry_qt_daemon_control` (including sanitizer)
and `knetsentry_gui_daemon_toolbar` (non-sanitized). Core-only counts are unchanged.

### M3.1 network scope policy

The mandatory `knetsentry_network_scope_policy` test runs in all seven presets.
Expected inventories: desktop 32/27 (normal/sanitized), core-only 20/21
(normal/sanitized). Run `python3 scripts/verify_m31_network_scope.py --build-dir
build/presets/linux-release` for focused evidence. See the
[M3.1 policy contract](NETWORK_SCOPE_POLICY_M31.md). No real IP network I/O is
performed by this test; live topology and enforcement remain unqualified.

### M3.2 dual-stack scope validation

The mandatory `knetsentry_network_prefix_validation` test runs in all seven
presets alongside the original M3.1 policy test. Current expected inventories:
desktop 33/28 (normal/sanitized), core-only 21/22 (normal/sanitized).
Run `python3 scripts/verify_m32_network_prefix.py --build-dir
build/presets/linux-release` for configured verification. See the
[M3.2 validation contract](NETWORK_SCOPE_VALIDATION_M32.md). No real IP network
I/O or new permissions are introduced.

### M3.3 Linux interface and route awareness

The mandatory `knetsentry_network_topology_awareness` test runs in all seven
presets. M3.3 inventories: desktop 34/29 (normal/sanitized),
core-only 22/23 (normal/sanitized). Run `python3
scripts/verify_m33_network_topology.py --build-dir build/presets/linux-release`
for configured verification. The optional isolated namespace regression and
its prerequisites are documented in the [M3.3 topology contract](NETWORK_TOPOLOGY_M33.md).
A recognized pre-entry namespace permission denial is BLOCKED (exit 77),
not a successful mutation test; an entered fixture failure remains FAIL.
Keep host security restrictions intact and use an approved test environment.
No real IP network transport is enabled.

### M3.4 Fail-closed network authorization

The mandatory `knetsentry_network_fail_closed_authorization` regression runs
in all seven presets. M3.4 inventories: desktop 35/30
(normal/sanitized), core-only 23/24 (normal/sanitized). Run `python3
scripts/verify_m34_network_authorization.py --build-dir build/presets/linux-release`
for configured verification. See the [M3.4 authorization contract](NETWORK_AUTHORIZATION_M34.md).
The optional M3.3 namespace watcher also checks the new gate's invalidation;
standard acceptance needs no namespace creation or host security changes.

### M3.5 Lifecycle-only nftables firewall

The mandatory `knetsentry_firewall_profile_contract` runs in all seven presets
and the policy job runs `python3 -B scripts/verify_m35_firewall.py`. Current
inventories: desktop 36/31 (normal/sanitized), core-only 24/25. Source fixtures
never invoke nft or require administrator privileges. The separate explicitly
requested `sudo /usr/bin/python3 -I -B scripts/firewall_m35.py live-isolated`
requires the dedicated account, nftables, iproute2, IPv6 and a fresh privileged
network namespace. It must pass before claiming kernel firewall qualification;
no host rule installation is performed by it. See the
[M3.5 firewall contract](FIREWALL_ENFORCEMENT_M35.md) for deployment and rollback.

### M3.6 Isolated network policy fixtures

`knetsentry_network_isolation_fixture` is mandatory in all seven presets.
M3.6 inventories: desktop 37/32 (normal/sanitized), core-only 25/26.
`python3 -B scripts/verify_m36_network_fixture.py` checks the offline fixture
contract. Explicit live qualification uses `sudo /usr/bin/python3 -I -B
scripts/network_fixture_m36.py --binary
build/presets/linux-release/tests/knetsentry_network_isolation_test`.
The local runner flag is `--network-fixture`; retain `--firewall-namespace` to
repeat M3.5. No external service or host firewall mutation is required. See the
[M3.6 fixture contract](NETWORK_ISOLATION_FIXTURES_M36.md) for prerequisites,
limits and cleanup. A failed or unexecuted live test is not enforcement evidence.

### M3.7 Adversarial network-boundary qualification

`knetsentry_network_adversarial_boundary` is mandatory in all seven presets.
M3.7 inventories: desktop 38/33 (normal/sanitized), core-only 26/27.
Run `python3 -B scripts/verify_m37_adversarial.py` for offline fixture checks.
The existing explicit M3.6 live command now includes M3.7 packet and topology
regressions; see [M3.7 qualification](NETWORK_ADVERSARIAL_M37.md).

### M3.8 Desktop LAN scope inspection

See [M3.8 desktop scope contract](DESKTOP_NETWORK_SCOPE_M38.md). Test inventories
remain desktop 38/33 (normal/sanitized), core-only 26/27. The existing health
model, owned-daemon lifecycle, navigation and live GUI health regressions now
cover scope inspection. Run `python3 -B scripts/verify_m38_desktop_scope.py`
for the source contract, or add `--build-dir build/presets/linux-release` for
configured model/navigation checks. The live GUI health regression also verifies
Settings updates and the distinction between local IPC rejections and network
denials. The existing strict QML and live network acceptance checks remain required.

## M4.1 protocol contract

`knetsentry_agent_protocol_contract` is mandatory in all seven configurations,
including both sanitizer presets. See [KSAP 1.0](AGENT_PROTOCOL_M41.md) for
wire limits, error handling, ordering and transport prerequisites.

## M4.2 cryptographic identity contract

`knetsentry_identity_contract` is mandatory in all seven presets, including
both sanitizer builds. The offline regression generates ephemeral keys and
certificates using the system shared OpenSSL 3.5.x libcrypto. See the
[identity contract and dependency decision](IDENTITY_M42.md).

## M4.3 mutual TLS transport

`knetsentry_tls_contract` is mandatory across all seven presets, including
both sanitizers. The actual encrypted exchange and negative peer fixtures
need no network or credentials. Inventories: desktop 41/36, core-only 29/30
(normal/sanitized). See [transport contract](TLS_TRANSPORT_M43.md).

## M4.4 explicit enrollment

Both `knetsentry_enrollment_contract` and `knetsentry_enrollment_admin` are
mandatory in all seven presets. Desktop inventories: 43/38, core-only 31/32
(normal/sanitized). See [explicit enrollment](ENDPOINT_ENROLLMENT_M44.md).
No additional package, real endpoint, or privileged operation is needed.

## M4.5 credential lifecycle

`knetsentry_credential_lifecycle` is mandatory in all seven presets. Desktop
inventories: 44/39, core-only 32/33 (normal/sanitized). The enrollment CLI
regression also exercises rotation and revocation. See the
[credential lifecycle contract](CREDENTIAL_LIFECYCLE_M45.md).

## M4.6 agent heartbeat and health

`knetsentry_agent_health_contract` is mandatory in all seven presets. Desktop
inventories: 45/40, core-only 33/34 (normal/sanitized). See the
[agent health contract](AGENT_HEALTH_M46.md). No new dependencies or privileges.

## M4.7 desktop enrollment roster

Mandatory codec and actual manager roster tests run in all seven presets.
Current inventories: desktop 47/42, core-only 35/36 (normal/sanitized).
The existing nonsanitized GUI runtime test verifies real roster bindings.
See [desktop enrollment management](DESKTOP_AGENT_MANAGEMENT_M47.md).

## M4.8 authentication and transport security regressions

All seven presets require `knetsentry_authentication_transport_regression`
(48/43 desktop, 36/37 core-only, normal/sanitized). See the
[M4.8 regression contract](AUTHENTICATION_TRANSPORT_REGRESSIONS_M48.md).

## M5.1 endpoint-agent service

Mandatory `knetsentry_agent_lifecycle_contract` and
`knetsentry_agent_service_runtime` in all seven configurations. Current
inventories: 50/45 desktop, 38/39 core-only (normal/sanitized). The agent
and its test executable receive standard hardening and instrumentation.
See [M5.1 service contract](ENDPOINT_AGENT_SERVICE_M51.md).

## M5.2 systemd journal collection

All seven build presets require distro `libsystemd-dev` and `pkg-config`.
The mandatory journal contract adds one CTest per preset, with isolated synthetic
records and empty/populated native journal directories. Local authorized live
journal verification remains distinct; see the
[M5.2 contract](JOURNAL_COLLECTION_M52.md).

## M5.3 authentication collection

One mandatory populated native authentication fixture CTest per preset. See
[M5.3 authentication contract](AUTHENTICATION_COLLECTION_M53.md).

## M5.4 Linux Audit integration

All seven presets require `knetsentry_audit_collection_contract`; see the
[M5.4 contract](AUDIT_COLLECTION_M54.md). Native fixture and unavailable-source
checks do not require host audit privileges.

## M5.5 secure telemetry buffering and delivery

All seven presets require `knetsentry_telemetry_delivery_contract`; see the
[M5.5 contract](TELEMETRY_DELIVERY_M55.md). Genuine encrypted in-memory TLS and
protected synthetic outbox/inbox are exercised without operational sockets.

## M5.6 initial file integrity monitoring

`knetsentry_file_integrity_contract` is mandatory in all seven presets. See
[M5.6](FILE_INTEGRITY_M56.md). Actual agent process, synthetic authorized file
changes and unsafe substitutions, no privileged host file access.

## M5.7 privacy and data minimization

All seven presets require `knetsentry_privacy_policy_contract`; see
[M5.7](PRIVACY_MINIMIZATION_M57.md). Actual-agent source/permit exclusions,
metadata-only file monitoring, slot redaction and policy-bound state rejection;
existing native authentication fixture verifies acquisition-time category
redaction and restart. No host private telemetry or new privileges.

## M5.8 collector verification and failure recovery

All seven presets require `knetsentry_collector_recovery_contract`; the
existing telemetry delivery regression also covers real sender and receiver
pending-file collision failures. See [M5.8](COLLECTOR_RECOVERY_M58.md).
Run the synthetic fault scenarios as an ordinary user. CTest timeout is 75
seconds. No production socket or power-loss qualification is claimed.

## M5.9 local endpoint telemetry status

See [M5.9](DESKTOP_TELEMETRY_STATUS_M59.md). Both status contract and actual
agent runtime tests are mandatory in all seven presets. Existing Qt model and
navigation tests exercise the read-only properties. Non-sanitized desktop
presets also run the actual rendered synthetic-pipe status test. No new QML
leak suppression or operational network access is introduced.

## M6.1 bounded authenticated event ingestion

See [M6.1](EVENT_INGESTION_M61.md). The mandatory ingestion contract runs in all seven presets using the existing enrollment test executable and project hardening policies. The existing delivery and recovery regressions traverse the new ingestion boundary.

## M6.2 pinned OCSF-aligned normalization

See [M6.2](EVENT_NORMALIZATION_M62.md). The standalone normalization contract is mandatory in all seven presets and uses existing project compiler, sanitizer and binary-hardening policies. Existing TLS ingestion and delivery regressions also verify typed-result gating and original provenance.

## M6.3 event storage abstraction

See [M6.3](EVENT_STORAGE_M63.md). The standalone storage contract is mandatory in all seven presets, with existing compiler, sanitizer and ELF hardening gates. It runs through the database-independent interface without a GUI, database, filesystem fixture, network or production credentials.

### M6.4 SQLite development backend

The [M6.4 regression](SQLITE_STORAGE_M64.md) is mandatory in all seven presets.
Distro SQLite >= 3.37 is required. Synthetic dedicated private fixtures exercise
restart, schema migration, transactional rollback, search, retention and mode
validation. Clang analyzer diagnostics are now fatal in the analysis preset;
no enum diagnostic is suppressed. The target inventory is 417 CTest executions.

### M6.5 evidence integrity

The [M6.5 regression](EVIDENCE_INTEGRITY_M65.md) is mandatory in all seven presets. It tests digest vectors, migration origin, restart, runtime tamper rejection and retention. Accepted: 424 CTest executions, 57 structural verifiers and 126 consolidated gates.

### M6.6 event search

The [M6.6 regression](EVENT_SEARCH_M66.md) is mandatory in all seven presets. Accepted: 431 CTest executions, 58 structural verifiers and 128 consolidated gates. It exercises known-dataset parity, bounded pagination, indexed source/time filters, v3 migration and integrity refusal.

### M6.7 retention and storage quotas

The [M6.7 regression](STORAGE_RETENTION_M67.md) is mandatory in all seven presets. Accepted: 438 configured CTest executions, 59 structural verifiers and 130 consolidated gates.

### M6.8 event explorer

The [M6.8 contract](EVENT_EXPLORER_M68.md) registers two mandatory core tests and one nonsanitized desktop runtime test. Accepted inventories: 456 CTest executions, 60 structural verifiers and 132 consolidated gates.

### M6.9 ingestion and storage recovery

The [M6.9 regressions](STORAGE_RECOVERY_M69.md) add two mandatory native tests to all seven configurations. Target inventories: 470 CTest executions, 61 structural verifiers and 134 consolidated gates. Actual hot-journal recovery, child-local file-write limit, page exhaustion, busy-writer and migration refusal, malformed input, timestamp anomalies and test-only authenticated SQLite receipts are tested. Official Ubuntu qualification passed (M6.9 accepted).

### M6.10 split storage

The [M6.10 contract](SPLIT_STORAGE_M610.md) adds one mandatory native test across all seven presets. Target inventories: 477 CTest executions, 62 structural verifiers and 137 consolidated gates with explicit private mount fixture. Actual mount and distinct-volume tests passed on the maintainer host; production integration remains separate.

### M7.1 deterministic detection

The [M7.1 contract](DETECTION_ENGINE_M71.md) adds a native test in all seven configurations. Target inventory: 484 configured CTests, 63 structural verifiers, 139 consolidated gates with all previous privileged fixtures requested.

### M7.2 rule schema

The [M7.2 contract](RULE_SCHEMA_M72.md) adds a native test in all seven presets. Target inventory: 491 configured CTests, 64 structural verifiers, 141 consolidated gates with all previous privileged fixtures requested. Existing M7.1 detection behavior and compiler enforcement remain mandatory.

### M7.3 authentication patterns

The [M7.3 contract](AUTHENTICATION_PATTERNS_M73.md) adds one mandatory native regression in all seven presets: 498 configured CTests, 65 structural verifiers and 143 consolidated gates with existing privileged fixtures. Target qualification passed.

### M7.4 system integrity

The [M7.4 contract](SYSTEM_INTEGRITY_M74.md) adds one native test across all seven presets: 505 configured CTests, 66 structural verifiers and 145 consolidated gates with existing privileged fixtures. SQLite and split-store projection regressions are extended. Target qualification passed.

### M7.5 scheduler

The [M7.5 contract](RULE_SCHEDULING_M75.md) adds one mandatory native regression in all seven presets: 512 configured CTests, 67 structural verifiers and 147 consolidated gates with all privileged fixtures requested. Actual SQLite restart, bounded scheduling, replay, acknowledgement and state security are exercised. Target qualification passed.

### M7.6 alerts

The [M7.6 contract](ALERT_LIFECYCLE_M76.md) adds one mandatory native regression in all seven presets: 519 configured CTests, 68 structural verifiers and 149 consolidated gates with all privileged fixtures requested. Target qualification passed.

### M7.7 alerts interface

The [M7.7 contract](ALERT_INTERFACE_M77.md) adds two core tests and one non-sanitized desktop test. Accepted: 537 configured CTests, 69 structural verifiers, 151 consolidated gates with privileged fixtures. Target qualification passed.

### M7.8 composed detection and alert regression

The [M7.8 contract](DETECTION_RECOVERY_M78.md) adds one mandatory native regression across all seven presets. Target: 544 configured CTests, 70 structural verifiers and 153 consolidated gates with privileged fixtures. Existing M7.1–M7.7 tests remain mandatory.

### M7.9 technique mappings

The [M7.9 contract](TECHNIQUE_MAPPINGS_M79.md) adds one mandatory native test per preset and extends M7.8 composed coverage. Accepted: 551 configured CTests, 71 structural verifiers and 155 consolidated gates.

### M8.1 SOC dashboard

The [M8.1 contract](SOC_DASHBOARD_M81.md) adds one native regression in all seven presets and one rendered GUI integration in the four non-sanitized desktop presets. Accepted: 562 configured CTests, 72 structural verifiers and 157 consolidated gates.

### M8.2 interactive stored visualizations

The [M8.2 contract](SECURITY_VISUALIZATIONS_M82.md) extends the existing dashboard native and rendered regressions without changing the configured CTest inventory. Accepted: 562 configured CTests, 73 structural verifiers and 158 consolidated gates. Full operational workload qualification remains outstanding.

### M8.3 configurable workspace

The [M8.3 contract](WORKSPACE_M83.md) adds a native contract across all seven presets and a separate-process desktop regression in the four non-sanitized desktop presets. Accepted: 573 configured CTests, 74 structural verifiers and 159 consolidated gates.

### M8.4 investigation timeline

The [M8.4 contract](INVESTIGATION_TIMELINE_M84.md) adds a native test across seven presets and a rendered regression in four non-sanitized desktop presets. Accepted: 584 configured CTests, 75 structural verifiers and 160 consolidated gates.

### M8.5 application animations and feedback

The [M8.5 contract](VISUAL_FEEDBACK_M85.md) extends the existing visual-system
and rendered Dashboard tests without adding configured CTest registrations.
Accepted: 584 configured CTests, 76 structural verifiers and 161 consolidated
gates. Target-host qualification passed.

### M8.6 advanced search and filtering

The [M8.6 contract](SEARCH_FILTERING_M86.md) extends the existing rendered
Events and Alerts integrations, retaining the native IPC tests. Target: 584
configured CTests, 77 structural verifiers, 162 consolidated gates. All four
non-sanitized desktop configurations execute the extended rendered tests.
Target-host qualification pending.

### M8.7 keyboard navigation and accessibility

The [M8.7 contract](ACCESSIBILITY_M87.md) strengthens existing visual-system,
Events, Alerts and Investigation rendered tests. Configured CTest inventories
are unchanged. Actual Qt key events exercise list navigation and inspection;
manual keyboard-only use and platform assistive-technology review remain
separate. The local-only consolidated runner additionally checks exact suite
counts, repeated regressions, compiler diagnostics, native GUI independence
and installed manager equality without requiring repeated terminal commands.

M8.7 final qualification: 177 consolidated gates and all 584 configured CTests
passed; manual keyboard review and hosted checks reported. The reported
light-theme record contrast defect is tracked in M8.8.

### M8.8 notifications and alert presentation

See [M8.8](NOTIFICATIONS_M88.md). Existing rendered evidence regressions exercise
paired row colors, generic bounded history, default denial and authorization
audit counts. The full local runner expects 178 gates with graphical review,
79 structural verifiers and the unchanged 584 configured CTests. Actual light
and dark appearance and optional desktop attention remain manual checks.

### M8.9 GUI performance and interaction regressions

The [M8.9 development contract](GUI_PERFORMANCE_M89.md) adds a mandatory
non-sanitized desktop CTest using the full 128-record development store. Each
of two isolated desktop launches (device pixel ratios 1.0 and 1.5) executes 24
explicit bounded page exchanges, 37 local navigation and 12 filter initiation
samples, 100 selection updates, actual render-completion samples and peak RSS.
All 60 earlier repeated rendered executions and persistence tests are retained.
Four configured suites increase from 90 to 91 tests; total 588. The full local
runner additionally repeats the performance scenario three times on Release.
Full production W-05 and hardware/compositor qualification remain outstanding.

### M8.10 storage preview

The [storage GUI contract](STORAGE_GUI_M810.md) adds one native desktop-only
CTest in five desktop presets and one rendered integration in four non-sanitized
desktop presets. Expected 93/93/80/93/93/72/73 configured tests (597 total);
81 structural verifiers and 182 consolidated gates with visual review. The
three additional rendered repetitions do not replace earlier M8.9 performance
or M6.10 native split-storage and mount qualification.

The second follow-up adds native name/magic pairs for the additional mounted
filesystem classes, mismatch and original writer-policy denial tests, and
synthetic removable, network, automount and ambiguous mount-selection cases.
The rendered fixture checks the worker-reported filesystem identity against
mount metadata or requires explicit refusal. No new CTest or acceptance gate
is added. Per-driver positive interoperability on real additional volumes and
shares, and all operational writer qualifications for those classes, remain
outstanding.

### UX1 presentation refinement (accepted)

The existing visual-system integration adds persistent coverage, wide-navigation
and compact fallback checks; the Dashboard integration adds the page-scoped
high/critical count and unavailable/clearing assertions. Existing 597 configured
CTest executions, 81 source verifiers, and 182 full local gates (181 without
visual review) remain unchanged. Keep all prior timing and memory budgets.
See [UX1](UI_REFINEMENT_UX1.md) for manual layout qualification.

### UX2 tabbed Dashboard (accepted)

Extend existing rendered visual, workspace, navigation, telemetry, health and
Dashboard tests for mutually exclusive panels, workspace preference gating,
exact distribution totals, local tab switching and unchanged request authority.
The existing authorized/denied fixture checks evidence invariance and exactly
one event and one alert authorization. All 597 configured CTests, 81 source
verifiers remain required; no performance budget is relaxed.
The UX2 follow-up requires rendered Health and Telemetry startup markers and
Health tab reselection on return to Dashboard, with unchanged existing deadlines.
The second UX2 follow-up replaces the JavaScript Canvas with a bounded native
painted item and exercises its raster and scene lifecycle in existing sanitized
navigation. The local runner qualifies the sanitizer lane early and adds five
repeated navigation executions (183 full gates, 182 without visual review).
No additional LSan suppression or CTest registration is introduced.
See [UX2](UI_REFINEMENT_UX2.md).

### UX3 structured analyst workspaces (accepted)

Preserve the seven configured lanes, 597 CTests, 81 structural verifiers, five
repeated sanitized navigation executions and 183 consolidated gates (182 without
visual review). Existing event, alert and timeline integrations verify actual
visible record text, selected/unselected palette contrast and keyboard inspection.
Events and Alerts reconstruct the original row label from visible structured cells
(or a single compact label). No new query, authority or timing budget is introduced.
Manual review covers wide column alignment, compact fallback, framed inspectors,
chronological markers, registry grouping and storage browse arrangement. The local
runner rings a best-effort terminal bell before existing administrator checks;
no sudo policy or credential lifetime is modified. See [UX3](UI_REFINEMENT_UX3.md).

UX3 corrective follow-up: the visible-cell traversal uses a named const Qt
child list to avoid implicit-sharing detachment. Clazy is an early mandatory
prerequisite after Analysis and sanitizer, before Release repetitions. No
assertion, diagnostic, test registration or successful-path gate is removed.

### UX4 dedicated SOC Wallboard (accepted)

The existing rendered Dashboard test now requires Wallboard pending/denied
states, exact active severity and unfiltered activity aggregates, filter
independence and clearing on leaving Dashboard. Existing exact authorized query
counts and read-only fixture invariance remain mandatory. The existing visual
system test visits the fifth tab without issuing a request, checks wide/compact
mode selection and checks the reusable attention component for unknown, zero
and positive scalar input. Sanitized navigation includes Wallboard lifecycle.
No CTest registration,
performance budget, suppression or operational permission is changed. The local
runner requires the new harness marker in the existing focused checks. See
[UX4](UI_REFINEMENT_UX4.md) for the actual window and fullscreen visual review.

UX4 corrective qualification retains all counts and existing limits. The
rendered Dashboard test uses the bounded initial-tab readiness helper before
refresh and again after leaving a populated Wallboard and clearing its
snapshot. The harness requires the actual pending-state marker in both
scenarios and reports bounded escaped child-process output on failure. The
initial Analysis run passed 92/93 CTests; corrected runtime results remain
pending. No production behavior or suppression is changed.

### UX5 shared visual and interaction polish (accepted)

Require `UX5 shared panel hierarchy and selected navigation: PASS` in the
existing visual-system runtime and focused Analysis, Release and Clazy suites.
Keep all seven build lanes, 597 configured CTests, 81 structural verifiers,
183 successful-path local gates with graphical review, existing budgets and
strict diagnostics. Inspect actual first-viewport density, theme contrast,
keyboard focus and compact/scaled layout separately. See [UX5](UI_REFINEMENT_UX5.md).

### M9.1 authenticated asset inventory (accepted)

Require `knetsentry_asset_inventory_contract` in every configured CTest lane,
including core-only and sanitizer lanes. Expected full inventories are 94 tests
in Analysis, Clazy, Release and Debug, 81 in desktop sanitizer, 73 in core-only
and 74 in sanitized core-only (604 executions). Require 82 source verifiers and
five extra focused executions each in Release and sanitizer. Keep existing GUI,
installed-manager equality, native independence and performance gates.
The corrective candidate requires explicit directory reopen checks in both
entry points and a mandatory invalid-descriptor completion marker in repeated
native executions. Initial Analysis failed before CTest on two analyzer
diagnostics; corrected target-host qualification passed all 186 gates and 604 CTests.
See [M9.1](ASSET_INVENTORY_M91.md).

### M9.2 asset identification and correlation (candidate)

Require `knetsentry_asset_correlation_contract` in all seven lanes (611 configured
CTest executions). Require 83 structural verifiers and five extra repeated
correlation executions each in Release and sanitizer; both new runtime markers
are mandatory. Target 189 local gates with visual review (188 without).
No existing inventory, GUI, privilege or performance gate is removed.
See [M9.2](ASSET_CORRELATION_M92.md).

### M9.3 endpoint connection telemetry (accepted)

Require `knetsentry_connection_telemetry_contract` in all seven lanes: 96 in
each non-sanitized desktop lane, 83 desktop sanitizer, 75 core-only and 76
sanitized core-only (618 configured executions). Require 84 source verifiers,
five repeated Release and five repeated sanitized connection telemetry executions,
both M9.3 completion markers and 192 consolidated gates with graphical review
(191 without). The existing native independence gate includes the new executable.
No test or compiler policy is relaxed. See [M9.3](CONNECTION_TELEMETRY_M93.md).

### M9.4 authorized network-device syslog ingestion (accepted)

Require `knetsentry_syslog_ingestion_contract` in all seven lanes: 97 in
non-sanitized desktop lanes, 84 desktop sanitizer, 76 core-only and 77
sanitized core-only (625 configured executions). Require 85 structural verifiers,
five repeated Release and five repeated sanitized syslog executions with both
M9.4 completion markers, and 195 consolidated gates with graphical review
(194 without). Extend native independence to the new executable. Preserve all
existing tests and compiler policies. See [M9.4](SYSLOG_INGESTION_M94.md).

### M9.5 passive network telemetry integration (accepted)

Require `knetsentry_passive_sensor_contract` in all seven lanes: 98 in each
non-sanitized desktop lane, 85 desktop sanitizer, 77 core-only and 78 sanitized
core-only (632 configured executions). Require 86 structural verifiers, five
additional Release and five sanitized executions with three M9.5 completion
markers, and 198 consolidated gates with graphical review (197 without).
Synthetic source boundary only; no live capture qualification. Preserve all
existing tests and compiler policies. See [M9.5](PASSIVE_SENSOR_M95.md).

### M9.6 asset relationship and network visualizations (accepted)

Require `knetsentry_gui_relationships_runtime` in four non-sanitized desktop
lanes: 99 tests each; 85 desktop sanitizer, 77 core-only and 78 sanitized
core-only (636 configured executions). Require 87 structural verifiers, five
additional Release relationship fixture executions, and 200 consolidated gates
with graphical review (199 without). Existing sanitizer coverage, warning
policies and performance gates remain unchanged. The rendered fixture is
synthetic and not operational graph qualification. See [M9.6](NETWORK_RELATIONSHIPS_M96.md).

### M9.7 suspicious network activity detections (accepted)

Require `knetsentry_network_activity_contract` in all seven lanes: 100 tests
in each non-sanitized desktop lane, 86 desktop sanitizer, 78 core-only and
79 sanitized core-only (643 configured executions). Require 88 structural
verifiers, five additional Release and five sanitized network detection runs
with four completion markers, and 203 consolidated gates with graphical
review (202 without). Extend native independence to the new executable.
No new GUI, network acquisition or production alert publication is enabled.
See [M9.7](NETWORK_ACTIVITY_M97.md).

### M9.8 network intelligence regression qualification (accepted)

Require `knetsentry_network_intelligence_contract` across all seven lanes:
101 non-sanitized desktop, 87 desktop sanitizer, 79 core-only and 80 sanitized
core-only (650 configured executions). Require 89 structural verifiers, five
additional Release and five sanitized composed runs, and the extended M9.2
and M9.6 completion markers in their existing repeated gates. Target 206
consolidated gates with graphical review (205 without). See [M9.8](NETWORK_INTELLIGENCE_TESTS_M98.md).

### LIVE1 local LAN observation and lifecycle (accepted)

Expected configured inventories: 103 non-sanitized desktop, 88 desktop
sanitizer, 80 core-only, 81 sanitized core-only (661 configured executions).
Require 90 structural verifiers, five repeated Release and five repeated
sanitized native metadata tests, five repeated rendered automatic manager
lifecycle tests and an isolated kernel namespace fixture under `--full`.
Expected full acceptance: 210 gates, or 211 with synthetic graphical review.
Actual authorized LAN visual review remains separate; no target-host or
hosted results were claimed at implementation time; subsequent maintainer qualification passed. See [LIVE1](LIVE_LAN_INTEGRATION_LIVE1.md).

### LIVE2 passive acquisition (accepted)

Expected inventories: 104 non-sanitized desktop, 89 desktop sanitizer, 81
core-only and 82 sanitized core-only (668 configured executions). Require 91
structural verifiers, five repeated native Release and five repeated sanitized
LIVE2 tests, isolated actual packet fixture and all prior gates (214 full;
215 with optional visual review). See [LIVE2](LIVE_PACKET_ACQUISITION_LIVE2.md).

### LIVE3 local aggregate evidence (accepted)

Expected inventories: 105 non-sanitized desktop, 90 desktop sanitizer, 82
core-only and 83 sanitized core-only (675 configured executions). Require 92
structural verifiers, five additional repeated Release and five sanitized
evidence contracts and both extended isolated fixtures. Expected 217 full
local gates, 218 with optional visual review. See [LIVE3](LIVE_EVIDENCE_ADMISSION_LIVE3.md).

### LIVE4 local deterministic review (accepted)

Expected inventories: 106 non-sanitized desktop, 91 desktop sanitizer, 83
core-only and 84 sanitized core-only (682 configured executions). Require 93
structural verifiers, five repeated Release and five repeated sanitized native
detection tests, and 220 full local gates (221 with optional visual review).
The inherited isolated evidence fixtures now also evaluate actual admitted
observations. See [LIVE4](LIVE_DETECTION_LIVE4.md).

### LIVE5 partial live presentation (accepted)

Retain 682 configured CTests, require 94 structural verifiers and 221 full
local gates (222 with optional synthetic GUI review). Existing LIVE1 Release
and sanitizer repeats now require numeric relationship projection coverage;
the isolated LIVE1 fixture verifies projection of actual kernel data. The
existing visual-system test exercises stored and local attention separation.
See [LIVE5](LIVE_PRESENTATION_LIVE5.md) for manual qualification and limits.

### LIVE6A authenticated receipt integration (accepted)

Retain 682 configured CTests, require 95 structural verifiers and 224 full
local gates (225 with optional synthetic GUI review). The existing M6.9
`knetsentry_ingestion_recovery_contract` now also exercises the reusable
SQLite receipt adapter with genuine TLS ciphertext and buffered delivery.
The local runner repeats this contract five times in Release and five times
under sanitizers, in addition to the existing qualification. No real LAN
listener or network-device configuration is required. See
[LIVE6A](LIVE_ENDPOINT_RECEIPT_LIVE6A.md) for boundaries and remaining work.

### LIVE6B.1 connected TCP transport (accepted)

Retain 682 configured CTests, 96 structural verifiers and 225 full local
gates (226 with optional synthetic GUI review). The existing repeated M6.9 /
LIVE6A receipt contract now also requires the LIVE6B.1 actual loopback TCP
completion marker. No real LAN listener is installed. See
[LIVE6B.1](LIVE_ENDPOINT_TCP_LIVE6B1.md) for ownership and remaining scope.

### LIVE6B.2 outbound connection owner (accepted scoped increment)

Retain 682 configured CTests, require 97 structural verifiers and expect 226
full local gates (227 with optional synthetic GUI review). The repeated receipt
contract additionally requires the outbound policy, identity, scope and sticky
denial marker. Positive physical LAN connection, separate manager ingress
authorization, executable integration, global scheduling and operational index
publication remain unqualified. See [LIVE6B.2](LIVE_ENDPOINT_OWNER_LIVE6B2.md).

### LIVE6C authorized device ingress owner (accepted scoped foundation)

Retain 682 configured CTests, require 98 structural verifiers and expect 228
full local gates (229 with optional synthetic GUI review). The existing repeated
M9.4 syslog contract adds the LIVE6C policy/denial marker. Full qualification
also requires actual two-namespace UDP ingress, rate limits and withdrawal via
the isolated fixture. See [LIVE6C](LIVE_DEVICE_INGRESS_LIVE6C.md). No deployed
listener, durable device store or authenticated manager ingress is claimed.

### LIVE6D.1 bounded background local evidence (accepted)

Retain 682 configured CTests; require 99 structural verifiers and 229 full
automated gates (230 with optional visual fixture). The existing LIVE3
Release and sanitizer repetitions additionally require the LIVE6D.1 marker.
The existing isolated LIVE1 and LIVE2 fixtures include background append and
reopen. See [LIVE6D.1](LIVE_BACKGROUND_EVIDENCE_LIVE6D1.md). Target-host
qualification, active retention GUI review and nine hosted checks passed.

### LIVE6D.2 bounded segmented evidence (accepted)

Retain 682 configured CTests, require 100 structural verifiers and 230 full
local gates (231 with optional visual fixture). Existing Release and sanitizer
evidence repetitions additionally require the LIVE6D.2 marker. See
[LIVE6D.2](LIVE_EVIDENCE_ROTATION_LIVE6D2.md). Preserve inherited fixtures;
full target-host qualification and active retention review passed.

### LIVE6D.3 durable local review journal (accepted)

Retain 682 configured CTests, require 101 structural verifiers and 231 full
local gates (232 with optional visual fixture). Existing Release and sanitizer
evidence repetitions additionally require the LIVE6D.3 marker. See
[LIVE6D.3](LIVE_REVIEW_JOURNAL_LIVE6D3.md). Preserve inherited fixtures;
full target-host qualification passed; manual review/merge reported. Positive GUI acknowledgement opportunity not separately reported.

### LIVE6D.4.1 manager-owned pending indexing (candidate)

Retain 682 configured CTests and require 102 structural verifiers and 234 full
local gates (235 with optional visual review). Require five repeated Release
and five repeated sanitizer M6.8 manager runtime executions with the new
LIVE6D.4.1 marker. See [LIVE6D.4.1](LIVE_MANAGER_INDEX_LIVE6D4_1.md).
No ordinary GUI or installed service activation; use disposable fixture stores.

### LIVE6D.4.2 authenticated manager ingress (candidate)

Require 103 structural verifiers, unchanged 682 configured CTests and 236 full
local gates. Use the explicit installed-manager refresh option and require the
new isolated manager ingress fixture and incomplete startup denial marker.
See [LIVE6D.4.2](LIVE_MANAGER_INGRESS_LIVE6D4_2.md).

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

UX13.1: the inherited M8.10 preview source contract checks the current explicit
non-activation, separate administrator approval and service-level access
warning. Run it before builds in the private runner and again in the original
115-verifier sweep. The full 256-gate expectation and five-execution cap remain
unchanged; the initial UX13 run did not execute privileged qualification.

### UX14 automatic personal storage (accepted)

See [UX14](UI_REFINEMENT_UX14.md). Retain 682 configured CTests, 116 structural
verifiers, a cumulative cap of five executions per test/preset, and 257 expected
full local acceptance gates. Qualify independent automatic saving and clearing,
stable icons, native personal initialization and reopening without administrator
approval, and automatic manager reconfiguration. Preserve native evidence integrity
and separate network authorization; sustainable retention remains outstanding.

UX14.1: Initial UX14 host acceptance stopped at the isolated desktop storage
scenario (252 PASS, 1 FAIL, 2 SKIPPED). Correct the rendered named-child lookup
and preserve the clear/reapply, query and refusal assertions. Report fixed
failure-stage identifiers. The expected qualification inventory is unchanged.


### UX15 storage capacity information (candidate)

See [UX15](UI_REFINEMENT_UX15.md). Retain 682 configured CTests, 117 structural
verifiers and a cumulative maximum of five executions per named CTest/preset.
Extend the existing native storage and rendered Settings tests; require
`UX15 bounded capacity response and pressure thresholds: PASS` and
`UX15 rendered capacity, separator and selection isolation: PASS`.
Full qualification expectation: 258 PASS; visual and hosted CI remain separate.

### UX16 numbered storage pools (accepted within scope)

See [UX16](UI_REFINEMENT_UX16.md). Retain 682 configured CTests and the five-execution cumulative per-preset cap; 118 structural verifiers and 259 full acceptance gates expected. Require `UX16 ordered storage pools, legacy migration and bounds: PASS` and `UX16 rendered storage slots, primary isolation and notice history: PASS`. Preferred-primary configuration does not change the active writer; automatic rollover and cross-volume evidence queries remain outstanding.

UX16.1 corrects the Clazy range-loop-detach failure in the rendered visual
object lookup using const iteration. The existing UX16 early source contract
checks the corrected traversal. Initial Analysis and sanitizer suites passed;
full qualification of the corrective revision is still required. No test or
gate inventory, warning policy, or repetition budget is changed.

UX16.2 corrects duplicate QML IDs in the raw and indexed icon delegates.
UX16.1 target qualification passed Clazy compilation and CTests, but stopped
at strict Release QML analysis (14 PASS, 1 FAIL, 1 SKIPPED, 0 BLOCKED).
The UX9 tooltip contract and UX16 preflight now check the role-specific IDs
and reject duplicate declarations in StoragePanel.qml. Strict QML analysis
remains mandatory; the test inventory and repetition budget are unchanged.

### UX17 Storage Settings visual polish (accepted)

See [UX17](UI_REFINEMENT_UX17.md). UX16.2 completed all 259 target gates and
nine hosted checks. UX17 adds one structural verifier (119 total) and extends
the existing storage GUI test with `UX17 rendered frame padding and activation dismissal: PASS`.
Retain 682 configured CTests and the cumulative five-execution cap per named
CTest/preset. Expect 260 full local gates; strict QML analysis and manual pointer,
keyboard, theme and tooltip review remain mandatory.

UX17 final target qualification: 260 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED (27m10s); nine hosted checks and manual review reported on `9de139a`.

### UX18 native multi-volume generation candidate (incomplete)

See [UX18](UI_REFINEMENT_UX18.md). Extend the existing split-storage test with `UX18 native generations, manifest, global retries, queries and quota rollover: PASS`. Retain 682 configured CTests and the five-execution cap per named test/preset. Expect 120 structural verifiers and 261 full acceptance gates. Actual manager handoff, UI integration, physical full-volume rollover and crash qualification remain outstanding.

### UX18-A configured volume manager integration (incomplete)

See [UX18-A](UI_REFINEMENT_UX18_A.md). UX18 native baseline: 261 PASS,
0 FAIL, 0 SKIPPED, 0 BLOCKED; nine hosted checks on `bf19575`. Extend the
existing native split-storage regression with configured receipt, rollover and
interrupted manifest recovery. Add one structural verifier (121 total) and
one actual manager startup/rotation/query/restart fixture. Retain 682 configured
CTests and the cumulative five-execution cap; expect 263 full local gates.
Actual manager fixture and complete target qualification are required. Desktop
integration, pending index relocation and physical qualification remain open.

### UX18-B desktop-owned volume integration (incomplete)

See [UX18-B](UI_REFINEMENT_UX18_B.md). Extend existing health-client parser and role-specific manager IPC tests. Add a structural verifier and an actual disposable rendered desktop/manager integration fixture. Retain 682 CTests, five-execution cap, 122 structural verifiers and 265 full local gates. Physical qualification and remaining implementation requirements are separate.

### UX18-C pending projection relocation (scoped candidate)

See [UX18-C](UI_REFINEMENT_UX18_C.md). Extend the existing split-storage native regression with pending-index rebuild, failed-candidate preservation, interrupted replacement recovery and test-only ENOSPC injection. Retain 682 CTests and five executions per test/preset; require 123 structural verifiers and 266 full gates. Positive distinct-device automatic rollover and actual ingress handoff remain outstanding.

### UX18-D linked publication recovery and queued handoff (scoped candidate)

See [UX18-D](UI_REFINEMENT_UX18_D.md). Retain the 682 configured CTests and cumulative five-execution maximum per test/preset. Extend the existing native split-storage and volume reply parser contracts. Require 124 structural verifiers and 269 full gates: the extra gates are the source verifier, ordinary-user executable queued handoff, and explicitly privileged private mount fixture (native test drops to the sudo caller). The latter uses two 32 MiB disposable ext4 images and test-only ENOSPC, not physical drive exhaustion. Target-host qualification remains pending.

### UX18-E durable operational handoff (closure candidate)

See [UX18-E](UI_REFINEMENT_UX18_E.md). Retain 682 CTests and five executions per named test/preset. Require 125 structural verifiers and 271 full gates, including the extra isolated authenticated manager sender across a committed handoff. Extend the existing actual-manager fixture with queued restart and ordered replay; extend the existing distinct-filesystem fixture with bounded actual allocation pressure. Native fault injection covers never-admitted initial pair establishment and durable intent. Target executable, Qt and namespace qualification remains required.


### UX18-F storage unavailability and recovery

See [UX18-F](UI_REFINEMENT_UX18_F.md). Keep 682 configured CTests and the cumulative five-execution cap; extend the existing native storage and health-client tests. Expect 126 structural verifiers and 273 full local gates (274 with optional synthetic GUI). New privileged gate runs the actual manager and seed as the ordinary sudo caller inside a private mount namespace with four disposable 32 MiB ext4 images. It exercises read-only rollover, missing/substituted history, degraded restart, index reconstruction, full pool loss and original-media recovery. Native GCC and Clang ASan/UBSan storage regressions passed in the implementation environment. Full target compilation, Clazy/QML, executable mount qualification, GUI and hosted CI remain pending.

UX18-F.1: the initial target run stopped at the native directory enumeration `fdopendir` analyzer diagnostic. Explicit failure branching and test-only `openat`/`fdopendir` fault injection extend the existing split-storage CTest and source verifier; all 273 gates and the cumulative five-execution cap remain unchanged. Full target requalification is mandatory.

UX18-F.2: the second target run passed all seven builds/CTest suites and strict QML/REUSE, then failed at initial manager readiness in the new private mount fixture (270 PASS, 1 FAIL, 1 SKIPPED, 0 BLOCKED). Correct the fixture audit ancestor permission setup; preserve root ownership and private ordinary-user leaves. The same fixture now exercises actual manager audit refusal and corrected startup before mounting and emits bounded diagnostics on failure. Explicitly set the underlying mountpoint traversal bits despite umask 0077; prove the ordinary caller can access the empty substituted directory. Reconnect historical read-only raw media explicitly as read-only. Require `UX18-F.2 actual manager audit ancestor refusal and readable private fixture startup: PASS` and the unchanged full recovery marker in the existing mandatory fixture. No inventory or repetition change: 126 structural verifiers, 682 CTests, 273 full gates. Full target qualification remains mandatory.

UX18-F target acceptance: 273 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; actual private mount and installed systemd checks, hosted CI and maintainer GUI review passed.

### UX18-G partial transition-history qualification

See [UX18-G](UI_REFINEMENT_UX18_G.md). Extend existing split-storage and health-client CTests and the existing UX18-A actual-manager fixture. Add one structural verifier (127 total, 682 configured CTests unchanged, 274 expected full gates; 275 with optional synthetic GUI; cumulative cap remains five). Require transition migration/ceiling/corruption, wide-cursor parser and actual manager wide-cursor markers. These checks qualify the transition candidate only; generation scaling and the other outstanding UX18-G contracts must be implemented and qualified before milestone acceptance.

UX18-G intermediate target qualification: 274 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 29m26s; manual GUI review reported. No milestone acceptance.

UX18-G.1 extends the existing split-storage regression and structural verifier. Require `UX18-G.1 persistent generation catalog, V4 migration, radix boundary and corruption refusal: PASS` in the existing suite. The actual-manager wide cursor fixture verifies V5 catalog records before constructing its synthetic V3 history. No new CTest registration or acceptance gate: 127 structural verifiers, 682 CTests, 274 full gates (275 optional synthetic GUI), cumulative five-execution cap unchanged. The 34-generation native regression does not qualify removal of the 128-generation guard; bounded ownership, receipt/query scalability and final integration remain UX18-G.2–G.4.


UX18-G.1 target qualification: 274 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 29m20s; manual GUI review and commit reported. No milestone acceptance.

UX18-G.2 extends the existing split-storage and structural qualification. Require `UX18-G.2 legacy seal-only publication, interrupted recovery and lease release: PASS`, `UX18-G.2 131 real generations, sealed rollback refusal and bounded descriptors: PASS`, and `UX18-G.2 streamed generation-child validation beyond 4096: PASS` in the existing suites and focused split-storage gate. No extra CTest registration or acceptance gate; 127 structural verifiers, 682 configured CTests, 274 full gates (275 with optional synthetic GUI), cumulative maximum five executions per named test/preset. The 131-generation fixture enforces RLIMIT_NOFILE=32 and samples idle descriptors; a coherent rollback and lock contention must cause refusal, and original evidence restoration preserves exact IDs. The 4097-child fixture is a directory enumeration stress test, not 4097 actual handoffs. The actual-manager wide cursor fixture now accepts generation-2 seal records before constructing the synthetic V3 migration. Full target matrix and actual-manager mount qualification remain mandatory; bounded receipt/query work and end-to-end operational closure remain G.3/G.4.


UX18-G.2 target qualification: 274 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 39m35s; manual GUI review and commit reported. No milestone acceptance.

UX18-G.3 intermediate receipt-index candidate extends existing split-storage and structural qualification. Require `UX18-G.3 persistent receipt trie, targeted retry, migration and cursor revision: PASS` in the existing suite and focused split-storage gate. The fixture verifies targeted retry, root/leaf corruption refusal and recovery, legacy receipt-only interrupted publication, global cursor order and stable revision. All prior G.2 and UX18-F actual-manager checks remain required. No new CTest registration or acceptance gate: 127 structural verifiers, 682 configured CTests, 274 full gates (275 with optional synthetic GUI), cumulative cap five per named test/preset. Full target qualification remains pending. This candidate does not qualify bounded catalog memory or history-independent manager readiness/audit latency; these are unresolved software requirements within G.3.


UX18-G.3 target qualification: 274 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED; 38m18s; manual GUI review and commit reported. No milestone acceptance.

UX18-G.4 development candidate extends the existing split-storage regression with `UX18-G.4 catalog-backed ownership and combined recovery capacity: PASS`. The existing 131-generation fixture verifies success, coherent historical rollback refusal and restored recovery through the combined manager path. The existing 127 structural verifiers, 682 configured CTests, 274 full gates (275 optional synthetic GUI) and five-execution cumulative cap remain unchanged. Catalog-backed bounded working memory and one recovery audit per successful combined capacity cycle do not establish history-independent latency or actual-manager scalability closure. Target qualification and remaining engineering are required before milestone acceptance.

UX18-G.4 continuation: require `UX18-G.4 streamed startup duplicate pair and path refusal: PASS`, `UX18-G.4 bounded routine scrub, sticky fault and active pending resolution: PASS`, and the extended existing executable-manager gate with `UX18-G.4 actual manager 131 generations, bounded descriptors, restart and distant recovery: PASS`. Retain all original qualification markers, 127 structural verifiers, 682 configured CTests and 274 consolidated gates, cumulative five executions per named test/preset. Optimized native and sanitizer execution passed in the implementation environment; target actual-manager and private mount qualification remain pending. The bounded routine scrub does not eliminate strict complete-history availability scans from explicit admission/query/rotation. No milestone acceptance is asserted.

UX18-G.4.1 corrective qualification: the continuation target run stopped at the `linux-analysis` build (3 PASS, 1 FAIL, 2 SKIPPED, 0 BLOCKED) with two `clang-analyzer-core.NonNullParamChecker` diagnostics. Require explicit terminating catalog and history pointer guards, preserving `IntegrityFailure` and strict analysis. The existing UX18-G source verifier includes `UX18-G.4.1 explicit catalog null guards: PASS (source only)`. No new test registration or acceptance gate; retain 127 structural verifiers, 682 configured CTests, 274 full gates and the cumulative five-execution cap. All inherited runtime markers and actual-manager qualification remain required.

### UX18-H concurrent authenticated delivery candidate

G.4.1 target acceptance: 274 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED (39m06s); nine hosted checks, GUI review and merge reported. H extends the existing local IPC authorization CTest with `UX18-H bounded explicit multi-peer profile and negative authorization parsing: PASS`. Adds one source verifier (128 total) and one mandatory combined private network/mount fixture (276 full gates, 682 configured CTests unchanged, five cumulative executions per test/preset). See [UX18-H](UI_REFINEMENT_UX18_H.md). The full fixture requires both network and storage mount qualification and explicit administrator setup, then runs actual manager and synthetic DeliverySender binaries as the ordinary caller. Target execution is required.

### UX19 initial mounted native compatibility candidate

UX18-H accepted on target: 276 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED (42m19s); nine hosted checks and manual GUI review/merge reported. UX19 initial adds native inode-accounting and mounted automount topology cases to existing CTests, one source verifier (129 total), a mandatory read-only fixture-tool prerequisite gate before builds, and a mandatory four-filesystem native integration gate (279 full gates, 682 configured CTests unchanged, cumulative cap five). Install `e2fsprogs`, `xfsprogs`, `btrfs-progs`, `f2fs-tools` explicitly; these are test-only system tools, not runtime dependencies. See [UX19](UI_REFINEMENT_UX19.md). The isolated actual matrix requires ext4, XFS, Btrfs and F2FS kernel support and loop/mount privileges. The unchanged native owner runs as the ordinary caller, not root. No skipped driver qualifies; missing tools fail before the long build cycle. Synthetic automount topology is not an actual autofs daemon or physical-media test. Target matrix remains mandatory.


UX19 initial corrective: all seven target builds and CTest configurations passed, but the inherited parser-only gate failed on unrelated XFS tooling unit `CPUAccounting=` diagnostics (260 PASS, 1 FAIL, 6 SKIPPED, 0 BLOCKED). Use an exact private unit search path with minimal synthetic implicit dependencies, require clean first-party parser output and a real unknown-directive negative control. Do not filter diagnostics or change installed units. Run this gate before builds; real installed-unit qualification remains separate. Development acceptance now enforces one execution per named CTest/preset, reuses only selected same-run evidence, reserves attempts before launch, refuses retries and asserts final inventory. Retain all 682 configured CTests, 129 structural verifiers, 279 success gates and operational scenarios. This supersedes the previous five-execution development cap; targeted repetition and final release endurance remain separate. Actual native matrix and complete target requalification remain mandatory.

### UX19.1 kernel NTFS3 candidate

Initial UX19 target accepted: 279 gates in 27m10s, final 682-test single-execution inventory, actual four-native-filesystem matrix, systemd, GUI and hosted checks passed. UX19.1 adds a named-publication path to the existing split-storage CTest through test-only filesystem-magic injection and a separate actual NTFS3 private mount case. Install `ntfs-3g` for `mkfs.ntfs`; the kernel NTFS3 driver is required. Actual NTFS3 mount qualification is mandatory and not established by injected magic. The full runner has 280 gates, 129 source verifiers and 682 CTests with the hard maximum one execution per test/preset. Legacy NTFS and NTFS-3G/FUSE operational support remains unfinished.

UX19.1 NTFS3 corrective: focused actual mount failed at initial split-store activation after successful formatting and Release compilation. The original policy rejects NTFS3's unspecified all-zero statfs inode inventory; test-only zero-inventory injection reproduced the same refusal. Extend only the existing filesystem-specific zero-count exception, retain fixed-inventory and byte-capacity checks, require the new configured rollover/restart regression and report disposable mount counters. No additional gate or CTest; 280 full gates and 682 named executions, hard cap one. Actual NTFS3 qualification and remaining NTFS-family implementation are still required.


### UX19.1 NTFS-family continuation

NTFS3 corrective target accepted: 280 PASS, 0 FAIL, 0 SKIPPED, 0 BLOCKED (27m44s), 682 unique test/preset executions; actual NTFS3 remount and receipt recovery, installed systemd, GUI and hosted checks passed per maintainer. The Linux 7.0 legacy alias is read-only; inspection recognizes both applicable magic values while writer validation checks mount name and magic. NTFS-3G direct writes remain refused. The candidate adds a separate actual NTFS-3G-backed ext4 container fixture, with direct accessible FUSE refusal and optional registered legacy read-only refusal, complete inner/outer detach/remount and native receipt continuity. Requires `ntfs-3g`, `/dev/fuse`, native fixture tools, and private mount namespace privileges. It is a different externally provisioned deployment, not direct NTFS-3G support. Actual target execution pending; no new CTest registrations or structural verifier count. Full runner 281 gates, 682 configured tests, maximum one execution per named test/preset.


### UX19.1 NTFS-family continuation corrective — bounded loop teardown

The maintainer's focused target run passed Release compilation, storage preview, actual accessible direct NTFS-3G refusal, actual legacy read-only refusal, and all three inner ext4 publication, detached-history and remount/retry phases. The final outer loop association check failed immediately after a successful detach request. No complete acceptance or positive fixture gate result is claimed. Linux loop detachment can be deferred (autoclear); see [Ubuntu losetup(8)](https://manpages.ubuntu.com/manpages/resolute/man8/losetup.8.html). The observed result is consistent with delayed completion, not proof that the reference was transient.

Track each disposable backing-file/device association. Before requesting detach, require the recorded association or verified absence; refuse unexpected or multiple associations. Request detach once per tracked attachment and poll the backing-file association at up to 200 ms intervals with a 30-second monotonic deadline and bounded subprocess timeouts. Apply this to the inner loop before outer unmount and to candidate, control and outer final cleanup. Refuse uncertain cleanup, report the retained directory and do not delete images until mount absence and association absence are verified. No production storage or permission changes. The standalone `--cleanup-selftest` and existing NTFS-3G prerequisite gate exercise mocked delayed completion, already absent, foreign/multiple associations, changed association, deadline and command failure cases without administrator privileges. Actual loop completion remains target-only. The final actual fixture marker requires verified teardown. Retain 281 gates, 129 structural verifiers, 682 test/preset executions and maximum one execution per named CTest/preset. Direct NTFS-3G remains unsupported; no physical result is asserted.


### UX19.2 FAT32/exFAT native container candidate

Combined UX19.1 accepted: 281 gates in 27m55s, 682 single-execution tests, actual NTFS3 and NTFS-3G container/remount/teardown, legacy refusal and installed systemd, nine hosted checks and GUI/merge reported. UX19.2 extends the existing storage preview and split-store tests with direct FAT refusal and adds one actual two-filesystem container gate (282 full gates, 129 structural verifiers, 682 configured CTests, maximum one execution per named test/preset). Install `dosfstools` and `exfatprogs`; early prerequisite checks include these formatters. Actual private mount fixture is mandatory and target-only. No new runtime dependency or direct FAT writer eligibility. See [UX19](UI_REFINEMENT_UX19.md).

### UX19 direct-directory component

Accepted UX19.2 target: 282 gates, 27m21s, 682 single-execution tests, FAT32/exFAT native container matrix, installed runtime and maintainer-reported merge. Existing split-storage test registration now includes direct immutable object and native reference authority regressions. Existing actual NTFS-3G and FAT container gates also require direct component publication and remount. Gate count 282, 129 structural verifiers, 682 configured CTests, maximum one execution per named test/preset; no new runtime dependency. Direct configured writer remains disabled pending operational integration. See [UX19](UI_REFINEMENT_UX19.md).

### UX19 scoped direct split-pair integration

Accepted direct-object target: 282 gates, 28m41s, 682 single-execution tests, actual NTFS-3G/vfat/exFAT authority remount and installed systemd; maintainer reports GUI, hosted checks and merge. The existing split-storage CTest now includes atomic raw/head direct authority, mixed role, uncertain projection and restart qualification. Existing three-driver fixture gates exercise actual direct paired raw receipts, serialized SQLite projection and two remounts. The native V1 single-reference protocol remains distinct from raw-role V2. Target actual-driver pair execution and configured generation-owner/manager integration remain outstanding. Gate/test inventories unchanged; no repeat executions or new runtime dependency. See [UX19](UI_REFINEMENT_UX19.md).

### UX19 direct split-pair portable fixture corrective

Maintainer reports focused Release build and all three actual-driver split-pair and container fixtures passed, but standalone pair selftest refused location classification on the target. Test-only scoped filesystem-magic injection for selected direct directory identities makes the existing development overlay path independent of the host's native filesystem. Actual driver modes and production source unchanged. Require the new portable fixture/production refusal marker and all existing markers. 129 structural verifiers, 682 configured test/preset combinations, maximum one execution per run, 282 full gates unchanged. Final combined target acceptance and configured operational integration remain pending. See [UX19](UI_REFINEMENT_UX19.md).

### UX19 configured direct operational integration

Previous corrective target 282 PASS (30m14s), 682 single-execution tests, actual direct split pairs and installed systemd. Existing split-storage CTest adds configured direct parent/generation authority, rollover, projection recovery and restart regression; existing desktop preview CTest adds candidate/refusal policy. The existing NTFS-3G and FAT fixture gates require actual configured direct rotation and remount in addition to inherited tests. No new registrations/gates, maximum one execution per named test/preset; 129 structural verifiers, 682 test/preset combinations, 282 full gates. Target actual-driver and executable-manager/desktop qualification pending; no physical-only deferral. See [UX19](UI_REFINEMENT_UX19.md).

### UX19 configured direct integration fixture corrective

The maintainer reports successful Release compilation (including manager and desktop), standalone configured-volume and preview regressions, and actual NTFS-3G direct object and split-pair remount qualification. The configured mounted workload stopped at `detach active index`: its ordinary-user test attempted to rename a native spare directly below the root-owned 0750 fixture wrapper. Rename and substitute creation require write permission on the containing directory, not just the leaf. The shared NTFS-3G/FAT fixture now provisions a private ordinary-user-owned native workspace for control, raw and indexed directories while preserving the root-owned non-writable wrapper and protected backing images. An ordinary-user preflight verifies the wrapper is not writable, performs the exact empty index rename/substitute/restore sequence, and requires restoration before evidence admission. No production source or storage authorization is changed. The actual configured-driver workload and all inherited assertions remain mandatory; final target qualification is pending. Inventory unchanged: 129 structural verifiers, 682 configured CTests, 282 full gates, maximum one execution per named test/preset.

### Configured direct integration analysis corrective

The corrected target fixtures passed actual NTFS-3G, FAT32 and exFAT configured direct rotation, reconstruction, detached-media refusal, remount receipt continuity and inherited native-container checks. The subsequent full run stopped during linux-analysis compilation (2m00s; 5 PASS, 1 FAIL, 2 SKIPPED, 0 BLOCKED): clang-analyzer-core.DivideZero at the fragment-size division and clang-analyzer-unix.StdCLibraryFunctions at the named-publication fstat. Explicit throwing branches now guard failed capacity queries, zero fragment size, read-only mounts and negative descriptor acquisition; the named-publication reopen is explicitly checked before using the descriptor. No analyzer suppression or policy relaxation. A test-only zero-fragment-size injection requires unavailable activation with both evidence directories empty; inherited named-publication and recovery tests remain. The same structural verifier and existing split-storage CTest require the new marker. Full target analysis and acceptance remain mandatory (129 structural verifiers, 682 test/preset combinations, 282 gates, maximum one execution per named test/preset). Actual configured-driver results refer to the preceding fixture revision; final executable-manager/desktop and authenticated operational qualification remain outstanding. UX19.3 held.

### Configured direct integration Clazy corrective

The target analysis corrective passed linux-analysis (106/106 CTests) and linux-sanitize (91/91 CTests), including the zero-fragment-size guard regression. Full acceptance stopped during linux-clazy compilation after 9m51s (12 PASS, 1 FAIL, 2 SKIPPED, 0 BLOCKED) because the configured-volume test had a non-POD global vector of fixture paths. The test hook now holds a null-initialized non-owning pointer to two paths owned by a noncopyable local scope. Nested registration is refused; normal return and exception unwinding clear the hook and manifest failure injection. Actual mounted-driver modes do not install the synthetic scope. The existing split-storage CTest requires the new lifetime marker; no production changes or warning exceptions. Inventory unchanged: 129 structural verifiers, 682 test/preset combinations, 282 full gates, maximum one execution per named test/preset. Target Clazy/full acceptance and final executable-manager/desktop operational qualification remain required; UX19.3 held.

### UX19 direct final operational qualification candidate

The combined configured direct integration baseline passed 282 gates in 29m10s, 682 distinct CTest/preset combinations and the actual configured-driver and installed-runtime fixtures. Final qualification adds `python3 -B scripts/check_ux18h_concurrent_ingress.py --reference-selftest` before builds, plus three actual driver runs of `scripts/check_ux18h_concurrent_ingress.py --direct-filesystem DRIVER --manager RELEASE_MANAGER --binary RELEASE_ENROLLMENT_TEST --desktop RELEASE_DESKTOP --seed RELEASE_SPLIT_STORAGE_TEST` using the existing explicitly authorized privileged fixture runner and disposable mount/network namespaces. DRIVER must be `ntfs3g`, `vfat` (explicit FAT32) or `exfat`. The ordinary native UX18-H workload remains required. Each new run includes actual read-only preview, rendered desktop handoffs, authenticated concurrent manager delivery and restart, storage loss/reconstruction/pressure and independent raw/index/IPC reconciliation. Inventory: 129 structural verifiers, 682 CTests in seven presets, maximum one execution per named CTest/preset, 286 full gates (287 including optional synthetic GUI). Actual target execution, visual review and hosted checks remain mandatory. See [UX19](UI_REFINEMENT_UX19.md).

### UX19 direct final operational bootstrap manifest corrective

Initial actual-driver preview and rendered desktop/manager qualification passed on all three drivers; the authenticated workload stopped before receipt delivery on each because the live verifier rejected the bound V3 bootstrap manifest. The existing `--reference-selftest` preflight now also requires `UX19 bound V3 bootstrap and strict V5 catalog verifier: PASS`, covering the inline bootstrap, zero/two committed references, strict post-transition V5 and malformed input refusal. Final actual driver commands remain unchanged. No extra gate or CTest; inventory remains 286 full gates, 129 verifiers, 682 distinct test/preset executions. Actual authenticated workload and final acceptance remain pending. See [UX19](UI_REFINEMENT_UX19.md).

### UX19.2 final local timing and diagnostic corrective

Maintainer-reported preflights on `da2d436` passed all three actual direct NTFS-3G, FAT32 and exFAT desktop/manager, concurrent authenticated delivery, abrupt lost-ACK restart, media substitution refusal, indexed reconstruction, actual capacity rollover, exact reconciliation and verified cleanup workloads. Each reconciled 160 unique records (480 total); elapsed 190.008/183.515/184.418 s, peak FD 24/23/23 and peak RSS 14300/14284/14348 KiB respectively. All nine hosted checks passed per maintainer. The final local run on `da2d436` failed in 26m44s (219 PASS, 2 FAIL, 13 SKIPPED, 0 BLOCKED); 680 of 682 CTests passed. Debug GUI navigation p95 was 269.416 ms against 200 ms, while filter/query/frame/RSS passed. The sanitized core-only split-storage contract exceeded its 75 s ceiling (75.17 s) without phase output. The preceding complete target run measured 152.926 ms debug navigation and 61.13 s sanitized core-only storage; other native storage lanes also slowed in the failed run. Host contention is plausible, not established.

The GUI test now observes scheduler sleep overshoot and optional Linux CPU PSI before each scale-factor process, seeking three consecutive quiet half-second samples (delay <=20 ms and available PSI <=15%) within 24 observations / nominal 12 seconds per scale. Missing PSI is reported; a busy deadline still executes the actual benchmark exactly once. Aggregate workload PSI is reported when available, never used to excuse a failed measurement. All original timings, sample inventories, scales, workload, query/audit/evidence requirements and process/CTest deadlines remain unchanged. The existing 200 ms navigation/filter budget is not relaxed. The split-storage aggregate test alone receives a 150 s ceiling in sanitizer presets (75 s otherwise), retaining all assertions and sanitizer settings; immediate output and fixed heavy-phase labels improve timeout diagnosis. No production C++ or QML changes, warning suppressions, test retries or skipped performance gates. This is a qualification timing/diagnostic correction, not a proven production performance repair. The target must requalify both failing tests and then the full 286 gates, 129 verifiers and 682 single-execution CTests; the previously passed operational workloads do not replace final same-run evidence. UX19.3 held until acceptance and merge.


### UX19.3-A network profile and capability foundation

UX19.2 final corrected full run passed 286 gates, 682 single-execution CTests in 39m06s, actual direct NTFS-3G/FAT32/exFAT operational workloads and installed systemd; final hosted checks, GUI review and merge reported. Stage A adds the existing preview test marker `UX19.3 bounded network mount profiles, mounted automount metadata and writer refusal: PASS` and early ordinary-user `python3 -I -B scripts/ux19_network_capability.py --selftest` (local controls only, not remote qualification). Full inventory becomes 287 gates (288 with optional synthetic GUI), 129 structural verifiers, 682 distinct CTest/preset combinations, maximum one execution per named test/preset. Actual NFS and Samba server fixtures, reconnect, independent server-visible leases, blocked I/O containment and configured operational qualification remain mandatory. No production remote writer or new runtime dependency. See [UX19](UI_REFINEMENT_UX19.md).


### UX19.3-B scoped NFSv4 native authority and actual server candidate

Stage A target accepted `9dcb995` (287 PASS, 682 distinct test/preset executions, 38m18s, zero failures/skips/blocks); GUI/CI/merge reported. Existing split-storage CTest adds `UX19.3 persistent network owner claim, contention, substitution and uncertain creation: PASS (local controls)`. The full runner adds `python3 -I -B scripts/check_ux19_nfs.py --selftest`, read-only `--prerequisites`, and two distinct privileged `--version 4.1` / `--version 4.2` fixture workloads using qualified Release desktop and split-storage binaries. Full inventory 291 gates (292 optional GUI), 129 verifiers and 682 distinct CTests, one execution per named test/preset. Expected actual completion: `UX19.3 actual NFSv4.1 scoped qualification candidate: PASS` and equivalent 4.2 marker, each following clean server restart/remount, native committed authority and synthetic object reconciliation and verified cleanup. Actual target tests pending; NFSv3 and live failure isolation remain required, configured network writer disabled. See [UX19](UI_REFINEMENT_UX19.md).


### UX19.3-B actual NFS fixture diagnostic corrective

Target focused qualification: prerequisites, applicable structural verification, independent reconciliation/configuration selftests, Release build and local owner-claim regression passed. Actual NFSv4.1 stopped after distinct client namespace setup with generic child exit status 1; no export-permission or scoped publication success was established. The retained commands.log and ganesha.log were not included in the returned archive. The precise failing operation and underlying cause remain unconfirmed. The corrective fixture records fixed command start/exit labels, negotiated mount and probe phases, and preserves the primary error when cleanup fails. Capability diagnostics distinguish fixed assertion failures, recognized unsafe profiles and numeric OS errors without emitting private paths/options/argv. Peer deadline, uncertain exit and signal termination propagate uncertainty to the supervising fixture and prohibit cleanup that assumes remote I/O completion. Local diagnostic controls exercise success, refusal, uncertain outcome and deadlines; no production policy, server configuration, mount options, storage format, success assertion or acceptance inventory changes. Actual NFSv4.1/4.2 qualification remains mandatory.

### Current UX19 scope closeout and installed-runtime gate

The historical UX19.3 network-storage qualification above is deferred. The current local-drive baseline requires all native/direct operational fixtures, negative remote-storage refusal, 129 structural verifiers and exactly 682 distinct CTest/preset executions (maximum one each). Successful full acceptance requires 286 gates (287 with optional synthetic GUI). Run `bash run_local_acceptance.sh --full --refresh-installed-manager` as the ordinary maintainer on the provisioned development host. A differing installed manager without explicit refresh permission fails early after the Release build; final installed-binary equality and the actual systemd runtime gate remain mandatory. A missing or mismatched installed executable is not evidence of a storage regression and is not a passing installed-runtime result. No implicit refresh, retry, or reduction in required successful-run coverage. See [UX19](UI_REFINEMENT_UX19.md).

### UX20 local retention acceptance checkpoint

The [UX20 final acceptance](UI_REFINEMENT_UX20.md#final-ux20-acceptance--2026-12-05-utc)
records 287 passing gates, 130 structural verifiers and 682 distinct CTest/preset
executions (maximum one per named test/preset), including actual local-driver
retention, authenticated ingress, restart and capacity reuse. Earlier milestone
retention and test-inventory statements describe their historical revisions.
Physical endurance and indefinitely bounded authority metadata remain unestablished;
network storage remains deferred. This does not constitute release sign-off.
