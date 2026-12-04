<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# Contributor quickstart — Ubuntu 26.04 AMD64

**Supported development target:** Ubuntu 26.04 x86-64, with C++23, Qt 6,
KDE Frameworks 6/Kirigami, CMake and Ninja. A GNOME session is supported;
KDE Plasma is **not** required. This is a developer build of a **non-operational
SIEM shell** with a lifecycle-only manager and read-only scope inspection; no
operational capture, agent transport or manager-side event processing exists.
M5.2 adds explicitly selected local journal metadata in a bounded development store.

## 1. Prepare a clean developer workstation

Use Ubuntu's standard package repositories and install the actual desktop,
Qt Test, and analysis dependencies (no vendored runtime or containers):

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  build-essential cmake ninja-build python3 libssl-dev pkg-config libsystemd-dev libsqlite3-dev \
  qt6-base-dev qt6-declarative-dev qt6-declarative-dev-tools \
  extra-cmake-modules libkirigami-dev \
  qml6-module-org-kde-kirigami qml6-module-qtquick \
  qml6-module-qtquick-controls qml6-module-qtquick-layouts qml6-module-qtquick-dialogs \
  clazy libomp-dev clang-tidy reuse
```

For application development the distro-installed dependencies are sufficient.
You can also display the current **CI package profiles without installing**:

```bash
bash scripts/ci/install_dependencies.sh linux-release --list
bash scripts/ci/install_dependencies.sh linux-core-only --list
```

The profile helper's installation mode is for fresh GitHub runners and guards
its OS/architecture. Do not run it with `sudo` on a workstation; use the
explicit APT command above when local setup is needed. The CI runner provides
its own fresh VM and is not your personal machine.

## 2. Clone, configure, build, and test

```bash
git clone https://github.com/SpilledMilkFactory/KnetSentry.git
cd KnetSentry
cmake --preset linux-release --fresh
cmake --build --preset linux-release --parallel 2
ctest --preset linux-release --output-on-failure
```

The Release desktop suite currently contains **106 CTest tests**, including
real Qt Test, QML startup, navigation, diagnostics and binary-hardening checks.
Do not claim qualification on a failing command or because CTest merely lists
names. Run a version-independent command for the actual Qt Test subset:

```bash
ctest --test-dir build/presets/linux-release --output-on-failure -L qt
python3 scripts/verify_m17_suites.py --build-dir build/presets/linux-release
```

The inventory verifier checks that test executables exist; `ctest` determines
whether they pass.

## 3. Run the graphical application (unprivileged)

```bash
./build/presets/linux-release/apps/desktop/knetsentry --version
./build/presets/linux-release/apps/desktop/knetsentry
```

Use the Kirigami drawer or `Ctrl+1` through `Ctrl+7` to visit Dashboard,
Assets, Events, Detections, Alerts, Investigations, and Settings. Default status cards are unavailable; an explicitly attached local aggregate
status stream may report local collector activity, not operational SIEM monitoring.
The normal graphical launch starts the desktop-owned manager and offers session-only
LIVE1 approval for a restricted local kernel observation view. No root, packet
capture, remote agent, or Internet connection is needed.

## 4. Security regression and policy checks

```bash
cmake --preset linux-sanitize --fresh
cmake --build --preset linux-sanitize --parallel 2
ctest --preset linux-sanitize --output-on-failure
python3 scripts/verify_m12_hardening.py --build-dir build/presets/linux-release
python3 scripts/verify_m17_suites.py --build-dir build/presets/linux-sanitize
python3 scripts/verify_m18_ci.py --format
for verifier in scripts/verify_m*.py; do python3 "$verifier" || exit 1; done
reuse lint
git diff --check
```

The full sanitizer suite currently contains **91 CTests**, including the
first-party deliberate-leak negative control. Source-only verifiers are not
proof of executable results; official REUSE lint is the licensing gate. The
CI workflow additionally runs Debug, Clazy, clang-tidy, and separate QML lint.
See [test-suite foundation](TEST_SUITE_FOUNDATION.md) and
[CI implementation](CI_IMPLEMENTATION_M18.md).

When working without Qt/KDE dependencies, use `linux-core-only` for a limited
C++ test (currently **82 CTests**) and `linux-sanitize-core-only` for **83**.
A core-only PASS **never** qualifies the desktop, network-monitoring, or
release security requirements.

## 5. Contributing safely

Branch from `main`; reference the relevant GitHub issue and milestone. Use
[CONTRIBUTING](../../CONTRIBUTING.md) and the existing
[PR template](../../.github/pull_request_template.md). Identify affected
trust boundaries, expected behavior, actual test commands/results, license and
dependency changes, unresolved risks, and self-review status. Before sharing
terminal output, **remove real LAN topology, IP addresses, credentials, paths,
private telemetry, exploit details, and other sensitive evidence**. The
application's structured diagnostics do not sanitize third-party Qt output.

For vulnerability reports, **do not create a public issue**; follow
[SECURITY.md](../../SECURITY.md) and GitHub's private advisory workflow.
Security testing must be limited to systems and networks you control or are
authorized to assess. Do not add agentless scanning or packet capture as part
of a documentation/test change.

## 6. Troubleshooting and evidence

- Missing Qt/Kirigami imports: verify the listed `qml6-module-*` packages;
  a successful CMake configure alone is insufficient.
- Clazy cannot find OpenMP: verify `libomp-dev`, and keep the Clazy preset.
- GUI fails offscreen: record the exact `ctest --output-on-failure` result and
  local Qt/ECM versions; do not disable mandatory tests.
- REUSE complains: fix the actual source SPDX tags or fixture text; don't
  skip the official lint gate.
- New CTest listed but not found: build the **same preset** before invoking
  `verify_m17_suites.py`. Do not equate registration with executable success.
- Public PR evidence: report `PASS`, `FAIL`, `BLOCKED`, `PLANNED`, or
  `NOT_APPLICABLE` honestly as the [evidence guide](VERIFICATION_EVIDENCE.md)
  requires. Reproductions should use sanitized synthetic input only.

The repository's future KDE adoption is an aspiration; it is not an official
KDE project, and no binary redistribution has been cleared by this guide.

## Milestone-specific reference (M2–M3)

The following sections describe incremental implementation contracts. For
current capabilities and accepted verification see [project status](../PROJECT_STATUS.md).

### M2.1 — Local management daemon (non-operational)

The independent unprivileged foreground process builds with *every* preset,
including core-only. See [M2.1 daemon guide](MANAGER_DAEMON_M21.md).

```bash
./build/presets/linux-release/apps/manager/knetsentryd --help
./build/presets/linux-release/apps/manager/knetsentryd
# Stop with Ctrl+C (or SIGTERM from another terminal). Do not run as root.
```

At M2.1 there were no IPC, audit or GUI integrations. The current manager
supports the opt-in local features documented below; operational IP transport
and telemetry remain disabled. The lifecycle tests exercise SIGTERM/SIGINT.


### M2.2 configuration verification

The Qt-independent manager accepts an optional, secure, versioned lifecycle
configuration file. See [M2.2 manager configuration](MANAGER_CONFIGURATION_M22.md).
Run `python3 scripts/verify_m22_configuration.py` and the compiled CTests;
never interpret a source-only PASS as runtime proof.

### M2.3 local IPC verification

`python3 scripts/verify_m23_ipc.py --build-dir build/presets/linux-release`
executes the real Unix-domain transport and negative authorization tests.
See [M2.3 IPC](LOCAL_AUTHENTICATED_IPC_M23.md).

### M2.4 service health verification

Run `python3 scripts/verify_m24_health.py --build-dir build/presets/linux-release`
after the applicable build and CTest. See [health contract](SERVICE_HEALTH_M24.md)
for the authenticated HEALTH exchange and units. The expected CTest inventory
is 21/18 desktop (normal/sanitized), 13/14 core-only (normal/sanitized).

### M2.5 service audit verification

Run `python3 scripts/verify_m25_audit.py --build-dir build/presets/linux-release`
after CTest. Keep local audit records out of public artifacts.
See [audit contract](SERVICE_AUDIT_M25.md).

### M2.6 desktop health verification

Run `python3 scripts/verify_m26_desktop_health.py` for source policy and
`python3 scripts/verify_m26_desktop_health.py --build-dir build/presets/linux-release`
after building. The native client is tested in core-only builds too; only the
real desktop configuration qualifies Qt model and QML behavior. See
[desktop health](DESKTOP_HEALTH_M26.md) for manual start/stop/reconnect checks.

### M2.7 systemd service verification

See [systemd service integration](SYSTEMD_SERVICE_M27.md) for explicit
administrator installation and runtime acceptance on a systemd-booted host.
Normal builds and CI never install or activate the service. The source policy
CTest runs in all presets; live confinement must be separately verified.

### M2.8 service lifecycle and IPC integration

Run the full configured CTest suite or execute the focused regression:

```sh
ctest --preset linux-release -R '^knetsentry_service_lifecycle_ipc_integration$' --verbose --no-tests=error
```

See [service lifecycle and IPC integration](SERVICE_LIFECYCLE_IPC_M28.md) for
scenario coverage, conditional distinct-identity evidence, and limits.
The foreground test uses private temporary directories and never installs,
starts, stops or modifies an installed systemd service.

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

## M4.1 agent wire contract

See [KSAP 1.0](AGENT_PROTOCOL_M41.md). The offline protocol regression runs in
all seven presets; M4.1 desktop inventories were 39/34 and core-only 27/28
(normal/sanitized). No operational agent network traffic is introduced.

## M4.2 identity foundation

Install the system OpenSSL 3.5.x development package (`libssl-dev`). All
seven presets execute `knetsentry_identity_contract`; M4.2 desktop counts
were 40/35 and core-only 28/29 (normal/sanitized). No real keys, deployment,
privileges or network access are needed for this regression. See the
[M4.2 identity contract](IDENTITY_M42.md).

## M4.3 mutual TLS

The existing OpenSSL development package supplies both shared libraries. All
seven presets run `knetsentry_tls_contract`; desktop counts are 41/36 and
core-only 29/30 (normal/sanitized). See [transport contract](TLS_TRANSPORT_M43.md).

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

Mandatory codec and real-manager roster tests run in all seven presets.
Current inventories: desktop 47/42, core-only 35/36 (normal/sanitized).
See [desktop enrollment management](DESKTOP_AGENT_MANAGEMENT_M47.md).

## M4.8 authentication and transport security regressions

Run `knetsentry_authentication_transport_regression` in all seven presets.
See the [M4.8 regression contract](AUTHENTICATION_TRANSPORT_REGRESSIONS_M48.md).

## M5.1 endpoint-agent service

The independent agent and its two mandatory lifecycle/process tests are built
in all seven presets (50/45 desktop and 38/39 core-only, normal/sanitized).
See [M5.1 agent startup and privilege policy](ENDPOINT_AGENT_SERVICE_M51.md).

## M5.2 systemd journal collection

Install `libsystemd-dev` and `pkg-config` from the distro. Keep journal collection
explicitly opt-in and run as an ordinary user; never elevate to read additional
logs. See [M5.2 journal collection](JOURNAL_COLLECTION_M52.md) for the private
state directory, bounded cursor and separate live-source qualification.

## M5.3 authentication and SSH collection

Use the explicit authentication mode and separate protected local state described
in [M5.3](AUTHENTICATION_COLLECTION_M53.md). Mandatory tests use synthetic data.

## M5.4 Linux Audit integration

Use the explicit audit mode in [M5.4](AUDIT_COLLECTION_M54.md) with a separate
private directory. Empty selection is unknown visibility; never grant privileges
for qualification. The mandatory regression uses synthetic native records.

## M5.5 secure telemetry buffering and delivery

Opt in to a separate protected outbox with `--buffer-for` as described in
[M5.5](TELEMETRY_DELIVERY_M55.md). Use the mandatory offline delivery CTest
for synthetic authenticated receipts. Do not attach private state or enable
networking to test this foundation.

## M5.6 initial file integrity monitoring

Use [M5.6](FILE_INTEGRITY_M56.md) with explicitly approved disposable files.
Run `knetsentry_file_integrity_contract` as an ordinary user; never run the
agent as root or use actual private files in CI. No persistent FIM state or
network delivery is introduced. M5.6 inventories were desktop 55/50, core-only
43/44 (normal/sanitized).

## M5.7 privacy and data-minimization controls

All active collector CLI modes require the final `--privacy-policy` argument.
See [M5.7](PRIVACY_MINIMIZATION_M57.md) for exact syntax, explicit allow and
deny entries, sensitive permissions, acquisition-time redaction and state
binding. Old unbound state cannot be reused; preserve it separately. The
mandatory `knetsentry_privacy_policy_contract` is present in all seven
presets. M5.7 inventories: desktop 56/51, core-only 44/45 (normal/sanitized).

## M5.8 collector verification and failure recovery

See [M5.8](COLLECTOR_RECOVERY_M58.md). Run the mandatory
`knetsentry_collector_recovery_contract` and the extended
`knetsentry_telemetry_delivery_contract` as an ordinary user; both use only
synthetic fixtures. Current inventories: desktop 57/52, core-only 45/46
(normal/sanitized). No host journal, privileged setup or operational network
connection is required for these regressions.

## M5.9 local endpoint status

See [M5.9](DESKTOP_TELEMETRY_STATUS_M59.md) for the opt-in descriptor routing,
status semantics, privacy limits and synthetic manual fixture. Current
inventories: desktop 60/54, core-only 47/48 (normal/sanitized). No operational
agent session or new privilege is required.

## M6.1 bounded authenticated event ingestion

See [M6.1](EVENT_INGESTION_M61.md). Run `ctest --preset linux-release -R '^knetsentry_(event_ingestion_contract|telemetry_delivery_contract)$' --verbose --no-tests=error`. M6.1 accepted inventories: desktop 61/55, core-only 48/49 (normal/sanitized). No operational receiver or new privileges.

## M6.2 OCSF-aligned normalization

See [M6.2](EVENT_NORMALIZATION_M62.md). Run `ctest --preset linux-release -R '^knetsentry_(event_normalization_contract|event_ingestion_contract|telemetry_delivery_contract)$' --verbose --no-tests=error`. M6.2 accepted inventories: desktop 62/56, core-only 49/50 (normal/sanitized). Synthetic evidence only; no normalized database or operational GUI event publication.

## M6.3 event storage abstraction

See [M6.3](EVENT_STORAGE_M63.md). Run `ctest --preset linux-release -R '^knetsentry_(event_storage_contract|event_normalization_contract|event_ingestion_contract|telemetry_delivery_contract)$' --verbose --no-tests=error`. M6.3 accepted inventories: desktop 63/57, core-only 50/51 (normal/sanitized). The reference backend is volatile, synthetic-only qualification; no production persistence, raw-volume activation or GUI query authority is introduced.

### M6.4 SQLite development storage

Install the maintained Ubuntu `libsqlite3-dev` package (with shared
`libsqlite3-0`); no SQLite CLI or downloaded amalgamation is required. See
[M6.4](SQLITE_STORAGE_M64.md). Run `ctest --preset linux-release -R '^knetsentry_sqlite_storage_contract$' --verbose --no-tests=error`.
M6.4 accepted inventories: desktop 64/58, core-only 51/52 (normal/sanitized).
Clang analyzer warnings are errors in the analysis preset, including enum casts.

### M6.5 evidence integrity

Run `ctest --preset linux-release -R '^knetsentry_(evidence_integrity_contract|sqlite_storage_contract)$' --verbose --no-tests=error`. See [M6.5](EVIDENCE_INTEGRITY_M65.md). M6.5 accepted inventories: desktop 65/59, core-only 52/53 (normal/sanitized). No production telemetry is required. Legacy schema migration requires explicit approval.

### M6.6 event search

Run `ctest --preset linux-release -R '^knetsentry_(event_search_contract|evidence_integrity_contract|sqlite_storage_contract)$' --verbose --no-tests=error`. See [M6.6](EVENT_SEARCH_M66.md). Accepted inventories: desktop 66/60, core-only 53/54 (normal/sanitized). No new dependencies or real telemetry required.

### M6.7 retention and quotas

Run `ctest --preset linux-release -R '^knetsentry_storage_retention_contract$' --verbose --no-tests=error`. See [M6.7](STORAGE_RETENTION_M67.md). Accepted inventories: desktop 67/61, core-only 54/55 (normal/sanitized). Synthetic disposable stores only.

### M6.8 event explorer

See [M6.8](EVENT_EXPLORER_M68.md). Run `ctest --preset linux-release -R '^knetsentry_(event_explorer_contract|event_explorer_runtime|gui_event_explorer_runtime)$' --verbose --no-tests=error`. The installed manager needs a binary-only refresh using the existing [systemd guide](SYSTEMD_SERVICE_M27.md) before installed-runtime qualification. No event store is enabled in the installed unit. M6.8 accepted inventories: desktop 70/63, core-only 56/57 (normal/sanitized).

### M6.9 ingestion and storage recovery

See [M6.9](STORAGE_RECOVERY_M69.md). Run `ctest --preset linux-release -R '^knetsentry_(storage_recovery_contract|ingestion_recovery_contract)$' --verbose --no-tests=error`. Both tests use disposable synthetic fixtures, real SQLite and an isolated test-only receipt adapter; no host disk exhaustion, root or operational telemetry. Current inventories: desktop 72/65, core-only 58/59 (normal/sanitized). No production manager or service configuration change.

### M6.10 split storage

See [M6.10](SPLIT_STORAGE_M610.md). Run `ctest --preset linux-release -R '^knetsentry_split_storage_contract$' --verbose --no-tests=error`. Target inventories: desktop 73/66, core-only 59/60 (normal/sanitized). Explicit private mount namespace and distinct-volume fixtures are separate. No production manager binary or unit change.

### M7.1 deterministic detection

See [M7.1](DETECTION_ENGINE_M71.md). Run `ctest --preset linux-release -R '^knetsentry_detection_contract$' --verbose --no-tests=error`. Accepted M7.1 inventories: desktop 74/67, core-only 60/61 (normal/sanitized). No operational detection or GUI changes.

### M7.2 rule schema

See [M7.2](RULE_SCHEMA_M72.md). Run `ctest --preset linux-release -R '^knetsentry_(rule_schema_contract|detection_contract)$' --verbose --no-tests=error`. Accepted M7.2 inventories: desktop 75/68, core-only 61/62 (normal/sanitized). No operational or GUI changes.

### M7.3 authentication patterns

See [M7.3](AUTHENTICATION_PATTERNS_M73.md). Run `ctest --preset linux-release -R '^knetsentry_authentication_patterns_contract$' --verbose --no-tests=error`. Accepted inventories: desktop 76/69, core-only 62/63 (normal/sanitized). Offline synthetic snapshots only.

### M7.4 system integrity

See [M7.4](SYSTEM_INTEGRITY_M74.md). Run `ctest --preset linux-release -R '^knetsentry_system_integrity_contract$' --verbose --no-tests=error`. Target inventories: desktop 77/70, core-only 63/64 (normal/sanitized). Stored Audit record types only; remaining #63 scope stays open.

### M7.5 rule scheduling

See [M7.5](RULE_SCHEDULING_M75.md). Run `ctest --preset linux-release -R '^knetsentry_scheduler_contract$' --verbose --no-tests=error` as an ordinary user. Fixtures create private temporary directories and synthetic SQLite evidence; no production state initialization is required. Target inventories: desktop 78/71, core-only 64/65 (normal/sanitized). Keep #63 and #64 remaining scope open.

### M7.6 alert lifecycle

See [M7.6](ALERT_LIFECYCLE_M76.md). Run `ctest --preset linux-release -R '^knetsentry_alerts_contract$' --verbose --no-tests=error` as an ordinary user. Synthetic SQLite fixtures and private state only. Target inventories: desktop 79/72, core-only 65/66 (normal/sanitized).

### M7.7 alert interface

See [M7.7](ALERT_INTERFACE_M77.md). Run `ctest --preset linux-release -R 'knetsentry_(gui_)?alert_interface_' --verbose --no-tests=error` for actual manager and rendered desktop tests. Use only disposable fixture state. Target inventories: desktop 82/74, core-only 67/68.

### M7.8 deterministic rule and alert regressions

See [M7.8](DETECTION_RECOVERY_M78.md). Run `ctest --preset linux-release -R '^knetsentry_detection_recovery_contract$' --verbose --no-tests=error`. Target inventories: desktop 83/75, core-only 68/69. No runtime or GUI changes.

### M7.9 technique mappings

See [M7.9](TECHNIQUE_MAPPINGS_M79.md). Run `ctest --preset linux-release -R '^knetsentry_(technique_mappings|detection_recovery)_contract$' --verbose --no-tests=error`. Target inventories: desktop 84/76, core-only 69/70. Metadata only; no live intelligence synchronization.

### M8.1 SOC dashboard

See [M8.1](SOC_DASHBOARD_M81.md). Run `ctest --preset linux-release -R '^knetsentry_(dashboard_summary_contract|gui_dashboard_runtime)$' --verbose --no-tests=error`. Target inventories: desktop 86/77, core-only 70/71. Use disposable synthetic fixtures only; no new installed-manager authority or configuration.

### M8.2 interactive stored visualizations

See [M8.2](SECURITY_VISUALIZATIONS_M82.md). Run `ctest --preset linux-release -R '^knetsentry_(dashboard_summary_contract|gui_dashboard_runtime)$' --verbose --no-tests=error`, and `python3 -B scripts/verify_m82_visualizations.py`. Existing inventories remain unchanged; inspect histogram, receiver-age bars and alert severity filters using the private synthetic fixture. No additional evidence query or deployment privilege is introduced.

### M8.3 configurable workspace

See [M8.3](WORKSPACE_M83.md). Run `ctest --preset linux-release -R '^knetsentry_(workspace_preferences_contract|gui_workspace_runtime)$' --verbose --no-tests=error`. Target inventories: desktop 88/78, core-only 71/72. Verify the default 1920 × 1080 logical-pixel windowed startup size (subject to window-manager constraints). Test workspace saves with an isolated configuration root; never publish user preferences or operational evidence.

### M8.4 investigation timeline

See [M8.4](INVESTIGATION_TIMELINE_M84.md). Run `ctest --preset linux-release -R '^knetsentry_(investigation_timeline_contract|gui_investigation_runtime)$' --verbose --no-tests=error`. Target inventories: desktop 90/79, core-only 72/73. Verify explicit related-record navigation and revision-bound evidence inspection with the disposable M7.7 fixture only.

### M8.5 application animations and feedback

See [M8.5](VISUAL_FEEDBACK_M85.md). Run `ctest --preset linux-release -R
'^knetsentry_(visual_system|gui_dashboard_runtime)$' --verbose --no-tests=error`
(one command). Test motion opt-in, reduced-motion cancellation, actual request
feedback and denial with the existing disposable fixture; verify KDE's instant
animation setting prevents the new effects. Inventories remain 90/79 desktop,
72/73 core-only. No new evidence access or persistent preference is introduced.

### M8.6 advanced search and filtering

See [M8.6](SEARCH_FILTERING_M86.md). Run `ctest --preset linux-release -R
'^knetsentry_gui_(event_explorer|alert_interface)_runtime$' --verbose --no-tests=error`
(one command). Verify presets, one saved categorical view per interface, explicit
submission, cross-view clearing and exact authorization counts. Test only with
disposable synthetic fixtures. Desktop inventories remain 90/79, core-only 72/73.

### M8.7 keyboard navigation and accessibility

See [M8.7](ACCESSIBILITY_M87.md). Existing rendered visual, Events, Alerts and
Investigation tests qualify text magnification, focus targets and keyboard
record inspection. Use the maintained untracked local acceptance runner when
available; `--full` explicitly requests all customary privileged fixtures,
and optional `--gui-review` launches a disposable read-only visual fixture
after successful automated qualification. Only the human visual verdict and
hosted CI remain separate. Never run the desktop or the entire runner as root.

The M8.7 follow-up runner checks strict QML lint immediately after the Release
build and stops on lint failure rather than running the remaining lengthy
regressions or privileged fixtures. The successful full-run inventory is
unchanged.

The second M8.7 follow-up also checks installed systemd unit readiness before
any builds or administrator authentication when `--full` or `--systemd` is
requested. An unsuitable unit produces a property-specific failure and stops
qualification early; see [M2.7](SYSTEMD_SERVICE_M27.md) for the approved host
preconditions. The runner does not modify existing service state to satisfy this
check. The mandatory live verifier repeats the preflight and retains all
confinement checks. The expected full gate count increases by one.

### M8.8 notifications and alert presentation

See [M8.8](NOTIFICATIONS_M88.md). Use the maintained local-only runner with
`--full --gui-review` for all automated checks and the disposable graphical
review. Notification history and window attention must start disabled; opt
in, inspect only generic request notices and clear/disable them. Confirm the
current-page alert indicator is not a global total. Inspect unselected and
focused rows under the system's light and dark appearances. The fixture keeps
a private writable XDG configuration and adds the ordinary user configuration
to fallback lookup for theme discovery without copying private files. Never
force a theme or modify the host configuration automatically.

The M8.8 follow-up runs the existing 60-execution repeated rendered group
immediately after the Release suite, before the remaining build configurations.
A failure finalizes the report early. Notification self-test failures include
fixed stage tokens and the subprocess exit status; no captured evidence or raw
subprocess diagnostics are printed. The normal successful gate inventory is
unchanged.

### M8.9 GUI performance and interaction regressions

See [M8.9](GUI_PERFORMANCE_M89.md). The maintained `--full --gui-review` local
runner retains the previous 60 rendered repetitions, runs the new capacity
scenario three additional times on Release, and captures its aggregate metrics.
Do not run the individual benchmark manually or copy terminal output; return
`local_acceptance_results.log`. Expected full gate count: 180 with graphical
review (179 without). Only inspect actual visual smoothness, resizing, text
scaling, focus, themes and workspace presentation manually. Existing early
systemd and strict QML gates, all security checks and hosted CI remain required.

Following the initial M8.9 compiler-shadowing failure, the local runner also
finalizes an unsuccessful report immediately after a failed Analysis or
Release configuration, build or CTest prerequisite. Remaining presets and
privileged fixtures are not executed on that path. All seven configurations
and existing checks remain mandatory for successful full qualification.

### M8.10 storage preview

See [M8.10](STORAGE_GUI_M810.md). Use the maintained local-only
`run_local_acceptance.sh --full --gui-review` workflow. Expected successful
full inventory: 597 configured CTests, 81 source verifiers, 182 gates with
visual review (181 without). The new rendered storage fixture repeats three
times early, after the M8.9 performance gate. The follow-up requires the
sequential worker completion and cancellation recovery marker and reports
fixed stage/outcome codes for failures without disclosing paths. The second
follow-up fixes the index button test identifier and requires the filesystem-
identified preview or explicit refusal marker. Native tests check expanded
preview eligibility without changing the writer policy. No new host mounts
or network shares are created. Actual additional-filesystem interoperability
requires separate representative media/share qualification. Only visual
inspection of the
Settings storage browser and unsubmitted administrator-review draft is manual.
Do not modify real evidence or installed manager configuration.

### UX1 inter-milestone presentation refinement

See [UX1](UI_REFINEMENT_UX1.md). Run the maintained untracked acceptance
runner with `--full --gui-review`; no separate terminal tests are needed.
The expected full gate count remains 182, with 597 configured CTests and 81
source verifiers. Inspect the synthetic Dashboard, section shortcuts, record
inspectors, light/dark palette, compact/enlarged layouts and storage draft.
The visual fixture contains medium alerts only; no live security coverage or
high/critical alert is simulated by the application. Review actual performance
metrics against the existing M8.9 budgets, without relaxing thresholds.

### UX2 tabbed Dashboard

See [UX2](UI_REFINEMENT_UX2.md). Use the same maintained local-only runner
with `--full --gui-review`. Inspect Overview, Health, Telemetry and Workspace
tabs; refresh the synthetic summaries explicitly; compare exact chart totals,
ring composition, local filters, workspace preferences and compact layouts.
Tabs do not initiate requests. No separate automated commands are needed.

### UX3 structured analyst workspaces

See [UX3](UI_REFINEMENT_UX3.md). Run the updated untracked acceptance runner
with `KNETSENTRY_BUILD_JOBS=8 bash run_local_acceptance.sh --full --gui-review`.
Expect 183 passing gates (182 without graphical review), with all existing
requirements preserved. The runner provides a terminal bell before administrator
authentication checks; terminal sound and visual bell depend on local settings.
Only visual/keyboard inspection remains manual.

### UX4 dedicated SOC Wallboard

See [UX4](UI_REFINEMENT_UX4.md). Use the same untracked runner and command
with `--full --gui-review`. Expected successful-path inventory remains 183 gates
(182 without graphical review). Review Dashboard → Wallboard at the normal
window size, optional fullscreen, compact size and scaled text. No separate
terminal-based tests are required. Evidence refresh is manual and expiry remains
30 seconds from request; this is not a live monitoring display yet.

### UX5 shared visual and interaction polish

See [UX5](UI_REFINEMENT_UX5.md). Replace the local-only acceptance runner with
the UX5 version and run `KNETSENTRY_BUILD_JOBS=8 bash run_local_acceptance.sh --full --gui-review`.
The optional disposable fixture supports the visual review; no separate manual
commands are required for automated qualification.

### M9.1 authenticated asset inventory

Use the M9.1 local-only runner and `KNETSENTRY_BUILD_JOBS=8 bash run_local_acceptance.sh --full --gui-review`.
The registry implementation is linked into the installed development manager.
If the freshly built binary differs, explicitly refresh the inactive development
manager using the documented installation procedure (see [M2.7](SYSTEMD_SERVICE_M27.md)),
or opt in to the runner's `--refresh-installed-manager` switch. The latter only
refreshes the existing development binary after qualification of the build and
read-only safety checks; it does not install units, enable services or change state.
See [M9.1](ASSET_INVENTORY_M91.md).

### M9.2 asset identification and correlation

Use the M9.2 local-only runner: `KNETSENTRY_BUILD_JOBS=8 bash run_local_acceptance.sh --full --gui-review`.
Expect 95 CTests in each non-sanitized desktop lane, 82 CTests in the desktop
sanitizer lane, 74 core-only and 75 sanitized core-only.
Require 611 configured CTests, 83 structural verifiers and 189 successful gates
with visual review (188 without). The native inventory library remains detached
from production applications; no installed manager refresh is expected. If a
comparison fails, investigate rather than bypass it. See [M9.2](ASSET_CORRELATION_M92.md).

### M9.3 endpoint connection telemetry

Use the M9.3 local-only runner: `KNETSENTRY_BUILD_JOBS=8 bash run_local_acceptance.sh --full --gui-review`.
Expect 96 CTests in each non-sanitized desktop lane, 83 in the desktop
sanitizer lane, 75 core-only and 76 sanitized core-only (618 total).
Require 84 structural verifiers and 192 successful gates with graphical review
(191 without). The new native test uses only local IPv4/IPv6 loopback sockets.
See [M9.3](CONNECTION_TELEMETRY_M93.md); no operational collection is enabled.

### M9.4 authorized network-device syslog ingestion

Use the M9.4 local-only runner: `KNETSENTRY_BUILD_JOBS=8 bash run_local_acceptance.sh --full --gui-review`.
Require 625 configured CTests, 85 structural verifiers and 195 successful gates
with graphical review (194 without). The new test uses only ephemeral loopback
UDP sockets; no real router, port 514, firewall change or manager installation
is needed. See [M9.4](SYSLOG_INGESTION_M94.md). No production listener is enabled.

### M9.5 passive network telemetry integration

Use the M9.5 local-only runner: `KNETSENTRY_BUILD_JOBS=8 bash run_local_acceptance.sh --full --gui-review`.
Require 632 configured CTests, 86 structural verifiers and 198 successful gates
with graphical review (197 without). The native test uses a synthetic broker
and no capture or network privileges. See [M9.5](PASSIVE_SENSOR_M95.md).

### M9.6 asset relationship and network visualizations

Use the updated M9.6 local-only runner: `KNETSENTRY_BUILD_JOBS=8 bash run_local_acceptance.sh --full --gui-review`.
Inspect Assets → Relationships in the disposable visual fixture. Registry
identities are not monitored assets; enable the isolated demonstration explicitly.
Check all three relationship types, keyboard navigation, compact layout, themes,
scaling, and reset after leaving Assets. See [M9.6](NETWORK_RELATIONSHIPS_M96.md).

### M9.7 suspicious network activity detections

Use the M9.7 local-only runner: `KNETSENTRY_BUILD_JOBS=8 bash run_local_acceptance.sh --full --gui-review`.
Require 643 configured CTests, 88 structural verifiers and 203 successful gates
with graphical review (202 without). The new native rule fixtures use synthetic
metadata only; no live network traffic, capture privilege or GUI change is
required. Existing optional graphical fixture remains available. See [M9.7](NETWORK_ACTIVITY_M97.md).

### M9.8 network telemetry and asset-correlation tests

Run the updated local-only runner with `KNETSENTRY_BUILD_JOBS=8 bash run_local_acceptance.sh --full`.
Target 650 configured CTests, 89 structural verifiers and 205 successful gates
(206 with optional graphical review). All prior repetitions remain mandatory.
No new manual GUI inspection is required. See [M9.8](NETWORK_INTELLIGENCE_TESTS_M98.md).

### LIVE1 local LAN observation (accepted)

Install the updated local-only runner and use `KNETSENTRY_BUILD_JOBS=8 bash run_local_acceptance.sh --full`.
The configured inventory is 661 CTests; 90 structural verifiers and 210 full
local gates (211 including optional synthetic graphical review) are expected.
The real local graphical review is separate: launch the ordinary desktop binary
without arguments, select only the authorized private IPv4 LAN, approve the
session, inspect actual observations and close the desktop. Do not publish real
addresses or local network data. See [LIVE1](LIVE_LAN_INTEGRATION_LIVE1.md).

### LIVE2 passive acquisition (accepted)

Require 668 configured CTests, 91 structural verifiers and 214 full local
gates (215 with optional synthetic GUI review). The full runner exercises a
disposable two-namespace packet fixture; no persistent privilege is installed.
See [LIVE2](LIVE_PACKET_ACQUISITION_LIVE2.md) before provisioning the optional
helper. Continue to launch the desktop without root.

### LIVE3 local aggregate evidence (accepted)

Expect 675 configured CTests, 92 structural verifiers and 217 full local
gates (218 with optional synthetic GUI review). Repeat the native evidence
contract five times each in Release and sanitizer lanes. Both existing isolated
LIVE1/LIVE2 fixtures add actual aggregate persistence and reopen tests.
See [LIVE3](LIVE_EVIDENCE_ADMISSION_LIVE3.md) for separately consented storage
and manual verification.

### LIVE4 local deterministic review (accepted)

Expect 682 configured CTests, 93 structural verifiers and 220 full local gates
(221 with optional synthetic GUI review). Repeat the native detection contract
five times each in Release and sanitizer lanes. The isolated LIVE1/LIVE2
fixtures also evaluate actual newly admitted evidence. See
[LIVE4](LIVE_DETECTION_LIVE4.md) for rule semantics and manual verification.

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
No ordinary GUI or installed service indexing activation; use disposable fixture
stores. The manager executable changes, so run `--full --refresh-installed-manager`
for the existing explicitly authorized development installation refresh.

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

### UX14 personal storage selection

See [UX14](UI_REFINEMENT_UX14.md) for the current ordinary desktop storage
workflow. Historical preview/draft instructions above are superseded. Select
two disposable writable directories in Settings; no privileged approval is
required. Verify automatic saving, stable icons, clearing, automatic owned
manager reconfiguration and reopening after application restart. Use the
maintained private runner with `--full --refresh-installed-manager` (257
expected gates, 116 structural verifiers, 682 configured CTests, maximum five
executions per named test/preset).

### Current UX19 local-drive closeout acceptance

Network evidence storage is deferred; historical network qualification instructions are not active requirements. On the dedicated development host with the existing inactive development systemd installation, run the maintained private runner as an ordinary user:

```bash
bash run_local_acceptance.sh --full --refresh-installed-manager
```

The explicit option authorizes the guarded installed-manager binary refresh, if needed, after preceding required checks succeed. It does not authorize unit/launcher replacement or bypass preflight, final byte equality or live confinement. Without the option, the runner refuses a mismatch immediately after the fresh Release build. Review any unsafe installation or active service condition rather than forcing the check to pass. See [UX19](UI_REFINEMENT_UX19.md) and the [systemd guide](SYSTEMD_SERVICE_M27.md).
