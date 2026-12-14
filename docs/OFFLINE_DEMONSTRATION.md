<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Offline synthetic-PCAP demonstration

This exercise is a **test-only, file-based investigation**, not an attack, scan, capture replay, or live device simulation. The first two captures preserve the original four-rule checkpoint; a third capture exercises expanded detection and correlation. It covers the packet index and supporting evidence navigation, contextual Enterprise ATT&CK research, and an independent real CVE lookup. It does not establish detection of exploitation, device CVE applicability, live IDS coverage, or complete ATT&CK technique coverage.

## 1. Prepare a fresh portable laboratory (Linux)

Close the normal portable application and any database browser connected to its intelligence databases. Run from the repository root as your ordinary user. Do not use sudo, setcap, packet replay utilities, or discovery/capture controls for this exercise. You can disconnect the network entirely. No extra packages are needed beyond the usual build dependencies. The helper creates a fresh private directory under your home, with its own executable and data; no existing lab is reused or overwritten.

```bash
cmake --preset release && cmake --build --preset release --parallel 4
lab=$(bash scripts/prepare_offline_demo.sh "$HOME/KnetSentry-portable-dev/KnetSentry-data")
printf 'Laboratory: %s\n' "$lab"
```

If the build or preparation command fails, stop rather than continue with an empty or invalid path. The helper requires a successful Release build with tests enabled and regular readable local `cve.sqlite` and `attack.sqlite` files. It refuses existing SQLite journal/WAL/SHM sidecars; keep the original application and database tools closed throughout copying. It uses the actual read-only CVE accessor and normal importer to extract **only CVE-2024-3094** into a new small catalog. It makes an independent copy of the ATT&CK database (about 105 MiB on the previously qualified installation, using a copy-on-write clone where supported). No production settings, raw captures, packet history, inventory, or full CVE catalog are copied. No database link is created; the original databases are not changed. If the helper fails it leaves its new private directory for inspection; it does not delete anything from the original installation.

The resulting layout (the application creates raw/indexed UUID folders at first launch):

```
KnetSentry-offline-demo.<random>/
  knetsentry                     # ordinary executable, no provisioned capture capability
  fixtures/                      # staged files, not indexed automatically
    capture-00000000-0000-4000-8000-000000000001.pcap
    capture-00000000-0000-4000-8000-000000000002.pcap
    capture-00000000-0000-4000-8000-000000000003.pcap
  KnetSentry-data/
    cve.sqlite                   # one real, unrelated research record
    attack.sqlite                # independent copy of installed catalog
```

Launch `"$lab/knetsentry"`. In Settings verify the running executable, settings file, and raw/indexed defaults all point inside this new lab. Keep raw and indexed retention at zero (the fixtures are dated 2026-01-01 UTC), raw recording disabled, and sufficient free space for the default 128 MiB reserve. In Traffic disable **Automatically index completed recordings**. If a startup indexing pass ran, wait until it finishes; the staged captures are still outside the configured raw directory. Go to Settings → raw storage → **Open data folder**, and note its actual path. Close the app or leave it running with automatic indexing disabled. Do not add external directories. In each new terminal, first `cd` into the exact isolated laboratory folder shown by the helper (use Dolphin’s Open Terminal Here if convenient). The following subshell sets `lab` explicitly from that directory; it refuses missing files, non-lab paths and missing or ambiguous raw directories. No persistent shell variable from an earlier terminal is required.

```bash
(
  set -eu
  lab=$(pwd -P)
  [[ "$lab" == "$HOME"/KnetSentry-offline-demo.* && -f "$lab/knetsentry" ]]
  raw=("$lab"/KnetSentry-data/raw/KnetSentry-*-raw)
  [[ ${#raw[@]} -eq 1 && -d "${raw[0]}" && ! -L "${raw[0]}" ]]
  cp -- "$lab/fixtures/capture-00000000-0000-4000-8000-000000000001.pcap" "${raw[0]}/"
)
```

Alternatively use Dolphin to copy only the file ending `0001.pcap` into the lab's raw data folder, never into the normal application's raw folder. If you closed the lab app, reopen it.

## 2. Negative control (baseline)

In Traffic click **Index saved captures** and wait for completion. Expected: one imported file, 34 indexed rows, one skipped record, no failures. The unsupported non-IPv4 record is intentionally skipped. Select the lab indexed location. Clear address, port and protocol filters and click **Search / newest**: 34 records. In Alerts enter `10.77.0.1/24` as the editable monitor scope, select the lab indexed location, and click **Analyze saved traffic**. Expected: **0 findings, 33 scoped / 34 examined**. The control includes two near-threshold groups (11 ports and 7 peers), excluded monitor traffic, ordinary UDP/ICMP and one unrelated-subnet TCP observation; the last is indexed but not analyzed under this scope. The control is not intended to prove all possible benign traffic is harmless.

## 3. Positive control (original four rules)

Copy the second staged capture into the same lab raw folder (not the original installation):

```bash
(
  set -eu
  lab=$(pwd -P)
  [[ "$lab" == "$HOME"/KnetSentry-offline-demo.* && -f "$lab/knetsentry" ]]
  raw=("$lab"/KnetSentry-data/raw/KnetSentry-*-raw)
  [[ ${#raw[@]} -eq 1 && -d "${raw[0]}" && ! -L "${raw[0]}" ]]
  cp -- "$lab/fixtures/capture-00000000-0000-4000-8000-000000000002.pcap" "${raw[0]}/"
)
```

In Traffic click **Index saved captures** again. Expected: one additional imported file / 26 rows, one already indexed, zero new skipped records, no failures. Clear filters and search: 60 records total. Running indexing again should report two already indexed, zero new rows. Then return to Alerts, ensure the scope is still `10.77.0.1/24`, and analyze again. Expected: **4 findings (3 Review, 1 Info), 59 scoped / 60 examined**, no partial warning. The timestamp window is relative to the latest retained capture timestamp, not current wall-clock time.

| Level | Rule | Source | Destination | Port | Count | ATT&CK context |
| --- | --- | --- | --- | --- | ---: | --- |
| Review | Many TCP destination ports | 10.77.0.20 | 10.77.0.50 | Multiple | 12 distinct ports | Possible T1046 |
| Review | Many LAN destinations on one TCP port | 10.77.0.21 | Multiple LAN peers | 8443 | 8 distinct destinations | Possible T1046 |
| Info | Legacy service-port traffic | 10.77.0.22 | 10.77.0.30 | 23 | 2 packets | None |
| Review | SMB-port traffic across subnet boundary | 10.77.0.23 | 192.0.2.10 | 445 | 1 packet | None |

Rows may be ordered differently from the table. The positive file includes duplicate observations; they do not increase distinct-port/peer counts. TCP headers represent synthetic observations, not confirmed successful connections or actual scanning. The outside address is a documentation address and no data is transmitted. The private subnet is fictional for this exercise; do not approve it in Network or send packets to it.

## 4. Investigate each finding

Select each finding, read its explanation and choose **Inspect example in Traffic**. The selected row must belong to the positive capture, with the expected source and the corresponding destination/port (for the first two: 10.77.0.50:22011 and 10.77.0.67:8443). The legacy and SMB examples are 10.77.0.30:23 and 192.0.2.10:445. The row's packet ID is shard-local and may depend on import order; do not expect a particular ID. Return to Alerts and reanalyze if needed.

For both fan-out findings, **Research possible ATT&CK technique** should be enabled. It opens Enterprise ATT&CK and searches T1046. Select the actual T1046 row (Network Service Discovery); other descriptions may mention that ID and also match. Inspect source information and related objects. No confirmed technique detection is claimed. For legacy-port and cross-subnet SMB findings, the research button must remain disabled, and no technique mapping is supported.

In Intelligence → CVE, independently search `CVE-2024-3094`, select the row, and inspect its description and source record. The lab has exactly one real record copied from the user's own installed catalog; no download is needed. This CVE is unrelated to the synthetic packet observations and must not appear as an automatically applicable device vulnerability. Do not infer exploitation or a vulnerable product from port numbers.

## 5. Negative and persistence checks

- Traffic filters: address `10.77.0.20` with TCP gives 14 rows (12 distinct ports plus two duplicate observations); clear address and protocol then filter port 23 for two rows; clear port and select UDP for two rows.
- Alerts with unrelated scope `10.78.0.1/24`: zero scoped rows and zero findings. Restore `10.77.0.1/24` and reanalyze to restore the four findings. Invalid scope should refuse analysis.
- Exit/reopen the **lab** app; saved Traffic remains 60 rows, both intelligence catalogs remain accessible, and manual analysis with the explicit lab scope still returns four findings. No live monitoring starts automatically. The Network tab need not contain synthetic devices: offline indexing does not replay traffic into the live map.
- Optional integrity check after closing the lab, using the already-installed SQLite CLI. First change into the exact lab directory, then set `lab=$(pwd -P)` as above:

```bash
find "$lab/KnetSentry-data" -type f -name '*.sqlite' \
    -exec sqlite3 -readonly '{}' 'PRAGMA integrity_check;' \;
find "$lab/KnetSentry-data/indexed" -type f -name 'traffic.sqlite' \
    -exec sqlite3 -readonly -header -column '{}' \
    'SELECT segment,indexed,skipped FROM capture_segments ORDER BY segment; SELECT COUNT(*) AS packets FROM packets;' \;
```

Expected `ok` for each database; segment counts 34/1 and 26/0, total 60. The native regression also tests pruning all these old packet rows and refusing reimport after retention; do not enable deletion on the original application. Keep the lab for Phase 6 below. After all phases, close it and retain its reports/screenshots if desired, or remove **only the new lab directory** through your file manager. Leave your normal portable folder untouched.

## 6. Expanded behavioral and correlation control

After completing the original two-file checks (including the original 60-row integrity check), reopen the lab, keep automatic indexing and retention disabled, and copy the third capture from inside the lab folder:

```bash
(
  set -eu
  lab=$(pwd -P)
  [[ "$lab" == "$HOME"/KnetSentry-offline-demo.* && -f "$lab/knetsentry" ]]
  raw=("$lab"/KnetSentry-data/raw/KnetSentry-*-raw)
  [[ ${#raw[@]} -eq 1 && -d "${raw[0]}" && ! -L "${raw[0]}" ]]
  cp -- "$lab/fixtures/capture-00000000-0000-4000-8000-000000000003.pcap" "${raw[0]}/"
)
```

Click Index saved captures; expected one additional file / 36 rows, zero skipped, two already indexed, and 96 total rows. Analyze `10.77.0.1/24`: **9 findings (8 Review, 1 Info), 95 scoped / 96 examined**, including one correlation. The original four findings remain. The additional five:

| Finding | Source | Destination | Count |
| --- | --- | --- | ---: |
| Many TCP destination ports | 10.77.0.40 | 10.77.0.50 | 12 distinct ports |
| Many LAN destinations on one TCP port | 10.77.0.40 | Multiple LAN peers | 8 distinct peers |
| Correlated service-discovery patterns | 10.77.0.40 | Multiple LAN peers | 2 rule types |
| Many outside-subnet TCP destinations | 10.77.0.41 | Multiple outside peers | 12 distinct peers |
| Recurring outside-subnet TCP observations | 10.77.0.41 | 192.0.2.10:443 | 5 distinct UTC minutes |

Select the correlation; inspect both example buttons. The first selects the peer-diversity example (10.77.0.67:8443), the second selects the port-diversity example (10.77.0.50:23011). Return to Alerts and select the correlation again between actions. The details explain the two counts; T1046 is possible context only. No ATT&CK mapping for outside-subnet diversity or recurrence. Recurrence is not proof of periodic beaconing. Reindexing all three files adds zero rows. With the unrelated scope the result is zero findings; restore the lab scope to reproduce nine. The extra file is deterministic, with no payload or network transmission. The original two files remain unchanged.

## Automated coverage and reproducibility

`ctest --preset release --no-tests=error -R '^offline_demo$' --verbose` runs the deterministic native regression. It invokes production PCAP import, SQLite search, defensive analysis, supporting packet lookup, ATT&CK mapping/search, independent CVE import/search and retention. Test-only STIX/CVE records exist only in its disposable test directory; the export option generates only the PCAPs (plus an optional explicitly supplied real CVE source record). All three captures are classic little-endian Ethernet PCAP, UTC 2026-01-01 00:00, 00:01 and 00:02–00:06, with 60-byte frames, no application payload and one intentionally unsupported non-IPv4 Ethernet record. The original two total 4,684 bytes; the third contains 36 records. Neither the test nor preparation helper opens network sockets or performs a scan or replay. The existing GUI test covers the actual writer, indexing, navigation and offline intelligence. The original rendered demonstration was qualified on PR #305; expanded GUI qualification remains pending.

For independently generating only the three PCAP files into a **new** directory:

```bash
./build/reboot-release/ks_offline_demo_test --write-fixtures ./offline-demo-fixtures
```

The generated PCAPs are ignored by Git; the reproducible generator is the public test source. Do not commit private capture files, source catalog files, or normal application settings. This exercise is not physical Pi performance qualification, a test of full NVD synchronization, or proof of comprehensive vulnerability/ATT&CK detection coverage.

## Separate expanded transport-rule demonstration (no network traffic)

The new `--write-rule-fixture` mode of `ks_offline_demo_test` exports just one synthetic 37-record PCAP, separate from the original three-stage demo. It uses 10.77.0.0/24 and TEST-NET-1 addresses, UTC 2026-01-01 00:08:00–00:08:36, and no actual application payload. No sockets, replay or live scans.

From the Release build, create a new ordinary-user portable lab without copying intelligence catalogs or production settings:

```bash
lab=$(mktemp -d "$HOME/KnetSentry-rules-demo.XXXXXXXX")
install -m 0700 build/reboot-release/knetsentry "$lab/knetsentry"
build/reboot-release/ks_offline_demo_test --write-rule-fixture "$lab/fixtures"
printf '%s\n' "$lab"
"$lab/knetsentry"
```

Do not start Network capture or discovery. In Settings verify all paths are inside this new lab, set raw/indexed retention to zero, disable raw recording and disable automatic completed recording indexing in Traffic. Use Settings → raw storage → Open data folder to locate the actual installation-specific raw directory. Copy only the fixture ending `0004.pcap` from the lab `fixtures/` directory into the lab raw directory. Click Traffic → Index saved captures and wait. Expect 37 indexed, zero skipped. Select the lab location in Alerts, use `10.77.0.1/24` with empty IPv6/additional scopes, and Analyze saved traffic. Expect five Review findings, 37 scoped / 37 examined, no correlation or partial warning. Inspect each supporting row; UDP rows must show UDP and the inbound administration row TCP port 3389. Never copy the fixture into your production data directory or replay it.

| Rule | Source | Destination | Port | Count |
| --- | --- | --- | --- | ---: |
| UDP port diversity | 10.77.0.20 | 10.77.0.50 | Multiple | 12 |
| UDP LAN peer diversity | 10.77.0.21 | Multiple LAN peers | 5355 | 8 |
| UDP outside-subnet diversity | 10.77.0.22 | Multiple outside peers | Multiple | 12 |
| UDP DNS-port diversity | 10.77.0.23 | Multiple outside peers | 53 | 4 |
| Inbound administration port | 192.0.2.10 | 10.77.0.30 | 3389 | 1 |

The independent consented DNS pattern-review GUI uses session-local parsed observations, not this PCAP. Its positive/negative synthetic tests are in `traffic_core` and `map_refresh`; do not generate large numbers of failed DNS requests merely for a rendered GUI test. In an ordinary approved session, inspect the new review button and its sample and evidence limits, then disable consent and confirm the button becomes unavailable. No matching pattern is a valid result.

## Continuous detection qualification

The existing `traffic_core` portable regression exercises synthetic transport threshold crossings, duplicate suppression, fixed-window separation, distinct constituent examples (including simultaneous crossings), IPv6/VLAN isolation, consented DNS response rules, lifecycle and bounded alert accounting. `map_refresh` exercises the new live alert viewer with injected in-memory observations, supporting examples and session reset; it does not start capture. The existing 37-record saved-rule fixture is unchanged and does not feed the live engine.

The existing privileged `scripts/qualify_inline_bridge.sh` now adds one separate synthetic continuous-detection scenario within the same disposable gateway/client/appliance namespaces. It expects four review alerts: UDP port diversity, UDP LAN peer diversity, their correlation and a consented reported DNS base-RCODE 3 pattern. Recording and live indexing are disabled; unapproved VLAN traffic must not produce alerts. It checks two distinct constituent examples, final accepted-packet accounting and DNS consent clearing. No packets are sent to production interfaces or public addresses, and no external resolver is used. Run the ordinary private `--full-inline` acceptance once; no repeated CTests or real LAN scanning are required. Physical deployment remains a separate checkpoint.

## Persistent alert history: isolated file-only demonstration

After qualifying the Release build, close the normal installation. From the repository:

```bash
lab=$(mktemp -d "$HOME/KnetSentry-history-demo.XXXXXXXX")
install -m 0700 build/reboot-release/knetsentry "$lab/knetsentry"
build/reboot-release/ks_storage_db_test --write-history-fixture "$lab/fixtures"
mkdir -m 0700 "$lab/KnetSentry-data"
install -m 0600 "$lab/fixtures/alert_history.sqlite" "$lab/KnetSentry-data/alert_history.sqlite"
"$lab/knetsentry"
```

The fixture uses three actual synthetic detector emissions (UDP port diversity, UDP peer diversity, correlation), a synthetic session UUID, fictional private endpoints and no sockets. It creates a new fixture directory only; do not copy it into a real installation. No sudo/capture capability needed. Open Alerts → history; expect three Alert only rows, newest correlation with constituent IDs 1 and 2 and distinct accepted ordinals. Open, investigate, resolve, reopen and resolve that incident. Verify active deletion protection and five transitions; close/relaunch the lab and verify state persists and retention is unchecked. Delete one resolved or alert-only row with confirmation; verify the remaining rows survive. Optionally use the prune control in the lab only. A read-only `PRAGMA integrity_check; PRAGMA foreign_key_check;` against the lab database should return `ok` and no foreign-key rows. The existing `storage_db`, `traffic_core`, `map_refresh`, `storage_pool` and privileged worker fixture extend deterministic coverage without new named CTests.

## File-only vulnerability context qualification

In a disposable ordinary-user portable laboratory (not the normal installation), run `ks_storage_db_test --write-correlation-fixture NEW_DIRECTORY` and `ks_applicability_test --write-correlation-catalog NEW_DIRECTORY`. These generate three synthetic history alerts, prior/later historical SSH claims and two synthetic CVE records; no sockets, replay, scan or egress. Place the generated alert_history.sqlite and cve.sqlite inside the laboratory KnetSentry-data root. Launch the laboratory once to establish its isolated indexed storage, close it and copy the generated software.sqlite to the installation-specific indexed data folder. Retention must be zero for this deterministic historical fixture. Select the newest correlated UDP history row and open local vulnerability context: exactly one prior OpenSSH 9.2p1 address candidate, not the later 9.3p1 claim. Product-only research returns synthetic CVE-2025-99001 and CVE-2025-99002; historical version comparison returns only synthetic CVE-2025-99001 as an upstream lead. No verified installed version, service association or exploitation is established. Select source criteria/remediation; verify incident state is unchanged. Do not copy these synthetic stores into a real installation.


## RECLAIM-02 normalized evidence qualification

Reuse the existing 37-record offline rule fixture and separate three-alert history fixture. Select a saved packet and preview its normalized event; expect class 4001, unknown status/severity, exact capture microseconds, original index/PCAP reference. Select a saved finding; expect class 2004 and preview only. In the isolated history lab select a transport alert; expect class 2004, activity 1, derived session time and explicit source locator. Open an incident, then preview a retained transition (base extension, sequence and operator clock). Approve export of one eligible synthetic summary into an empty private directory and verify valid JSON with `python3 -m json.tool`. No capture, scans or synthetic fixture copying into production data. For live/flow/protocol previews use ordinary authorized traffic; no matching DNS or transport alert required. See [normalization contract](EVENT_NORMALIZATION.md).

## RECLAIM-04 fixture

`ks_storage_db_test --write-asset-fixture <empty-directory>` creates `asset_history.sqlite` with ten synthetic observations dated relative to the current UTC clock. Use only an isolated ordinary-user portable lab, with no capture or discovery approvals. Select lease-a or lease-b and query selected event time to observe the earlier single claim and overlapping conflict. Select the tagged IPv6 rows to inspect distinct VLAN relationships without MACs. Clear history with collection off, only in the disposable lab. No packets are emitted by fixture generation.
