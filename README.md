<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# KnetSentry

KnetSentry is a local-first desktop network discovery and defensive monitoring project for home and small-business LANs. The portable desktop focuses on a real device map, without a required daemon or installed endpoint agents.

## Build and run

Dependencies: CMake 3.25+, a C++23 compiler (GCC 12+ for the currently used language subset), Ninja and Qt 6.4+ Core, Network and Widgets, SQLite 3 development files, and libpcap development files for the default desktop build. On Debian 12, Raspberry Pi OS Bookworm (64-bit), or Ubuntu:

```bash
sudo apt install g++ cmake ninja-build qt6-base-dev qt6-qpa-plugins libpcap-dev libsqlite3-dev
cmake --preset release
cmake --build --preset release --parallel 2
ctest --preset release
./build/reboot-release/knetsentry
```

The desktop itself runs as an ordinary user. Select your actual private IPv4 LAN, click **Discover LAN**, and approve only a network you are authorized to assess. The map fills as TCP responses and, on Linux, completed local ARP cache entries are observed. Select nodes or list entries for details; drag nodes, pan the background, scroll with the mouse wheel, zoom with Ctrl+mouse wheel and use Fit map. Right-click blank map space and choose **Reset map layout and view** to restore the selected layout and default camera. **IP order** is the default six-column layout; **Gateway first** places the configured gateway above the remaining numerically ordered devices. After the first completed sweep, **Refresh LAN** retains the map. New addresses have yellow outlines; grey outlines indicate addresses not confirmed on a completed sweep, not proven offline. Stop revokes the in-memory approval; selecting another interface or exiting also stops discovery.

## Current scope

The desktop enumerates live interfaces, runs bounded asynchronous TCP checks on eleven common ports, and shows IPv4 addresses, hostname and MAC hints, observed port states and conventional port names. Optional hostname resolution uses the system resolver (which may send reverse queries outside the LAN), then direct and link-local multicast mDNS PTR and direct NetBIOS node-status queries for unnamed observed devices. Uncheck **Resolve hostnames** before approval to disable all of these. Remote MAC hints currently come from Linux ARP cache snapshots; other platforms still need native remote-neighbor integration. Cached entries may be stale. A response is not authenticated device identity. Unanswered hosts are unknown. Cards show role icons, hostname, MAC registrant or MAC address, observation status and open-port count. Linux reads the selected interface’s on-link default IPv4 gateway at the beginning of each approved sweep; a route-only card is not proof of reachability. Windows and macOS currently leave the gateway unknown. Other roles are explicitly labeled hostname/open-port hints; conflicting or insufficient hints remain unknown. The map does not invent traffic links or verified device types. The latest inventory is saved to the configured SQLite pool and restored as historical data, not live reachability.

For offline manufacturer hints on Debian, Ubuntu or Raspberry Pi OS, optionally install `ieee-data` (`sudo apt install ieee-data`). The app automatically reads `/usr/share/ieee-data/oui.txt` when present. Alternatively choose **Load manufacturer list…** in the upper Network controls below the interface action buttons and immediately left of DHCP, and select a local IEEE MA-L `oui.txt` file. No vendor API is used, and no registry is bundled. The MAC registrant is a hint, not necessarily the device manufacturer; locally administered/randomized or unrecognized prefixes remain unknown. IPv6 discovery is still planned. Local CVE, CPE and MITRE ATT&CK intelligence are available in the Intelligence page. Initial defensive findings are available from saved IPv4 packet metadata.

Right-click a visual device card to access **Edit device alias…**, **Inspect services and CVEs…**, or **Show saved traffic**. Choose **Edit device alias…** to assign a persistent label when a valid scoped MAC association is available. Labels are local operator annotations, scoped to the interface MAC and IPv4 network/prefix plus the device MAC, and never replace automatic hostname evidence or role inference. **Inspect services and CVEs…** also offers separately approved link-local DNS-SD advertisement lookup for ten common service types, displaying only replies from the selected IPv4 address and bounded follow-up SRV/TXT endpoint and metadata claims for up to 16 discovered instances. Advertisements are claims, not verified services; advertised endpoints are never contacted automatically. The default IP-order map uses six columns. Additional greeting and HTTP Server parsing improves attribution without authentication or port-only software claims. See [device attribution](docs/USER_GUIDE.md#broader-device-and-software-attribution).

## Passive traffic capture

Choose the same private IPv4 LAN and click **Start traffic capture**, then approve the separate capture dialog. Capture does not start at launch. The Network page keeps its initial idle notice below the capture controls; detailed active/stopped/error reports wrap across the full width immediately above discovery progress, with the original report available on hover. You can discover devices with capture stopped or unavailable. Optional promiscuous mode is off by default; it does not overcome switched-network visibility limitations. Capture supports Ethernet-style IPv4 metadata, not IPv6, explicit VLAN attribution, monitor-mode Wi-Fi, or arbitrary link types. Observed local address pairs form temporary map links, including discovery-generated packets. Outside-subnet IP traffic contributes to in/out totals but does not create external cards. No data is sent by the capture engine. Optional raw PCAP recording is off by default. See [capture setup and limitations](docs/USER_GUIDE.md#passive-traffic-capture).

For a discovery-only desktop build use `cmake --preset release -DKNETSENTRY_CAPTURE=OFF` (and explicitly turn it back ON for capture). The core-only build has no Qt or pcap dependency. Capture requires OS-provisioned access: do not run the GUI as root or grant capabilities to a mutable build-tree executable. Linux development setup stages a reviewed executable in a private portable folder under the user’s home directory, not /opt or /usr/local. The direct-process privilege tradeoff and cleanup are documented in the user guide. macOS and Windows capture need native desktop qualification; Windows requires an appropriate independently installed Npcap runtime/SDK, with no bundled driver or library.


### Dedicated capture input (continuous monitoring foundation)

On Linux, select the authorized management LAN in Network. **Start traffic capture** offers a separate input choice when another active Ethernet interface has no IPv4 or non-link-local IPv6 address. Choose the ordinary LAN interface or a dedicated, externally provisioned LAN-side TAP/mirror receiver, then explicitly approve capture. Dedicated input requires promiscuous capture and ingress-only libpcap support; the original inbound and outbound directions both arrive as received frames at that input. The app does not configure the mirror, change routes, DNS, NIC addresses, or forward packets. It stops on either approved interface changing or disappearing; no silent fallback or automatic reapproval. Capture reports the actual selected input and that coverage is unverified. Only untagged Ethernet IPv4 matching the selected private subnet is accepted. See [the deployment and qualification guide](docs/USER_GUIDE.md#dedicated-tap-or-mirror-input).

Nonempty raw recordings now finalize at approximately one-minute intervals as well as the existing size-based rotation; automatic indexing can process them while capture continues. With recording and automatic indexing enabled, index completion refreshes the existing selected-shard Alerts analysis even on other tabs during capture. This is bounded retrospective metadata analysis, not a lossless real-time IDS. No new capture authorization at startup. Dedicated capture on other platforms, IPv6/VLAN coverage, multi-subnet monitoring, persistent source provenance and physical throughput remain future qualification/work.

## Storage and pages

The desktop has six top tabs: Dashboard (actual status and totals), Network (the existing live map), Traffic (saved packet metadata), Alerts (defensive findings), Intelligence (CVE, CPE and ATT&CK catalogs), and Settings. Its initial window targets a 1920 × 1080 client area at the baseline application scale, reduced to fit smaller desktop work areas. Accessibility scaling compensates the startup window dimensions so interface contents grow without changing the default window size on the same display. Settings has independent numbered raw and indexed storage icons, native folder selection, preferred primary and ordered fallbacks, free-space/status inspection and optional retention. Use ordinary writable mounted directories; no storage-specific elevated access or daemon is needed. Defaults and settings are portable: `KnetSentry-data/settings.ini`, `KnetSentry-data/raw/` and `KnetSentry-data/indexed/` alongside the executable (alongside the `.app` bundle on macOS). A writable installation is required; no home or temporary fallback. Settings → Accessibility offers System Default, Light and Dark themes. Raw recording must be explicitly enabled before approving capture (stop and restart any existing session). A usable location receives a real PCAP header immediately; the writer shows the actual path and flushed packet count, including zero-packet sessions: standard PCAP files rotate at about 8 MiB or at approximately one-minute nonempty finalization intervals during capture, with 96-byte snapshots by default or optional full captured frames up to 65,535 bytes. Payloads can be sensitive. SQLite keeps latest inventory/last capture summary snapshots in `inventory.sqlite`. The Traffic tab processes completed PCAPs into relational metadata rows in `traffic.sqlite` on the configured indexed pool; search by address, protocol or port and inspect the `packet_details` SQL view. No application payload is indexed. See [storage setup, limits and recovery](docs/USER_GUIDE.md#storage-and-retention).

## Defensive findings

Open **Alerts** to analyze one configured indexed location. The selected monitor IPv4 address/prefix is prefilled from Network, and can be edited for offline review. Six explainable observation rules flag TCP destination-port or LAN peer diversity, common legacy service ports, TCP port 445 crossing the selected subnet, outside-subnet destination diversity and repeated outside-subnet observations. A seventh finding correlates qualified LAN diversity patterns from the same source. Select a finding to inspect its explanation and an actual supporting indexed packet in Traffic. Dashboard and Alerts refresh analysis after index passes while visible; while capture is active, completed index passes also trigger analysis on other tabs. Findings are read-only, derived from the latest 15 minutes of retained capture time (up to 20,000 rows); they are review hints, not confirmed attacks, live IDS events, or verified service identities. See [defensive findings](docs/USER_GUIDE.md#defensive-findings).

## CVE intelligence

Open **Intelligence** to search a portable `KnetSentry-data/cve.sqlite` catalog offline, import saved NVD CVE API 2.0 JSON pages, explicitly fetch an individual public CVE or keyword page, or request a full catalog download. Full downloads use bounded pages, delayed retries for temporary failures, and can be stopped; **Sync now…** retrieves only new/modified records from a durable per-catalog checkpoint; optional auto-sync in days is off until explicitly approved. No LAN data is automatically submitted to NVD. CVEs, CVSS and CPE statements are research data, not confirmed device vulnerabilities. Right-click a discovered device card in Network and choose **Inspect services and CVEs…** for separately approved targeted TCP inspection and offline, bounded product/version CPE assessment. No port-only CVE claims. No corpus is bundled in this development candidate. See [CVE intelligence](docs/USER_GUIDE.md#cve-intelligence).

This product uses data from the NVD API but is not endorsed or certified by the NVD.

## MITRE ATT&CK intelligence

Open **Intelligence → MITRE ATT&CK**. Import official STIX 2.1 collection JSON or explicitly download the versioned Enterprise, Mobile and ICS v20.1 collections one at a time. The portable `KnetSentry-data/attack.sqlite` retains all imported object types and relationships, with source version, status, and license. Search offline by ID, name or description, filter by object type, and inspect source records and related objects. The two LAN fan-out findings and their correlation offer T1046 research context only, not confirmed technique detection. No catalog is bundled yet. See [MITRE ATT&CK intelligence](docs/USER_GUIDE.md#mitre-attck-intelligence). Data is subject to MITRE's own license (available in the application and stored catalog); no endorsement is implied.

## Offline demonstration

The [offline synthetic-PCAP demonstration](docs/OFFLINE_DEMONSTRATION.md) provides an isolated, repeatable negative/positive test of the original four rules and the expanded behavioral/correlation rules, packet evidence navigation, ATT&CK research and independent CVE lookup. It creates no network traffic and does not mix test captures with real monitoring data.

## Targets

Linux AMD64 (Debian 12 ABI target, Ubuntu development), Linux AArch64 (Raspberry Pi 3B+ minimum hardware target, Pi 4/5 for increased capacity), Windows AMD64/ARM64 and macOS Intel/Apple Silicon. Target status and actual qualification are in [Project status](docs/PROJECT_STATUS.md). No portable release artifacts are published yet.

See [documentation](docs/README.md), [product vision](PRODUCT_VISION.md), [contributing](CONTRIBUTING.md), and [security reporting](SECURITY.md). Code is MIT licensed; documentation is CC-BY-SA-4.0 and CMake source is BSD-2-Clause where marked. Qt is an external dependency; redistribution will require an applicable Qt license and deployment review.

Open **Intelligence → CPE** for the independent official NVD product dictionary (`KnetSentry-data/cpe.sqlite`). Explicitly download full paginated CPE data, fetch public keyword pages, update recent changes or import saved API 2.0 pages. Browse active/deprecated names and original source records offline. The selected-device inspector can choose a dictionary part/vendor/product without guessing the installed version; enter independently verified firmware/software version for conservative CVE assessment. No dictionary name alone establishes device identity or vulnerability. See [CPE intelligence](docs/USER_GUIDE.md#cpe-intelligence-and-dictionary-assisted-product-selection).

Selected-device inspection also supports bounded TLS 1.2+ on 443/8443 and a fixed HTTPS HEAD only after certificate verification against the selected IP. Untrusted certificate evidence is not a software identity. See [User Guide](docs/USER_GUIDE.md).

Authorized DHCP attribution: use the upper-right Network controls above the sweep progress bar to explicitly import a local IPv4 dnsmasq lease snapshot for the displayed LAN; claims are session-only and correlated by IP plus last observed MAC. See [User guide](docs/USER_GUIDE.md).

Persistent historical software inventory: completed approved selected-device TCP observations and returned DNS-SD claims are retained locally in `software.sqlite` in the indexed storage pool, with scoped MAC association, timestamps, bounded offline browsing and exact product filtering. Historical evidence is not current installed software or vulnerability proof. See [User guide](docs/USER_GUIDE.md).

Optimized offline product-to-CVE research: explicitly prepare/refresh a resumable derived index in the local CVE database through the selected-device inspector. Ready/current coverage narrows candidate selection before the unchanged conservative version evaluator; incomplete or stale coverage falls back to the original bounded scan. See [User Guide](docs/USER_GUIDE.md#optimized-product-to-cve-lookup).


### Expanded CPE applicability and Match Criteria research

The selected-device inspector provides separate offline product-only research and exact-version assessment. Product-only research uses the literal CPE part/vendor/product and does not evaluate an installed version; every returned association has applicability undetermined. Both modes use the existing complete/current product index or bounded scan fallback. The selected candidate detail exposes relevant source match strings, matchCriteriaId UUIDs, version bounds and configuration excerpts. Source excerpts are bounded; consult the complete original CVE for context.

Intelligence → Match Criteria supports explicit targeted NVD Match Criteria API 2.0 requests by public CVE ID or match UUID, or import of saved API JSON pages. The separate portable `cpe_match.sqlite` cache retains official match strings, timestamps, status, bounds, original records and associated dictionary names/UUIDs. Local cross-reference distinguishes active, deprecated, absent and conflicting dictionary records. No full-catalog mirror or automatic fetch is required. No device information is transmitted. Dictionary relationships do not establish installed software or device vulnerability.

Exact-version research remains conservative: unsupported expressions, unresolved environmental conditions and uncertain version bounds require manual review. Arbitrary wildcard/escaped product identities and complete nested Boolean configuration evaluation are not supported. No confirmed-vulnerability verdict is produced.

The selected-device inspector and CVE catalog offer offline **Research selected remediation…** with retained source references, affected conditions, optional KEV action evidence and separate conservative defensive verification steps. Status messages across the application use semantic, theme-aware success/notification/warning/error colors; stale product-index warnings explicitly direct the operator to the existing approved refresh action.

The Traffic heading includes its existing description inline. Right-click a data cell in any application table (including device-inspection/history dialogs) to copy the clicked cell or its row as plain text; left-click row selection is unchanged. Rows copy visible columns in displayed order as tab-separated data. See the [user guide](docs/USER_GUIDE.md#copying-table-data).

Settings → Accessibility also offers portable 100%, 125% and 150% application scaling (applies on relaunch), immediate colorblind status colors with textual/map cues, and an in-place keyboard guide. Main tabs, device actions and table clipboard menus can be reached with keyboard shortcuts; see [accessibility controls and keyboard-only navigation](docs/USER_GUIDE.md#accessibility-controls-and-keyboard-only-navigation).

## Compact service inspector

The Services and CVE applicability inspector groups history beside inspection controls and match-criteria/remediation actions in one bottom row, prioritizing the two scrollable results tables while reserving a compact separate row for DNS-SD evidence. Close the inspector using the window close control or Escape.

### Capture-session provenance and appliance direction

Dashboard → **View recent capture sessions…** displays the local checkpoint history. Completed PCAPs are associated by basename with the session UUID in `capture_sessions.sqlite`. Coverage remains unverified. The self-contained Pi appliance candidate supports an existing transparent two-interface Linux bridge without a mandatory external TAP/mirror, endpoint agent or per-device DNS change. Select the bridge master and explicitly approve its gateway-facing member for bidirectional capture. Kernel forwarding is administrator-provisioned and independent of the GUI. See [inline setup and qualification](docs/USER_GUIDE.md#inline-bridge-setup-and-qualification); physical coverage and performance remain unverified. See the [architecture](docs/ARCHITECTURE.md) and [product vision](PRODUCT_VISION.md).
