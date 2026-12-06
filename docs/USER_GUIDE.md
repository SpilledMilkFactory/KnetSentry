<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Using the network map

Launch as your normal user. Choose your authorized LAN and click **Discover LAN**. The address list is numerically sorted as devices appear. The map places arriving devices as they are discovered and automatically restores a lowest-to-highest numeric IPv4 grid at the end of each completed sweep. For a /24 this is final-octet order; larger subnets are ordered by the full address. Drag nodes, pan, zoom, use Fit map, or right-click blank map space and choose **Reset map layout and view** to restore the selected layout, 100% zoom and default scroll position. Selection is preserved.

After the first completed sweep, use **Refresh LAN** or optional automatic rediscovery (two minutes after completion). The inventory stays on screen. Yellow outlines indicate newly observed addresses compared with the preceding completed sweep. Grey outlines indicate missing confirmation, including a previously TCP-responsive address now seen only in ARP cache. Cached-only devices may remain in the cache after leaving the network. A stopped/aborted sweep does not classify unseen addresses as lost. Missing cards are retained until observed again or the map is cleared by a scope change; none is asserted offline. Refresh interfaces preserves the map when the same selected network is still available. Stop revokes consent and cancels pending discovery/name callbacks; changing network or closing clears the corresponding in-memory data.

Select a device for last resolved hostname, last observed MAC, offline MAC-prefix registrant, last TCP response and observed open/refused port states. Hostname lookup is optional and uses the configured system resolver, which may send reverse queries outside the LAN. Uncheck **Resolve hostnames** before approval if that is undesirable. No vendor service is contacted. Install optional `ieee-data` or select a local IEEE MA-L `oui.txt` via **Load manufacturer list…**. A MAC registrant, hostname and conventional port name are hints, not authenticated device type or service fingerprints. Remote MAC collection currently works on Linux; missing information remains unknown.

For manual qualification, verify real devices and names, numeric ordering including .2 before .10, reset after dragging/zooming, same-LAN refresh, and an added and a missing device on a completed sweep. A device may remain discoverable through cache even when disconnected. Check cancellation and scope changes. No IPv6 discovery, persistence, alerts or vulnerability integration yet. Do not publish real network details. Verify physical Debian 12/Pi 3B+ performance separately.

## Device icons and gateway layout

The default **IP order** layout uses three columns, lowest-to-highest IPv4, including the configured gateway if known. The address list always stays numeric. Choose **Gateway first** to place the gateway in its own centered row above the remaining numerically ordered addresses. If there is no unambiguous on-link gateway for the selected interface, the map uses the numeric layout instead. Right-click reset restores whichever layout is selected and resets the camera without clearing the inventory. New addresses continue appearing during discovery; completed sweeps restore the selected layout.

Cards show a role glyph, IP, hostname, MAC registrant (or MAC if available), observation state and current sweep open TCP port count. The inspector shows the full values and why a role is a hint. Linux reads `/proc/net/route` at the start of the approved sweep, using the selected interface and lowest metric among usable default gateway routes. Equal-cost conflicting gateways, other interfaces and off-subnet gateways are not used. The configured gateway can appear even if no TCP/ARP evidence was observed; the summary counts this separately as route-only, not a responsive device. This is a route snapshot, not a verified physical router model or an assertion of current reachability. Windows/macOS gateway discovery currently remains unavailable.

Other icons represent local computer, computer, printer, media/camera, phone/tablet, NAS/storage, server, single-board PC or unknown. Only explicit hostname tokens and open printing, RTSP or remote desktop port hints inform those categories. Conflicting hints remain unknown; ordinary HTTP, SSH and SMB ports alone do not identify a device. No extra probes, external lookups or storage writes are added for role visualization. No physical links are inferred; the separate capture session adds recent observed IPv4 communication edges.


## Passive traffic capture

1. Build with `libpcap-dev` installed (the default desktop CMake option `KNETSENTRY_CAPTURE=ON`). Launch as your normal user. Select the private IPv4 interface you are authorized to monitor. Discover LAN if desired, or start capture directly.
2. Click **Start traffic capture** and approve. If unavailable, the error appears in the capture status and discovery still works. Promiscuous mode is optional, defaults off and is fixed for the session. No monitor mode, packet injection or application requests are performed by the capture engine.
3. Generate ordinary traffic on your own LAN, for example access your router's local administration page without changing settings. The observed rate (kbit/s), IP bytes in/out/within the selected subnet, protocol counts and device sent/received totals update about once a second. Lines represent local IP pairs seen in the preceding ten seconds, not cables or a verified physical path; they follow dragged cards and disappear when inactive. The active table is capped at 512 pairs and 128 are drawn. The capture reports full poll batches, omitted link packets and backend-reported drops (or unknown), not a guarantee of lossless observation. A destination-only observation is not a device response. Discovery itself produces traffic which is counted if captured. Counters use IPv4 declared total lengths validated against captured headers and original frame size, not Ethernet bytes or physical link bandwidth.
4. **Stop capture** clears session counters, live links and passive indicators without stopping an approved discovery sweep. **Stop** stops both. Changing interfaces or losing the approved interface stops capture. Captured address cards can remain as a snapshot until the map is cleared. No capture is automatically reauthorized after stop or restart.

### Linux development permission setup (optional)

Linux libpcap normally requires CAP_NET_RAW or equivalent OS-level access. Never run the full GUI with sudo, grant permissions to a mutable build artifact, or enable unrestricted capabilities globally. For a trusted development machine only, an administrator can install a reviewed release binary into a root-owned directory and grant just CAP_NET_RAW to that fixed copy, restricting execution to a trusted group (use a dedicated group on shared systems):

```bash
sudo install -o root -g "$(id -gn)" -m 0750 build/reboot-release/knetsentry /usr/local/bin/knetsentry-capture-dev
sudo setcap cap_net_raw=ep /usr/local/bin/knetsentry-capture-dev
getcap /usr/local/bin/knetsentry-capture-dev
/usr/local/bin/knetsentry-capture-dev
```

If `setcap` is missing, install the distribution's `libcap2-bin` package. Use an absolute, trusted installation path; do not add CAP_NET_ADMIN if access fails. The GUI remains a normal UID but **the entire process has a raw-socket capability**, including any loaded libraries/plugins; this is not privilege separation and is not a production installer recommendation. Use trusted system Qt/libpcap and a trusted environment. A future short-lived capture-only helper could isolate this privilege if needed; no daemon is required. Remove the capability and copy when finished: `sudo setcap -r /usr/local/bin/knetsentry-capture-dev` then `sudo rm /usr/local/bin/knetsentry-capture-dev`. Reinstall the reviewed executable after updates, rather than assuming the old copy is current.

macOS BPF access and Windows Npcap runtime/SDK setup are platform-specific and remain unqualified. For Npcap see https://npcap.com/guide/ and its licensing terms; do not redistribute the free driver. No pcap binary or SDK is bundled. The optional discovery-only build requires neither pcap nor capture privileges.

An ordinary switched/wireless LAN only supplies traffic visible at the selected interface. Promiscuous mode does not expose every conversation. This initial capture is Ethernet-style IPv4 only; IPv6, inline VLAN tags, and other datalinks are not supported. Some adapters strip VLAN tags before delivery; the application does not attribute VLAN identity. It does not retain raw packets or inspect transport/application payload, though the fixed 96-byte transient capture buffer can include some payload bytes. No database or traffic export exists yet. Actual Pi 3B+ rates and resource use are still to be measured.
