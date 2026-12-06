<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Using the network map

Launch the desktop as your normal user. Select your authorized LAN from the interface list, click Discover LAN and confirm the subnet. Addresses appear as evidence arrives. Select a node or an address in the list to inspect observations. Move nodes by dragging, pan the background, use the mouse wheel to zoom and Fit map to see all nodes. The repeat checkbox controls whether another sweep runs two minutes after completion. Stop revokes approval; changing the interface clears the prior map. Closing the application stops discovery and clears its in-memory data.

The map starts empty. The local computer is shown after approval. TCP responses and completed Linux ARP cache hints can create nodes; cached entries may be stale and the displayed open/refused states are last observations, not proof of current availability or identified services. Missing or unanswered devices are unknown. IPv6, traffic links, captured bandwidth, saved inventory, alerts and vulnerability information are not yet implemented.

For manual verification: launch without sudo, approve the intended network, confirm known real devices appear, inspect a known device and its port observations, pan/zoom/select a node, stop, and verify no further discovery occurs. Repeat on Debian 12 and a Pi 3B+ when available; measure memory and responsiveness rather than assume performance. Do not publish real LAN addresses or MACs.
