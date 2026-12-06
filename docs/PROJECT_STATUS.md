<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Project status

Portable baseline commit `6d0b2c3` (PR #296) received seven successful hosted checks and user-reported successful visible LAN discovery. Debian 12 AMD64/ARM64 desktop, Ubuntu sanitizer, Windows/macOS AMD64/ARM64 core jobs passed on that revision. The archive supplied for this update contains the historical pre-reboot acceptance log, not a new portable acceptance log. No independent physical Debian 12 or Pi performance claim.

Discovery enrichment commit `a831478` (PR #297): user confirms successful manual GUI verification and seven hosted checks. Supplied routine acceptance log from 2026-12-06 07:01:46Z to 07:02:07Z shows all four tests passed in Release and sanitizer presets (eight executions, zero failures). The screenshot shows PR open; merge was not independently verified. Physical Debian 12/Pi performance remains unverified.

Visualization candidate: original device-role glyphs, richer cards, selected-interface default gateway identification on Linux, numeric default layout and optional gateway-first grouping, preserved refresh outlines and map reset. Gateway route-only evidence is distinguished from reachability. Hostname and open-port role hints are unauthenticated; ambiguous or insufficient hints remain unknown. No new dependencies, scan ports, packet capture, persistence or traffic links. GCC 14.2 and Clang 17 portable core strict builds and GCC ASan/UBSan core tests passed. Qt SDK unavailable in the sandbox, so desktop build/offscreen test, actual gateway and rendered map behavior, hosted CI and Pi hardware qualification remain pending on this revision.

Next: refine visual feedback if needed, then actual passive capture and observed communications. Keep Pi 3B+ memory, CPU and write endurance central; actual hardware qualification remains pending. Windows/macOS native gateway and remote neighbor collection, IPv6 discovery, broader protocols, persistence and service verification are still future work. No release or production monitoring claim.
