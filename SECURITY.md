<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Security policy

KnetSentry is pre-release software, without a production support SLA. Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/SpilledMilkFactory/KnetSentry/security/advisories) if private reporting is available. If it is unavailable, request a confidential contact method without disclosing exploit details publicly. Never post live LAN data or credentials in issues or CI artifacts.

Run the desktop without elevated privileges. Only approve networks you own or have permission to assess. The baseline restricts discovery destinations to a selected private IPv4 interface subnet and binds each connection to its selected source address. The OS still controls routing; use an isolated or trusted LAN and avoid overlapping VPN routes. No authentication attempts or application payloads are sent. Future capture permission setup must not require elevating the entire GUI.
