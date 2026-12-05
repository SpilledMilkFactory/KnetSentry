<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# LAN and threat intelligence implementation roadmap

**Planning baseline:** accepted UX20-F (PR #291), local-drive retention and finite storage reuse. Continue the existing LIVE series, then THREAT, before returning to M10/M11. Do not subdivide the agreed increments or silently expand scope. Corrective commits address actual defects within the same increment. Existing network-backed evidence storage is deferred and refused; physical testing and indefinite authority metadata growth remain visible limitations.

| Increment | Completion scope |
| --- | --- |
| LIVE7 | Explicit approved-segment promiscuous IPv4 header acquisition, bounded individual metadata, confinement and isolated actual capture qualification. Separate from LIVE2 consent. |
| LIVE8 | Operational typed network observation admission, serialized manager ownership, stable identity, durable raw/index projection, retention/rollover, historical queries, ordinary desktop monitoring lifecycle and actual end-to-end qualification. No parallel isolated evidence database. |
| LIVE9 | IPv6, ARP, VLAN-aware and additional protocol metadata; capture loss/unsupported counters, bounded throughput, mirror/gateway and multiple sensor deployment including addressless observation interfaces. |
| LIVE10 | Device attribution with confidence and provenance; conversations, peer/protocol/port and time-series traffic metrics, inbound/outbound/east-west scope, Dashboard/Assets/search integration. |
| THREAT1 | Versioned official Enterprise, Mobile and ICS ATT&CK STIX knowledge, complete published techniques/sub-techniques by domain, relationships, platforms, detection strategies, analytics, data components, mitigations and provenance; schema and license approval. |
| THREAT2 | Official CVE JSON 5 local database, validated initial/import incremental sync, configurable automatic interval default 15 minutes, manual Update now, status, transactional publication, last-known-good recovery and no local inventory/evidence egress. |
| THREAT3 | Evidence-backed product/version applicability and intelligence enrichment, affected/unaffected/unknown, risk inputs, provenance, severity and remediation context; never infer vulnerability from a port alone. |
| THREAT4 | Complete technique assessment coverage matrix, tested feasible analytics, required/available telemetry, unsupported gaps, false-positive controls, explainable detection and mitigation context for M10/M11. No false 100% detection claim. |
| M10 | Existing issues #86–93: multi-event temporal and cross-host correlation, anomaly detection, asset risk, structured threat hunting, Sigma import, rule authoring/testing and regressions. |
| M11 | Existing issues #94–101: incident cases, preservation, timelines/notes, playbooks, approval-gated response, reporting and integrity qualification. |

## Design constraints

Authorized LAN observations only, including external peers communicating with authorized local endpoints as observed locally. No external scanning or active probing outside approval, no default capture or payload retention, no stealth capture, no elevated GUI, no automatic device identity or compromise claim. Promiscuous mode observes frames actually delivered to the sensor, not all switched traffic. Prefer LAN-side gateway and approved mirror/TAP coverage; distinguish NAT, east-west visibility, sensor loss and unsupported traffic. Preserve manager storage authority, UX20 protection/receipt/retention, bounded resource use, local-first intelligence and private evidence. The existing AF_PACKET acquisition and filter/confinement architecture is reused initially; libpcap is a candidate if needed, not a new dependency approved here.

ATT&CK knowledge coverage and technique assessment coverage target 100% of the pinned official Enterprise, Mobile and ICS domain datasets; Enterprise is the primary initial operational focus. Mark every other platform/domain for applicability rather than excluding it silently. Operational detection is limited by telemetry and platform observability; encrypted traffic and endpoint-only activity may be invisible. Existing [M7.9](TECHNIQUE_MAPPINGS_M79.md) is an initial mapping, not full dataset import. Review DEP-011, upstream terms, STIX format and newer detection-strategy/analytic/data-component relationships before importing. See [official ATT&CK data](https://attack.mitre.org/resources/attack-data-and-tools/) and [ATT&CK data model](https://mitre-attack.github.io/attack-data-model/docs/principles/attack-detections/).

CVE import uses [official CVE List V5](https://github.com/CVEProject/cvelistV5) and [CVE schema](https://github.com/CVEProject/cve-schema) with pinned supported schema versions, provenance, published/rejected states and explicit product/version semantics. Upstream update cadence is not a guarantee; the default local interval is 15 minutes, with explicit manual refresh, single-flight bounded transfers, rollback protection and atomic last-known-good publication. No local address, device inventory or evidence is sent upstream. Review applicable terms and dependency approvals; public data does not automatically imply unrestricted redistribution. Distinguish vulnerability applicability, exposure, suspicious observations and evidence-supported exploitation. No exploit payload execution or automatic remediation. Incident response advice must cite verified sources, applicability and confidence; approval-gated response remains M11.

All increments retain the seven presets, one execution maximum per named CTest/preset per consolidated acceptance run, complete Wiki export, source documentation and applicable private physical/deferred ledgers. A passed synthetic fixture does not constitute actual physical deployment or release acceptance.
