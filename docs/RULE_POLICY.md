<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Defensive rule registry and policy (RECLAIM-06)

Alerts → **View / configure defensive rules...** displays the stable rule keys, version 1, evidence kind, default threshold, window, review level and conservative ATT&CK lead. Keys are defined in `src/rule_registry.hpp`; old persisted rule titles are unchanged and resolve to their version-1 key. These are review observations, not proven attacks or authenticated events. Only the existing TCP discovery diversity and correlation rules have a T1046 research lead; no new ATT&CK claims are inferred for UDP, DNS or imported logs.

## Controls and lifecycle

All rules enabled and default thresholds at launch. Changes are intentionally temporary, not saved to settings. No new database or privilege. Apply commits the validated policy atomically; Cancel discards edits; Restore Defaults stages defaults until Apply. A threshold override of 0 (shown as Default) uses the baseline. Adjustable diversity thresholds accept integers 2 through their baseline (TCP/UDP ports/outside 12, peers 8, UDP DNS-port 4, recurring TCP 5, DNS response codes 5); 1 is rejected. DNS response code 3 defaults to 8 and codes 2/5 default to 5; a nonzero override applies to all three. Fixed single-observation and correlation thresholds cannot be edited in the GUI. The bounded override range preserves the existing durable alert threshold and memory limits.

Unchecking a rule suppresses future evaluation and its group allocation, not capture, indexing, stored history or existing incidents. Correlation needs two enabled and qualified constituents; disabling correlation itself does not suppress its constituents. Existing one-crossing-per-live-group/window suppression and store deduplication remain; no arbitrary suppression expressions, per-host allowlists or custom windows. Edits are refused during active capture; the worker takes an immutable policy snapshot at the next approved capture. Saved analysis snapshots the policy when its background job starts; Apply invalidates old saved findings, never reinterprets durable history. DNS sample and retained log reviews use the policy at review time. No monitoring starts from a policy action. Restart resets policy, not retained data. Saved analysis displays counts of disabled rules and overrides; no match is not a safety verdict.

## Evaluation contracts

| Stable key(s) | Default | Grouping and differences |
| --- | --- | --- |
| net.tcp.ports / net.udp.ports | 12 | Distinct destination ports per source/destination/VLAN/protocol, fixed UTC minute saved vs session minute live; selected monitor excluded |
| net.tcp.peers / net.udp.peers | 8 | Distinct LAN destination addresses per source/destination port/VLAN/protocol; same minute distinction |
| net.tcp.outside / net.udp.outside | 12 | Distinct outside-subnet destinations per LAN source/VLAN/protocol; same minute distinction |
| net.udp.dns_ports | 4 | Distinct outside-subnet UDP port-53 destinations, not verified DNS |
| net.tcp.admin / net.tcp.legacy / net.tcp.smb | 1 | Existing selected port observations; saved sample aggregation vs first crossing each live minute |
| net.tcp.recurring | 5 | Distinct minutes for same source/destination/port/VLAN; saved 15-minute sample vs fixed session-relative 15-minute bucket |
| net.tcp.correlation | 2 | Qualified TCP port and peer diversity for same LAN source/VLAN; saved latest observations at most five minutes apart vs fixed live 5-minute bucket |
| net.udp.correlation | 2 | Live-only same-source UDP counterpart; saved UDP correlation not introduced |
| net.dns.rcode | 5 / 8 | Consented distinct case-folded names per reported code, responder, recipient, transport, VLAN, session minute; live scoped observations vs newest bounded 200-row sample |
| log.auth.failure | 1 | Explicit endpoint TSV authentication failure |
| log.privilege.outcome | 1 | Explicit endpoint TSV privilege success or failure; not necessarily unexpected escalation |
| log.integrity.change | 1 | Explicit endpoint TSV reported change; not necessarily malicious modification |

Default predicates, scopes, clock bases, evidence counts, group caps and correlation identities remain unchanged. Saved counts are observed distinct totals; live counts are thresholds at crossing. A shared threshold does not imply identical findings for different samples or clock bases. A port alone never establishes authentication or privilege outcome. DNS is not written into durable transport history.

## Retained endpoint claim review

Alerts → **Review retained endpoint log rules...** reads at most 200 unexpired source rows per page from the existing local log store. Each qualifying row produces one derived finding; older pages follow source IDs even if a page has zero matches. Explicit known endpoint outcomes only; syslog headers and unknown outcomes do not match, authentication success and unchanged integrity do not match. Identical retained occurrences are separate when the import store preserved them; duplicate imports do not make extra rows. No cross-source identity joins, aggregate attack inference, new alert database or automatic incident creation. Clearing/expiry removes the source rows and thus their derived review findings on refresh. Source sender and time are unverified claims, no endpoint IP is invented.

Select a result and **Preview normalized log finding...** for a preview-only OCSF-aligned partial projection. Store path, retained row ID, source label, digest and occurrence provide a source-local locator; file digest, line, original reported timestamp, separate import time and claim outcome are included. OCSF severity/status stay unknown; `authenticated_source` is false. Existing saved/live/history projections gain additive `rule_id`, `rule_version` and `applied_threshold` where known, preserving mapping revision 1 and existing origin keys. History count is the original crossing threshold, not the current policy. Legacy titles must remain mapped to version 1 if future versions change behavior. No automatic export of these derived endpoint findings.

## Qualification and limitations

`rule_policy` tests keys, bounded validation, disabled rules, session-boundary policy, distinct threshold crossings, repeat suppression, explicit imported outcomes and normalized provenance. `defensive_findings` additionally tests custom thresholds and disabled saved rules; existing traffic and storage tests preserve default semantics. Native Qt desktop qualification, hosted CI and physical Raspberry Pi/resource qualification remain separate. Temporary policy is a deliberate design choice; no persistent policy migration or policy-specific historical replay is claimed. The upcoming event explorer can consume normalized imported findings without duplicating the log store. No arbitrary rule language, ML or new collection system.
