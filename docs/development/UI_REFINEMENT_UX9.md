<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# UX9 — Native directory chooser and durable desired storage locations

Accepted following maintainer qualification and merge; see [UX10](UI_REFINEMENT_UX10.md). This is a scoped delivery, not closure of the
operational storage and network-wide capture requirements (#148/#149).

## Desktop behavior

Prefer the installed distribution-provided `/usr/bin/kdialog` on KDE and
`/usr/bin/zenity` on GNOME (alternate helper when the preferred one is absent,
Qt FolderDialog when neither is present). No shell, PATH lookup, privilege
escalation or evidence-directory argument is used. The chooser is asynchronous,
with bounded accepted stdout, a ten-minute deadline and cancellation on page exit.
A nonzero exit or cancellation preserves the old selection. A successful local
absolute path goes through the unchanged bounded inspection worker. Native
helper execution and platform behavior require manual qualification.
The helpers are optional host programs, not bundled dependencies. Install the
appropriate distribution package if missing. The two icon help popups are
440 logical pixels wide at normal widths, bounded by the panel width, and
available on hover and keyboard focus.

Save storage locations writes the exact checked, distinct, non-nested pair to
`$XDG_CONFIG_HOME/knetsentry-storage/locations.v1` (normally under `~/.config`).
The private directory is mode 0700; the bounded versioned record is mode 0600.
The pair is replaced atomically using a synced temporary file and directory sync;
unsafe ownership, symlinks, hard links and permissions are refused. A failed or
uncertain save is reported as unconfirmed. Only explicit Save changes the pair;
reset restores saved fields, and leaving Settings discards unsaved previews.
No storage location is automatically created. A 30-second timeout invalidates
capacity and permission hints only; it does not erase saved paths. Previously
checked unchanged paths can be saved after a snapshot expires because the saved
record is a preference, not authority. A newly edited or refused path must be
inspected successfully. Restore does not assert a live filesystem check.
The existing unsubmitted administrator draft is retained for separate review.
No operator config is loaded or written by ordinary self-tests; the storage
fixture has a dedicated disposable config root.

## Operational gap and intended evidence architecture

The manager currently opens an existing `SqliteEventStore` via explicit CLI
configuration, and the desktop aggregate evidence owner and UDP ledger have
separate stores. The [M6.10 split writer](SPLIT_STORAGE_M610.md) is a tested
native library, not yet the manager's operational receipt/index path. UX9 saves
**desired locations only**; it does not submit an administrator authorization,
redirect any evidence writer, move existing evidence or implement packet capture.
Never infer approval from the saved pair or from a green preview.

The intended future path is authorized sensor capture (including a suitable
physical mirror/TAP or gateway vantage for LAN-wide visibility), bounded raw
spool and durable commitments, typed parsing/normalization of selected records
using OCSF-aligned schemas, deterministic ATT&CK-context analysis, durable
index publication, and manager-mediated investigation queries. Raw payload
retention requires separate explicit consent, privacy minimization, quotas,
retention/holds and verified deletion after durable processing. Encrypted
traffic is not automatically decryptable. The index is a projection, not a
lossless compressed copy; missing capture and dropped data must be reported.

Before activation: implement an authenticated administrator submission and
persistent device/mount identity approval, validate actual service UID and mount
namespace, revalidate on each open and refuse missing/replaced mounts, integrate
receipt/index/detection/query ownership, reconcile interruptions and enforce
retention, capacity and migration policy. Do not repurpose the current local
aggregate evidence ledger as packet data or silently switch an existing store.
External and network preview eligibility is not writer eligibility.

## Qualification

Retain all 682 configured CTests. Require 111 structural verifiers and 250 full
consolidated gates (251 optional GUI review). Extend the existing native test
with private record round-trip, unsafe file refusal and atomic replacement;
extend the rendered storage fixture with saved pair, restoration, invalid pair
refusal and evidence/workspace invariance. Manual native chooser, icons, expiry,
restart, mounted media and platform theme review remain required. No physical
LIVE6 acceptance or production packet capture readiness is claimed.
