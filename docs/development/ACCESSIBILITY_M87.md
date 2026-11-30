<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->

# M8.7 — Keyboard navigation and accessibility

Issue #75, implemented keyboard accessibility foundation accepted on Ubuntu 26.04.
The desktop is a bounded read-only inspection and explicitly authorized alert
interface, not an operational SIEM. Accessibility must not change authority.

## Keyboard and focus contract

- Ctrl+1 through Ctrl+7 retain the existing top-level navigation destinations.
  F6 focuses the active page content; Shift+F6 focuses the selected primary navigation button (or Wallboard fullscreen exit in [UX6](UI_REFINEMENT_UX6.md)).
  Tab and Shift+Tab traverse native enabled controls. Page Up and Page Down
  scroll focused page content. A page replacement focuses its content rather
  than preserving a stale focused control from a retired page.
- Focus inside a page scrolls the outer content viewport to reveal the focused
  item. Popups, toolbar controls and items outside that content are excluded.
- Events, Alerts and Investigations expose named list controls and named record
  delegates. Each list is one tab stop when available, with a bounded keyboard
  cursor. Up/Down moves the cursor without a query; Enter/Space explicitly
  inspects the cursor row through the existing selection method. Mouse clicks
  still inspect the clicked row. The keyboard highlight indicates the cursor,
  not an independent evidence identity or verified relationship.
- Empty or busy result lists cannot inspect a record. Existing model refusal,
  expiry, evidence authorization, revision binding and page clearing remain.
  Related evidence inspection and acknowledgement still require their own
  existing explicit controls. No shortcut acknowledges alerts or retrieves
  evidence automatically.

## Text, contrast and motion

The startup Qt platform font supplies the logical-pixel baseline (14 px fallback
if its size is unavailable). Settings offers session-only 100%, 125% and 150%
text size, applied to native control typography and first-party headings/cards/
status badges. The setting resets on restart. Compact control grids reflow to
one column, and enlarged Dashboard content uses a higher split threshold.
Record labels wrap rather than elide their content. Footer status labels wrap.

Native palettes supply text, surfaces and highlighted text; list focus has a
text-colored outline, and the cursor uses native delegate highlighting. Chart
count names include their category. Severity retains the existing five checked
contrast pairs and textual labels, distinct from health or monitoring status.
The M8.5 default reduced-motion and platform duration policy is unchanged.

No new persistent settings, data sources, IPC commands, privileges, network
operations or dependencies. Magnification is not a screen magnifier or a
universal cross-desktop accessibility API. Platform font changes while running,
non-English layouts, high-contrast themes and assistive-technology support
require target validation; no full accessibility conformance is claimed.

## Qualification

The existing visual-system test checks 100/150% scaling, restoration and
compact layout plus actual focus targets. Existing rendered event, alert and
timeline fixtures deliver Qt key events to focused lists and verify selected
metadata, including off-page evidence verification. The existing exact audit
query counts and evidence invariance must still pass. CTest registration counts
are unchanged (584 total across seven presets). The new source verifier does not
replace actual Qt compilation, QML lint, runtime or manual review.

The maintained local-only acceptance runner consolidates full configured
inventories, focused tests, repeated Release/sanitized/rendered checks,
compiler diagnostics, native library resolution, installed-manager equality,
strict QML analysis, structural and privileged fixtures. Optional manual GUI
fixture creation, manager launch and cleanup are automated; only the actual
visual and human keyboard/assistive-technology verdict stays manual. Never
publish local scripts, logs, private evidence or operator preferences.

Manual review: use keyboard-only navigation and structured searches in Events,
Alerts and Investigations; inspect records with Up/Down and Enter; check Tab and
reverse Tab, related record/evidence controls, focus visibility and scrolling;
exercise 100/125/150% text at full and compact sizes in light/dark or available
high-contrast themes. Check readable labels, contrast, reduced motion, and no
stale evidence after navigation or expiry. If a screen reader is available,
verify practical announcement of control names, rows and status text. Record
any observed limitations and keep broader #75 scope open until qualified.

## M8.7 qualification follow-up

The first target run passed all 584 configured tests and all supplementary
keyboard/search regressions, but strict QML analysis rejected the untyped
`Component.createObject()` result at the call to `focusPrimary()`. The created
page is now explicitly cast to `SectionPage` before the existing null check,
page replacement and focus request. No warning suppression is added. The
source verifier checks the typed creation path. The local runner moves strict
QML analysis directly after the Release build and stops on lint failure before
remaining qualification or privileged fixture activation. Full qualification
of the corrected revision, including the previously skipped installed systemd
and visual-review fixture gates, remains required.

## Second qualification follow-up — installed service readiness

The first corrected target run passed strict QML lint, all 584 configured CTests,
all supplementary regressions and the installed manager binary comparison. The
installed M2.7 runtime check refused the host's unit state (174 passed, one
failed, one skipped); the read-only visual fixture was not launched. The old
combined error did not identify which systemd property failed. This is a host
prerequisite failure, not evidence of a new accessibility regression.

The shared M2.7 read-only preflight validates the six exact installed unit
properties, rejects incomplete or malformed results, and reports each mismatched
property without exposing override paths. It also requires the runtime directory
to be absent. The local runner executes it before authentication or builds, and
the privileged live verifier repeats it before service activation. No automatic
stop, disable, reset, reload, installation or deletion is permitted. The existing
identity, file hashes, confinement, IPC denial, graceful stop and audit checks
remain mandatory. The full local runner now expects 177 successful gates with
`--full --gui-review` (176 without the visual fixture). Configured CTest counts
are unchanged; the existing M2.7 source-policy regression now includes preflight
negative controls. Final target and visual qualification remain pending.

## Final qualification

The maintainer reloaded systemd after reviewing the installed files and the
read-only prerequisite then passed. Revision `6efe70f` passed 177 consolidated
gates, all 584 configured CTests, strict QML, installed systemd confinement
and the disposable visual fixture. Nine hosted checks, manual keyboard
operation and merge were reported. Unselected investigation rows were unreadable
in light appearance during visual review; this remains a known limitation of
M8.7 and is corrected in the [accepted M8.8 foundation](NOTIFICATIONS_M88.md);
maintainer reported successful light/dark review. Broader assistive-technology qualification remains open.
