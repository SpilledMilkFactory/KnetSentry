<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Portable workspace and accessibility

The Dashboard **Workspace** selector offers three presentation presets:

| Preset | SOC overview | Operational details and investigation |
| --- | --- | --- |
| Dashboard | Shown | Shown |
| Investigation | Hidden | Shown |
| Wallboard-ready | Shown | Hidden |

Both panels can be independently shown or hidden; the toolbar remains available even when both are hidden. **Reset layout** restores Dashboard, both panels and the default investigation split. Selecting a preset reapplies its defaults. **Open aggregate wallboard** is explicit and separate: the ordinary Dashboard can contain private data regardless of preset. The wallboard retains its aggregate-only projection and Esc/exit action. The panel preferences and investigation results/record split are saved in the existing portable INI; no last query, selected evidence, identifiers, recording authorization, new retention preference or capture session is stored by these controls. Unknown optional presentation values fall back to safe UI defaults; existing fail-closed security configuration checks continue. Temporary mode remains nonpersistent. A failing settings write is reported; changes remain local to the running display.

Both the unified explorer and investigative timeline offer a draggable results/selected-record vertical divider and keyboard-operable **More results space** / **More record space** buttons. Desired share is bounded to 25–75%; widget minimum sizes may constrain the effective ratio. The last adjusted ratio is stored on closing the dialog, shared between these two views. Reset layout returns the preferred split to 60/40. Both panes remain present; source filters, coverage, normalized text, selection, related evidence and export controls remain unchanged. The dialogue is scrollable at all supported scales and constrained to the available work area. The eight-lane timeline has font-aware label width and minimum lane height, including Operations. The wallboard allocates extra height to charts instead of stretching the heading/cards vertically.

Use Settings → Accessibility to select System Default, Light or Dark and 100/125/150% scale (restart for scaling), and colorblind mode. Existing palette-based semantic statuses, text, markers, chart styles, and accessible names are used rather than inventing a new visual system. Keyboard navigation: Ctrl+1–6 switches major tabs, F6 focuses their controls, Shift+F6 returns to tabs; Tab/Shift+Tab, Space and arrows provide native control activation. The results table is the keyboard alternative to graphical marker selection. Existing clipboard context menu/Shift+F10 remains unchanged. No mandatory application animation (static views by design); platform effects are controlled by the native environment. Layout changes are immediate and never start capture or discovery. The existing 1-second display tick, 15-second automatic retained-sample cadence, bounded samples and one in-flight read are unchanged; explicit refresh remains available. Hidden overview alone does not trigger background dashboard sampling, except an open wallboard or an explicit refresh. A paused wallboard is not a stopped sensor.

Regression gates: dashboard_model (preset defaults and limits); storage_pool (isolated INI round-trip, malformed presentation fallback, existing settings preserved); map_refresh (profile/collapse/reset, no authorization, populated offscreen timeline render, split and eight-lane viewport constraints). The offscreen render reports elapsed microseconds as an observed fixture measurement, not throughput or a hard hardware benchmark. Rendered desktop interactions, themes, DPI, wallboard and actual workstation timings remain acceptance gates. Pi and sustained physical qualification remain separate.
