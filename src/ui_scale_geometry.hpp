// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>

namespace ks {
constexpr int validated_ui_scale(int value) { return value==125||value==150?value:100; }

// Convert baseline (100% application scale) dimensions to Qt logical units.
// Qt already applies native display DPI separately; do not divide by the DPR.
constexpr int window_logical_units(int baseline_units, int percent) {
    const int scale=validated_ui_scale(percent);
    return (baseline_units*100+scale/2)/scale;
}

// The work area reported by QScreen is already in scaled logical units.
// Compensate only our own dimensions/margins, not the work area a second time.
constexpr int startup_window_extent(int available, int preferred, int margin, int minimum, int percent) {
    const int room=std::max(1,available);
    return std::min({room,window_logical_units(preferred,percent),
        std::max(window_logical_units(minimum,percent),room-window_logical_units(margin,percent))});
}
}
