// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "distribution_ring.hpp"

#include <QPainter>
#include <QPen>
#include <algorithm>
#include <array>
#include <utility>

namespace knetsentry::desktop {
DistributionRing::DistributionRing(QQuickItem* parent) : QQuickPaintedItem(parent) {
    setAntialiasing(true);
    setFillColor(Qt::transparent);
    connect(this, &DistributionRing::appearanceChanged, this, [this] { update(); });
}

void DistributionRing::paint(QPainter* painter) {
    // Only the two supported category counts and at most eight stored records.
    if (counts_.size() != 3 && counts_.size() != 6) { return; }
    int total = 0;
    for (const int count : std::as_const(counts_)) {
        if (count < 0 || count > 8) { return; }
        total += count;
    }
    if (total > 8 || !track_color_.isValid()) { return; }
    const std::array<QColor, 6> colors{color0_, color1_, color2_, color3_, color4_, color5_};
    for (qsizetype index = 0; index < counts_.size(); ++index) {
        if (counts_.at(index) > 0 && !colors.at(static_cast<std::size_t>(index)).isValid()) { return; }
    }
    const qreal side = std::min(width(), height());
    if (side <= 22.0) { return; }
    const QRectF bounds((width() - side) / 2.0 + 11.0, (height() - side) / 2.0 + 11.0,
                        side - 22.0, side - 22.0);
    painter->save();
    painter->setRenderHint(QPainter::Antialiasing, true);
    painter->setBrush(Qt::NoBrush);
    const auto set_pen = [painter](const QColor& color) {
        painter->setPen(QPen(color, 17.0, Qt::SolidLine, Qt::FlatCap));
    };
    set_pen(track_color_);
    painter->drawEllipse(bounds);
    if (total > 0) {
        // QPainter uses counterclockwise sixteenths of a degree. Calculate
        // cumulative endpoints so adjacent clockwise slices share boundaries.
        constexpr int full_circle = 360 * 16;
        constexpr int top = 90 * 16;
        int offset = 0;
        for (qsizetype index = 0; index < counts_.size(); ++index) {
            const int count = counts_.at(index);
            if (count == 0) { continue; }
            const int start = full_circle * offset / total;
            offset += count;
            const int finish = full_circle * offset / total;
            set_pen(colors.at(static_cast<std::size_t>(index)));
            if (count == total) { painter->drawEllipse(bounds); }
            else { painter->drawArc(bounds, top - start, start - finish); }
        }
    }
    painter->restore();
}
} // namespace knetsentry::desktop
