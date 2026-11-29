// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <QColor>
#include <QList>
#include <QQuickPaintedItem>
#include <QtQmlIntegration/qqmlintegration.h>

namespace knetsentry::desktop {
// Presentation only: a bounded distribution, with no evidence or IPC access.
class DistributionRing : public QQuickPaintedItem {
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(QList<int> counts MEMBER counts_ NOTIFY appearanceChanged FINAL)
    Q_PROPERTY(QColor trackColor MEMBER track_color_ NOTIFY appearanceChanged FINAL)
    Q_PROPERTY(QColor color0 MEMBER color0_ NOTIFY appearanceChanged FINAL)
    Q_PROPERTY(QColor color1 MEMBER color1_ NOTIFY appearanceChanged FINAL)
    Q_PROPERTY(QColor color2 MEMBER color2_ NOTIFY appearanceChanged FINAL)
    Q_PROPERTY(QColor color3 MEMBER color3_ NOTIFY appearanceChanged FINAL)
    Q_PROPERTY(QColor color4 MEMBER color4_ NOTIFY appearanceChanged FINAL)
    Q_PROPERTY(QColor color5 MEMBER color5_ NOTIFY appearanceChanged FINAL)
public:
    explicit DistributionRing(QQuickItem* parent = nullptr);
    void paint(QPainter* painter) override;
Q_SIGNALS:
    void appearanceChanged();
private:
    QList<int> counts_;
    QColor track_color_, color0_, color1_, color2_, color3_, color4_, color5_;
};
} // namespace knetsentry::desktop
