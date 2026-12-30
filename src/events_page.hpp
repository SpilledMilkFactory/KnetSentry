// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <functional>
#include <QString>
#include <QWidget>
#include "event_dialog.hpp"
class QComboBox;
class QStackedWidget;
class QTimer;
namespace ks {
class Storage;class TrafficPage;class AlertsPage;class EventExplorerView;
// Top-level Events tab: a View selector hosting the unified event explorer and
// the investigative timeline as embedded views. Result/record split-share changes
// persist debounced; the dialog form remains for communication-graph context.
class EventsPage final : public QWidget {
public:
    EventsPage(Storage&,TrafficPage&,AlertsPage&,QWidget* parent,
        std::function<void(const QString&,Address,std::int64_t,unsigned)> inspect);
    void apply_share();
private:
    Storage& storage_;
    QComboBox* mode_{};
    QStackedWidget* stack_{};
    EventExplorerView* unified_{};
    EventExplorerView* timeline_{};
    QTimer* persist_timer_{};
};
}
