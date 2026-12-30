// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <functional>
#include <memory>
#include <QString>
#include <QWidget>
#include "event_search.hpp"
namespace ks {
class Storage;class TrafficPage;class AlertsPage;
// Embeddable explorer view: unified bounded search or investigative timeline.
// on_close empty hides the Close button (embedded tab use); on_accept runs before
// the inspect handoff (dialog accept); on_split_moved supports debounced persistence.
class EventExplorerView final : public QWidget {
public:
    EventExplorerView(QWidget* parent,Storage&,TrafficPage&,AlertsPage&,
        std::function<void(const QString&,Address,std::int64_t,unsigned)> inspect,
        const explorer::Filter& initial,bool timeline_mode,
        std::function<void()> on_close = {},std::function<void()> on_accept = {},
        std::function<void()> on_split_moved = {});
    ~EventExplorerView() override;
    bool consume_split_changed();
    int result_share() const;
    void apply_result_share(int percent);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
explorer::Request event_snapshot(Storage&,TrafficPage&,AlertsPage&,const explorer::Filter&);
void show_event_explorer(QWidget* parent,Storage&,TrafficPage&,AlertsPage&,
    const std::function<void(const QString&,Address,std::int64_t,unsigned)>& inspect, const explorer::Filter& initial = {}, bool timeline_mode = false);
}
