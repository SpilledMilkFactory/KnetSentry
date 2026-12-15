// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <functional>
#include <QString>
#include "ip_address.hpp"
class QWidget;
namespace ks {
class Storage;class TrafficPage;class AlertsPage;
void show_event_explorer(QWidget* parent,Storage&,TrafficPage&,AlertsPage&,
    const std::function<void(const QString&,Address,std::int64_t,unsigned)>& inspect);
}
