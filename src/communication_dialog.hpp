// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "event_dialog.hpp"
namespace ks {
void show_communication_graph(QWidget*,Storage&,TrafficPage&,AlertsPage&,
    const std::function<void(const QString&,Address,std::int64_t,unsigned)>&);
}
