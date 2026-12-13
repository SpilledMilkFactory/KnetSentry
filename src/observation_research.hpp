// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage.hpp"
namespace ks {
// Snapshot-only research. Does not change incident state, capture or storage.
void show_observation_research(QWidget* parent,Storage& storage,const ObservationAnchor& anchor,const QString& origin);
}
