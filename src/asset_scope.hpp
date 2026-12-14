// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery.hpp"
#include <QJsonArray>
#include <QJsonDocument>
namespace ks {
// Preserve exact interface context; do not join a mirrored input with management ARP.
inline QString asset_lan_scope(const Lan& lan) {
    return QStringLiteral("D:")+QString::fromUtf8(QJsonDocument(QJsonArray{QStringLiteral("discovery"),lan.name,lan.index,lan.mac,
        QString::fromStdString(ipv4(lan.scope.local)),static_cast<int>(lan.scope.prefix)}).toJson(QJsonDocument::Compact));
}
}
