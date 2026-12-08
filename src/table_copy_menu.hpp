// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "keyboard_navigation.hpp"
#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QHeaderView>
#include <QMenu>
#include <QStringList>
#include <QTableWidget>

namespace ks {
// Quote only fields that require it so ordinary rows paste as tab-separated data.
inline QString table_copy_field(QString value) {
    if (value.contains(QLatin1Char('\t')) || value.contains(QLatin1Char('\n')) ||
        value.contains(QLatin1Char('\r')) || value.contains(QLatin1Char('"'))) {
        value.replace(QStringLiteral("\""), QStringLiteral("\"\""));
        return QStringLiteral("\"") + value + QStringLiteral("\"");
    }
    return value;
}

// Install once at table construction. The signal position for QAbstractScrollArea
// is in viewport coordinates. Snapshot only displayed data, never hidden roles,
// tooltips or a subsequently refreshed/selected row.
inline void install_table_copy_menu(QTableWidget* table) {
    table->setContextMenuPolicy(Qt::CustomContextMenu);
    keyboard_context_menu(table,[table](const QPoint& pos){table->customContextMenuRequested(pos);});
    QObject::connect(table, &QTableWidget::customContextMenuRequested, table, [table](const QPoint& pos) {
        const auto index = table->indexAt(pos);
        if (!index.isValid()) return;
        const auto cell = index.data(Qt::DisplayRole).toString();
        QStringList fields;
        const auto* header = table->horizontalHeader();
        for (int visual = 0; visual < header->count(); ++visual) {
            const int logical = header->logicalIndex(visual);
            if (logical < 0 || table->isColumnHidden(logical)) continue;
            fields.append(table_copy_field(table->model()->index(index.row(), logical).data(Qt::DisplayRole).toString()));
        }
        const auto row = fields.join(QLatin1Char('\t'));
        auto* menu = new QMenu(table);
        menu->setObjectName(QStringLiteral("tableCopyMenu"));
        auto* copy_row = menu->addAction(QStringLiteral("Copy row data to clipboard"));
        auto* copy_cell = menu->addAction(QStringLiteral("Copy cell data to clipboard"));
        QObject::connect(copy_row, &QAction::triggered, menu, [row] {
            QApplication::clipboard()->setText(row, QClipboard::Clipboard);
        });
        QObject::connect(copy_cell, &QAction::triggered, menu, [cell] {
            QApplication::clipboard()->setText(cell, QClipboard::Clipboard);
        });
        QObject::connect(menu, &QMenu::aboutToHide, menu, &QObject::deleteLater);
        menu->popup(table->viewport()->mapToGlobal(pos));
    });
}
}
