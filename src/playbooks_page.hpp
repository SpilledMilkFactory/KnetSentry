// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage.hpp"
#include "alert_history.hpp"
#include <QWidget>
#include <vector>
class QComboBox;
class QLabel;
class QPushButton;
class QTableWidget;
namespace ks {
// Top-level response playbooks page: browse the built-in registry, start a playbook on a
// retained incident and manually check off steps. Check-off records analyst progress only;
// no step initiates any action. Containment, remediation and recovery changes are documented
// as analyst notes; executing them belongs to the separate approval-gated workflow.
class PlaybooksPage final : public QWidget {
public:
    explicit PlaybooksPage(Storage& storage, QWidget* parent = nullptr);
    void refresh();
private:
    void load_incidents();
    void load_steps();
    void update_buttons();
    Storage& storage_;
    QComboBox* incident_combo_{};
    QComboBox* playbook_combo_{};
    QTableWidget* step_table_{};
    QLabel* status_{};
    QLabel* progress_{};
    QPushButton* start_button_{};
    QPushButton* remove_button_{};
    QPushButton* done_button_{};
    QPushButton* undone_button_{};
    std::vector<HistoryRow> incidents_;
    std::vector<PlaybookProgress> progress_rows_;
    bool instance_started_{};
};
}
