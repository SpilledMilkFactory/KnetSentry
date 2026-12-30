// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage.hpp"
#include "security_report.hpp"
#include <QWidget>
#include <QTimer>
#include <functional>
#include <future>
#include <string>
class QLabel;
class QPushButton;
class QTableWidget;
namespace ks {
// Top-level operational security reporting page: read-only metrics for detection
// coverage, monitored assets, security trends, event volumes and incident activity,
// derived only from retained stored data through existing fail-closed validated reads.
// Every source is shown with its availability state and limitation label; absent data
// is never rendered as zero. Session-local state (live capture, discovery, custom
// Sigma/authored rules) is never persisted and is excluded from stored metrics; the
// session-local custom-rule count is shown separately as an explicitly labeled
// session-state note. Gathering runs in a worker thread; export requires per-export
// explicit consent, writes JSON + Markdown private files all-or-nothing and records a
// successful export in the operational journal.
class ReportsPage final : public QWidget {
public:
    explicit ReportsPage(Storage& storage, QWidget* parent = nullptr);
    void refresh();
    std::function<QString()> index_path;        // selected packet index path (window-owned)
    std::function<std::size_t()> session_rules;  // session-local custom rule count (labeled note only)
private:
    void start_gather();
    void apply(const secreport::Report& report);
    void export_report();
    Storage& storage_;
    QLabel* status_{};
    QLabel* session_note_{};
    QPushButton* refresh_button_{};
    QPushButton* export_button_{};
    QTableWidget* rules_table_{};
    QTableWidget* catalog_table_{};
    QTableWidget* assets_table_{};
    QTableWidget* trends_table_{};
    QTableWidget* volumes_table_{};
    QTableWidget* activity_table_{};
    QLabel* activity_limitation_{};
    std::future<secreport::Report> job_;
    QTimer poll_;
    secreport::Report last_;
    bool have_report_{};
    bool busy_{};
};
}
