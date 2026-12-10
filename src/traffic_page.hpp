// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "status_message.hpp"
#include "storage.hpp"
#include "packet_index.hpp"
#include <QWidget>
#include <QTimer>
#include <QStringList>
#include <future>
#include <memory>
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;
namespace ks {
// UI owns one cancellable background job; no daemon or persistent worker service.
class TrafficPage final : public QWidget {
public:
    TrafficPage(Storage& storage, bool temporary, QWidget* parent = nullptr);
    ~TrafficPage() override;
    void schedule(const QString& path = {});
    void select_address(Ip address);
    void locations_changed();
    void select_evidence(const QString& path, Address address, std::int64_t id, unsigned vlan = 0);
    std::function<void()> index_changed;
private:
    struct JobResult { QString message; StatusTone tone{StatusTone::notice}; };
    void begin();
    void arm();
    void finished();
    void refresh_locations();
    void show_page(bool older, std::int64_t anchor = 0);
    Storage& storage_;
    QTimer delay_, poll_, retention_;
    std::future<JobResult> job_;
    std::shared_ptr<std::atomic_bool> stop_;
    bool pending_full_{}, pending_maintenance_{}, temporary_{}, older_page_{};
    QStringList pending_files_;
    std::shared_ptr<std::atomic_uint64_t> progress_;
    QCheckBox* automatic_{};
    QComboBox *locations_{}, *protocol_{};
    QLineEdit *address_{}, *port_{}, *vlan_{};
    QLabel *status_{}, *query_status_{};
    QPushButton *start_{}, *cancel_{}, *older_{};
    QTableWidget* table_{};
    PacketQuery query_;
    QString query_path_;
    std::int64_t next_before_{};
};
}
