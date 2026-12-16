// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "status_message.hpp"
#include "findings.hpp"
#include "continuous_detection.hpp"
#include "storage.hpp"
#include "normalized_event.hpp"
#include <QWidget>
#include <QTimer>
#include <future>
#include <memory>
class QComboBox;
class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;
class QPlainTextEdit;
namespace ks {
class AlertsPage final : public QWidget {
public:
    explicit AlertsPage(Storage& storage, QWidget* parent = nullptr);
    ~AlertsPage() override;
    void use_lan(const std::optional<Scope>& scope, const std::vector<Scope6>& scopes6 = {});
    void use_monitor_prefixes(const std::vector<MonitorPrefix>& extra);
    void refresh();
    std::shared_ptr<ContinuousDetection> detection() const { return detection_; }
    void set_capture_session_id(const QString& id) { capture_session_id_=id; capture_started_ms_=pending_started_ms_; capture_epoch_=detection_->counters().epoch; }
    std::vector<events::Event> explorer_findings() const;
    void dashboard_review(int source) {if(source==0)show_live_alerts();else if(source==2)show_history();}
    bool dashboard_findings_available() const {return !report_path_.isEmpty()&&available_path(report_path_); }
    std::vector<events::Event> explorer_alerts(bool metadata_consent) const;
    void invalidate();
    bool history_requested() const;
    void prepare_history_session(const QString& id, qint64 started_ms);
    void flush_history(bool final=false);
    std::function<void(const QString&, Address, std::int64_t, unsigned)> inspect;
    std::function<void(const QString&,StatusTone)> summary;
    std::function<void(const QString&)> inspect_attack;
private:
    struct Result { std::optional<FindingsReport> report; std::string error; };
    void show_live_alerts();
    void show_history();
    void locations();
    void begin();
    void finish();
    void selection();
    bool available_path(const QString& path) const;
    void set_status(const QString& text,StatusTone tone=StatusTone::notice);
    Storage& storage_;
    std::shared_ptr<ContinuousDetection> detection_{std::make_shared<ContinuousDetection>()};
    QCheckBox* history_consent_{};
    QLabel* history_status_{};
    QString history_error_;
    QComboBox* location_{};
    QLineEdit* scope_{};
    QLineEdit* scope6_{};
    QLineEdit* extra_{};
    QLabel* status_{};
    QPlainTextEdit* details_{};
    QPushButton *run_{}, *evidence_{}, *related_{}, *attack_{}, *vulnerability_{};
    QTableWidget* table_{};
    QTimer poll_, live_tick_;
    std::future<Result> job_;
    std::shared_ptr<std::atomic_bool> stop_;
    bool invalidated_{}, pending_{};
    QString job_path_, report_path_, capture_session_id_;
    qint64 pending_started_ms_{}, capture_started_ms_{};
    std::uint64_t capture_epoch_{};
    notices::LiveCursor notice_cursor_;
    std::vector<Finding> findings_;
};
}
