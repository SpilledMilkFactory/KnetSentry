// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery.hpp"
#include "identity_network.hpp"
#include "applicability.hpp"
#include "storage.hpp"
#include <QDialog>
#include <QDateTime>
#include <QTimer>
#include <atomic>
#include <future>
#include <map>
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;
class QPlainTextEdit;
class QComboBox;
namespace ks {
class ServiceDialog final : public QDialog {
public:
    ServiceDialog(const Lan& lan, Ip target, const QString& path,
                  const std::map<quint16,ServiceObservation>& saved, const QDateTime& saved_at, QWidget* parent=nullptr, std::function<bool()> current = {}, const QString& cpe_path = {}, Storage* storage = nullptr, const QString& history_key = {}, const QString& asset_scope = {});
    ~ServiceDialog() override;
    const std::map<quint16,ServiceObservation>& observations() const {return observations_;}
    QDateTime observed_at() const {return observed_at_;}
    QString research_id() const {return research_id_;}
private:
    void start_scan();
    void choose_cpe();
    void show_history();
    void save_tcp_history();
    void save_dns_history(const QStringList& rows,bool complete);
    void next_port();
    void stop_scan();
    void render_services();
    void assess(bool continuation, cve::ResearchMode mode = cve::ResearchMode::version_specific);
    void prepare_index();
    void complete_assessment();
    void update_controls();
    void invalidate_assessment();
    bool target_current() const;
    std::function<bool()> current_;
    Lan lan_;
    Ip target_{};
    QString path_, research_id_, cpe_path_;
    Storage* storage_{};
    QString history_key_, asset_scope_;
    QLabel* history_status_{};
    QPushButton* history_button_{};
    bool historical_candidate_{};
    cve::ResearchMode research_mode_{cve::ResearchMode::version_specific};
    QPushButton* product_research_{};
    QPushButton* criteria_detail_{};
    QPushButton* remediation_{};
    std::uint64_t scan_epoch_{};
    std::map<quint16,ServiceObservation> observations_;
    QDateTime observed_at_;
    ServiceProbe probe_;
    ServiceBrowse browse_;
    bool browsing_{};
    QPushButton* browse_button_{};
    QPlainTextEdit* advertisements_{};
    QTimer poll_;
    std::size_t next_{};
    bool scanning_{}, manual_{true}, dictionary_candidate_{}, more_{};
    std::int64_t cursor_{};
    std::atomic_bool stop_assessment_{false};
    std::future<cve::Assessment> job_;
    std::future<cve::IndexBuild> index_job_;
    std::atomic_uint64_t index_progress_{0};
    bool busy() const {return job_.valid()||index_job_.valid();}
    QLabel *scan_status_{}, *assessment_status_{}, *provenance_{};
    QTableWidget *services_{}, *candidates_{};
    QComboBox* part_{};
    QPushButton* dictionary_{};
    QPushButton* index_button_{};
    QLineEdit *vendor_{}, *product_{}, *version_{};
    QPushButton *scan_{}, *stop_{}, *evaluate_{}, *continue_{}, *research_{};
};
}
