// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery.hpp"
#include "identity_network.hpp"
#include "applicability.hpp"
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
namespace ks {
class ServiceDialog final : public QDialog {
public:
    ServiceDialog(const Lan& lan, Ip target, const QString& path,
                  const std::map<quint16,ServiceObservation>& saved, const QDateTime& saved_at, QWidget* parent=nullptr, std::function<bool()> current = {});
    ~ServiceDialog() override;
    const std::map<quint16,ServiceObservation>& observations() const {return observations_;}
    QDateTime observed_at() const {return observed_at_;}
    QString research_id() const {return research_id_;}
private:
    void start_scan();
    void next_port();
    void stop_scan();
    void render_services();
    void assess(bool continuation);
    void complete_assessment();
    void update_controls();
    void invalidate_assessment();
    bool target_current() const;
    std::function<bool()> current_;
    Lan lan_;
    Ip target_{};
    QString path_, research_id_;
    std::map<quint16,ServiceObservation> observations_;
    QDateTime observed_at_;
    ServiceProbe probe_;
    ServiceBrowse browse_;
    bool browsing_{};
    QPushButton* browse_button_{};
    QPlainTextEdit* advertisements_{};
    QTimer poll_;
    std::size_t next_{};
    bool scanning_{}, manual_{true}, more_{};
    std::int64_t cursor_{};
    std::atomic_bool stop_assessment_{false};
    std::future<cve::Assessment> job_;
    QLabel *scan_status_{}, *assessment_status_{}, *provenance_{};
    QTableWidget *services_{}, *candidates_{};
    QLineEdit *vendor_{}, *product_{}, *version_{};
    QPushButton *scan_{}, *stop_{}, *evaluate_{}, *continue_{}, *research_{};
};
}
