// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "status_message.hpp"
#include "cve_db.hpp"
#include "cpe_db.hpp"
#include "cpe_match.hpp"
#include "source_detail_loader.hpp"
#include "operational_audit.hpp"
#include <functional>
#include <QWidget>
#include <QByteArray>
#include <QTimer>
#include <QElapsedTimer>
#include <QDateTime>
#include <future>
class QCheckBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTableWidget;
class QSpinBox;
class QNetworkAccessManager;
class QNetworkReply;
class QUrl;
namespace ks {
class CvePage : public QWidget {
public:
    enum class Catalog { cve, cpe, cpe_picker, match };
    explicit CvePage(const QString& path, QWidget* parent = nullptr, Catalog mode = Catalog::cve, const QString& dictionary_path = {}, const QString& settings_path = {});
    std::optional<identity::Product> selected_cpe() const;
    ~CvePage() override;
    void import_file(const QString& filename);
    bool show_cve(const QString& id);
    std::function<void(audit::Kind,std::int64_t)> operational_event;
    std::function<void(const audit::Receipt&)> import_receipt;
private:
    friend struct WindowTest;
    struct Result {
        enum class Kind { imported, searched } kind{Kind::searched};
        cve::Import imported;
        audit::Receipt receipt;
        cve::Search searched;
    };
    void set_busy(bool busy);
    void start_search(bool next);
    void start_detail();
    void start_import(QByteArray bytes, int offset, int count);
    void fetch();
    void begin_bulk(bool modified);
    void begin_sync(bool automatic);
    void sync_window(const QDateTime& start);
    void schedule_check();
    bool persist_auto_sync(bool enabled);
    void show_sync_schedule(const QDateTime& covered);
    QDateTime sync_target_, full_start_, last_covered_;
    QTimer schedule_timer_;
    QCheckBox* auto_sync_{};
    QSpinBox* sync_days_{};
    QLabel* sync_status_{};
    QString schedule_key_, settings_path_;
    bool automatic_run_{};
    qint64 sync_received_{}, sync_changed_{};
    void request_page(const QUrl& url, int offset, int count);
    void bulk_page();
    int request_wait_ms() const;
    bool retry_bulk_page(bool timeout, bool transient, qint64 retry_after, const QString& error);
    void end_bulk(const QString& message,StatusTone tone=StatusTone::notice);
    void complete();
    void show_search(const cve::Search& result);
    bool usable_for_import();
    QString path_, dictionary_path_;
    Catalog mode_;
    bool is_cpe() const {return mode_==Catalog::cpe||mode_==Catalog::cpe_picker;}
    bool is_match() const {return mode_==Catalog::match;}
    bool local_only() const {return mode_==Catalog::cpe_picker;}
    bool remote_available();
    QLabel *status_{}, *catalog_{};
    QLineEdit *term_{}, *remote_term_{};
    QSpinBox* offset_{};
    QPushButton *import_{}, *search_{}, *next_{}, *fetch_{}, *bulk_button_{}, *update_button_{}, *stop_button_{};
    QTableWidget* table_{};
    QPlainTextEdit* detail_{};
    SourceDetailLoader detail_loader_;
    QNetworkAccessManager* network_{};
    QNetworkReply* reply_{};
    QByteArray received_;
    bool timed_out_{}, too_large_{}, more_{}, busy_{};
    inline static QElapsedTimer request_clock_, retry_clock_;
    inline static int retry_delay_ms_{};
    inline static CvePage* active_remote_{};
    QTimer bulk_timer_;
    bool bulk_{}, stopping_{}, modified_{};
    int bulk_offset_{}, bulk_count_{500}, bulk_retries_{};
    QString modified_start_, modified_end_;
    QString active_term_, cursor_;
    std::future<Result> job_;
    QTimer poll_;
};
}
