// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "cve_db.hpp"
#include <QWidget>
#include <QByteArray>
#include <QTimer>
#include <QElapsedTimer>
#include <future>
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
    explicit CvePage(const QString& path, QWidget* parent = nullptr);
    ~CvePage() override;
    void import_file(const QString& filename);
    bool show_cve(const QString& id);
private:
    friend struct WindowTest;
    struct Result {
        enum class Kind { imported, searched, detail } kind{Kind::searched};
        cve::Import imported;
        cve::Search searched;
        std::string detail, error;
    };
    void set_busy(bool busy);
    void start_search(bool next);
    void start_detail();
    void start_import(QByteArray bytes, int offset, int count);
    void fetch();
    void begin_bulk(bool modified);
    void request_page(const QUrl& url, int offset, int count);
    void bulk_page();
    int request_wait_ms() const;
    bool retry_bulk_page(bool timeout, bool transient, qint64 retry_after, const QString& error);
    void end_bulk(const QString& message);
    void complete();
    void show_search(const cve::Search& result);
    bool usable_for_import();
    QString path_;
    QLabel *status_{}, *catalog_{};
    QLineEdit *term_{}, *remote_term_{};
    QSpinBox* offset_{};
    QPushButton *import_{}, *search_{}, *next_{}, *fetch_{}, *bulk_button_{}, *update_button_{}, *stop_button_{};
    QTableWidget* table_{};
    QPlainTextEdit* detail_{};
    QNetworkAccessManager* network_{};
    QNetworkReply* reply_{};
    QByteArray received_;
    bool timed_out_{}, too_large_{}, more_{}, busy_{};
    QElapsedTimer request_clock_, retry_clock_;
    int retry_delay_ms_{};
    QTimer bulk_timer_;
    bool bulk_{}, stopping_{}, modified_{};
    int bulk_offset_{}, bulk_count_{500}, bulk_retries_{};
    QString modified_start_, modified_end_;
    QString active_term_, cursor_;
    std::future<Result> job_;
    QTimer poll_;
};
}
