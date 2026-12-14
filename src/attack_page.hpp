// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "attack_db.hpp"
#include "source_detail_loader.hpp"
#include "operational_audit.hpp"
#include <functional>
#include <QWidget>
#include <QTimer>
#include <future>
#include <memory>
class QComboBox;
class QLineEdit;
class QCheckBox;
class QLabel;
class QPushButton;
class QTableWidget;
class QPlainTextEdit;
class QNetworkAccessManager;
class QNetworkReply;
class QTemporaryFile;
namespace ks {
class AttackPage final : public QWidget {
public:
    explicit AttackPage(const QString& path, QWidget* parent=nullptr);
    ~AttackPage() override;
    void import_file(const QString& file);
    void show_technique(const QString& id);
    std::function<void(audit::Kind,std::int64_t)> operational_event;
    std::function<void(const audit::Receipt&)> import_receipt;
private:
    struct Result { enum class Kind { imported, searched } kind{Kind::searched}; attack::Import imported; audit::Receipt receipt; attack::Search searched; std::string error; };
    QString domain() const;
    bool writable();
    void busy(bool value);
    void search(bool next=false);
    void detail();
    void download();
    void drain();
    void finish_download();
    void start_import(const QString& file,const std::string& version);
    void finish();
    void clear_results();
    QString path_, cursor_, pending_technique_, active_term_, active_type_, active_domain_;
    bool active_historical_{}, more_{}, busy_{}, stopped_{}, failed_{};
    QComboBox *domain_{}, *type_{};
    QLineEdit* term_{};
    QCheckBox* historical_{};
    QLabel *status_{}, *catalog_{};
    QPushButton *import_{}, *download_{}, *stop_button_{}, *search_{}, *next_{};
    QTableWidget* table_{};
    QPlainTextEdit* detail_{};
    SourceDetailLoader detail_loader_;
    QNetworkAccessManager* network_{};
    QNetworkReply* reply_{};
    std::unique_ptr<QTemporaryFile> file_;
    std::shared_ptr<std::atomic_bool> stop_;
    std::future<Result> job_;
    QTimer poll_, deadline_;
};
}
