// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "local_log_store.hpp"
#include "storage.hpp"
#include "keyboard_navigation.hpp"
#include "table_copy_menu.hpp"
#include <QComboBox>
#include <QCryptographicHash>
#include <QDateTime>
#include <QTimeZone>
#include <QHBoxLayout>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <map>
#ifdef Q_OS_UNIX
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
namespace ks {
inline void show_local_logs(QWidget* parent,Storage& storage){
    QDialog dialog(parent);dialog.setObjectName(QStringLiteral("localLogDialog"));dialog.setWindowTitle(QStringLiteral("Authorized local log imports"));auto* layout=new QVBoxLayout(&dialog);
    auto* notice=new QLabel(QStringLiteral("File-only research. Sender, timestamp, priority and outcome are unverified source claims; no identity or compromise conclusion. No listener, collector, automatic import or network request. Retain only minimized headers / explicit endpoint outcome fields, source label and SHA-256 receipts. 30 days by import time / 4096 rows; full batches refused at capacity. Hashes are not signatures and may reveal known input by comparison."),&dialog);
    notice->setTextFormat(Qt::PlainText);notice->setWordWrap(true);layout->addWidget(notice);
    auto* controls=new QHBoxLayout;auto* format=new QComboBox(&dialog);format->addItems({QStringLiteral("RFC 5424 subset"),QStringLiteral("RFC 3164 subset"),QStringLiteral("Endpoint security TSV v1")});controls->addWidget(format);
    auto* scope=new QLineEdit(&dialog);scope->setMaxLength(64);scope->setPlaceholderText(QStringLiteral("Operator source label (e.g. lab-router)"));controls->addWidget(scope,1);
    auto* choose=new QPushButton(QStringLiteral("Choose file and preview..."),&dialog);controls->addWidget(choose);layout->addLayout(controls);
    auto* status=new QLabel(&dialog);status->setTextFormat(Qt::PlainText);status->setWordWrap(true);layout->addWidget(status);
    auto* table=new QTableWidget(&dialog);table->setObjectName(QStringLiteral("localLogTable"));table->setColumnCount(9);table->setHorizontalHeaderLabels({QStringLiteral("ID / line"),QStringLiteral("Source label"),QStringLiteral("Format"),QStringLiteral("Reported time"),QStringLiteral("Sender claim"),QStringLiteral("Application claim"),QStringLiteral("Kind"),QStringLiteral("Outcome claim"),QStringLiteral("PRI")});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->horizontalHeader()->setStretchLastSection(true);install_table_copy_menu(table);layout->addWidget(table,2);
    auto* detail=new QPlainTextEdit(&dialog);detail->setReadOnly(true);layout->addWidget(detail,1);
    auto* buttons=new QHBoxLayout;auto* refresh=new QPushButton(QStringLiteral("History / newest"),&dialog);auto* older=new QPushButton(QStringLiteral("Older"),&dialog);auto* retain=new QPushButton(QStringLiteral("Approve retention of preview..."),&dialog);auto* discard=new QPushButton(QStringLiteral("Discard preview"),&dialog);auto* clear=new QPushButton(QStringLiteral("Clear retained logs..."),&dialog);
    for(auto* b:{refresh,older,retain,discard,clear})buttons->addWidget(b);
    layout->addLayout(buttons);
    auto* close=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(close);QObject::connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    std::vector<logs::Stored> rows;bool preview=false,more=false;
    const auto q=[](const std::string& s){return QString::fromStdString(s);};
    const auto utc=[](std::int64_t t){return QDateTime::fromMSecsSinceEpoch(t,QTimeZone::utc()).toString(Qt::ISODateWithMs);};
    const auto render=[&]{
        table->setRowCount(0);detail->clear();
        for(const auto& r:rows){const auto& v=r.record;const int i=table->rowCount();table->insertRow(i);
            const QStringList cells{QString::number(static_cast<qlonglong>(preview?static_cast<std::int64_t>(v.line):r.id)),q(r.scope),QString::fromLatin1(logs::title(v.format)),q(v.reported),q(v.sender),q(v.application),QString::fromLatin1(logs::title(v.kind)),QString::fromLatin1(logs::title(v.outcome)),v.priority<0?QStringLiteral("—"):QString::number(v.priority)};
            for(int c=0;c<cells.size();++c)table->setItem(i,c,new QTableWidgetItem(cells[c]));}
        table->resizeColumnsToContents();older->setEnabled(!preview&&more);retain->setEnabled(preview&&!rows.empty());discard->setEnabled(preview);clear->setEnabled(!preview);choose->setEnabled(!preview);refresh->setEnabled(!preview);scope->setEnabled(!preview);format->setEnabled(!preview);
    };
    const auto load=[&](std::int64_t before){
        preview=false;more=false;rows.clear();const auto path=storage.local_log_path();
        if(path.isEmpty())status->setText(QStringLiteral("Local log store unavailable"));
        else if(!QFileInfo::exists(path))status->setText(QStringLiteral("No retained local logs"));
        else{auto page=logs::read(path.toUtf8().toStdString(),before,QDateTime::currentMSecsSinceEpoch());more=page.more;rows=std::move(page.rows);status->setText(page.error.empty()?QStringLiteral("%1 retained rows · %2 · not authenticated").arg(static_cast<qulonglong>(rows.size())).arg(more?QStringLiteral("more available"):QStringLiteral("end of page set")):q(page.error));}
        render();
    };
    QObject::connect(table,&QTableWidget::itemSelectionChanged,&dialog,[&]{
        const auto i=table->currentRow();detail->clear();if(i<0||table->selectedItems().isEmpty()||static_cast<std::size_t>(i)>=rows.size())return;
        const auto& r=rows[static_cast<std::size_t>(i)];const auto& v=r.record;
        detail->setPlainText(QStringLiteral("Unverified source label and sender claim. No authenticated device binding.\nReported timestamp: %1\nInterpreted UTC: %2\nImport UTC: %3\nOriginal file SHA-256: %4 (%5 bytes), line %6\nRecord SHA-256: %7, occurrence %8\nRaw message, structured data, process IDs and account/path details not retained. Syslog priority is source-reported, not device risk or attack evidence.")
            .arg(q(v.reported),v.event_ms?utc(*v.event_ms):QStringLiteral("Unavailable / ambiguous"),preview?QStringLiteral("Not retained"):utc(r.imported),q(r.file_digest))
            .arg(static_cast<qlonglong>(r.file_bytes)).arg(static_cast<qulonglong>(v.line)).arg(q(r.record_digest)).arg(r.occurrence));
    });
    QObject::connect(refresh,&QPushButton::clicked,&dialog,[&]{load(0);});QObject::connect(older,&QPushButton::clicked,&dialog,[&]{if(!rows.empty()&&!preview)load(rows.back().id);});QObject::connect(discard,&QPushButton::clicked,&dialog,[&]{load(0);});
    QObject::connect(choose,&QPushButton::clicked,&dialog,[&]{
        const auto label=scope->text().toStdString();if(!logs::label_ok(label)||label=="-"){status->setText(QStringLiteral("Enter a 1–64 character source label using ASCII letters, digits, dots, underscores, colons or hyphens"));return;}
        const auto path=QFileDialog::getOpenFileName(&dialog,QStringLiteral("Choose an authorized regular local log export"));if(path.isEmpty())return;
        const QFileInfo info(path);if(info.isSymLink()||!info.isFile()||info.size()<=0||info.size()>static_cast<qint64>(logs::file_limit)){status->setText(QStringLiteral("Refused: select a regular, non-symlink file up to 1 MiB"));return;}
        const auto original_size=info.size();const auto original_modified=info.lastModified();
        QFile file(path);
#ifdef Q_OS_UNIX
        const auto native=QFile::encodeName(path);const int fd=::open(native.constData(),O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
        struct stat opened{};
        if(fd<0){status->setText(QStringLiteral("Cannot safely read selected file"));return;}
        if(::fstat(fd,&opened)!=0||!S_ISREG(opened.st_mode)||opened.st_size!=original_size||!file.open(fd,QIODevice::ReadOnly,QFileDevice::AutoCloseHandle)){
            ::close(fd);status->setText(QStringLiteral("Refused: input is no longer a matching regular file"));return;
        }
#else
        if(!file.open(QIODevice::ReadOnly)){status->setText(QStringLiteral("Cannot read selected file"));return;}
#endif
        const auto bytes=file.read(static_cast<qint64>(logs::file_limit)+1);const QFileInfo after(path);
        if(file.error()!=QFileDevice::NoError||!file.atEnd()||bytes.size()!=original_size||after.isSymLink()||!after.isFile()||after.size()!=original_size||after.lastModified()!=original_modified){status->setText(QStringLiteral("Refused: input changed, oversized or read incomplete"));return;}
        const auto parsed=logs::parse(std::string_view(bytes.constData(),static_cast<std::size_t>(bytes.size())),static_cast<logs::Format>(format->currentIndex()+1));
        if(!parsed.error.empty()){status->setText(QStringLiteral("Preview rejected: %1 (line %2). Nothing retained.").arg(q(parsed.error)).arg(static_cast<qulonglong>(parsed.error_line)));return;}
        const auto digest=QCryptographicHash::hash(bytes,QCryptographicHash::Sha256).toHex().toStdString();
        const auto lines=bytes.split('\n');std::map<std::string,unsigned> occurrences;std::vector<logs::Stored> staged;
        for(const auto& v:parsed.rows){auto line=lines.at(static_cast<qsizetype>(v.line-1));if(line.endsWith('\r'))line.chop(1);const auto key=QCryptographicHash::hash(line,QCryptographicHash::Sha256).toHex().toStdString();
            staged.push_back({v,label,digest,key,0,0,static_cast<std::int64_t>(bytes.size()),++occurrences[key]});}
        rows=std::move(staged);preview=true;more=false;render();status->setText(QStringLiteral("Preview: %1 minimized records in memory only. Discard or separately approve retention.").arg(static_cast<qulonglong>(rows.size())));
    });
    QObject::connect(retain,&QPushButton::clicked,&dialog,[&]{
        if(!preview||rows.empty())return;
        if(QMessageBox::question(&dialog,QStringLiteral("Approve local log retention"),QStringLiteral("Retain the displayed minimized source claims and SHA-256 file/record digests on local disk for up to 30 days? Matching record bytes and occurrence within this source label/format are deduplicated. Identical events from separate exports may collapse. No raw log text is copied."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;
        const auto now=QDateTime::currentMSecsSinceEpoch();for(auto& r:rows)r.imported=now;
        const auto result=logs::retain(storage.local_log_path(true).toUtf8().toStdString(),rows,now);
        if(!result.error.empty()){storage.audit_event(audit::Kind::local_log_refused);status->setText(q(result.error));return;}
        storage.audit_event(audit::Kind::local_log_retained,result.added);
        load(0);status->setText(QStringLiteral("Retained %1 new records; %2 duplicates skipped. ").arg(result.added).arg(result.duplicate)+status->text());
    });
    QObject::connect(clear,&QPushButton::clicked,&dialog,[&]{
        if(preview)return;
        if(QMessageBox::question(&dialog,QStringLiteral("Clear retained local logs"),QStringLiteral("Permanently remove retained local log summaries and their receipts? Source files and other stores are unchanged. Not secure erasure."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;
        const auto path=storage.local_log_path();if(path.isEmpty()||(QFileInfo::exists(path)&&(storage.local_log_path(true).isEmpty()||!logs::clear(path.toUtf8().toStdString())))){status->setText(QStringLiteral("Deletion refused or unavailable"));return;}storage.audit_event(audit::Kind::local_log_cleared);load(0);
    });
    dialog.resize(1160,700);prepare_accessible_dialog(&dialog);load(0);dialog.exec();
}
}
