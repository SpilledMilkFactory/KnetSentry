// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "cve_db.hpp"
#include "status_message.hpp"
#include "keyboard_navigation.hpp"
#include <QDialog>
#include <QPushButton>
#include <QVBoxLayout>
#include <QTimer>
#include <future>
#include <chrono>
namespace ks {
inline void show_remediation(QWidget* parent,const QString& path,const QString& id,const QString& context) {
    QDialog dialog(parent); dialog.setWindowTitle(QStringLiteral("Evidence-supported remediation research — ")+id); dialog.resize(900,650);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(&dialog); note->setWordWrap(true);
    status_message(note,StatusTone::warning,QStringLiteral("Research only — applicability must be verified. No network requests or device changes. Reference addresses are plain text, not automatically opened.")); layout->addWidget(note);
    auto* text=new QPlainTextEdit(&dialog);text->setObjectName(QStringLiteral("remediationEvidence"));text->setReadOnly(true);layout->addWidget(text,1);
    auto* state=new QLabel(&dialog);state->setObjectName(QStringLiteral("remediationStatus"));state->setWordWrap(true);layout->addWidget(state);
    status_message(state,StatusTone::notice,QStringLiteral("Reading selected local CVE…"));
    auto* close=new QPushButton(QStringLiteral("Close"),&dialog);layout->addWidget(close);QObject::connect(close,&QPushButton::clicked,&dialog,&QDialog::accept);
    auto job=std::async(std::launch::async,[p=path.toStdString(),i=id.toStdString()]{return cve::remediation(p,i);});
    QTimer timer; QObject::connect(&timer,&QTimer::timeout,&dialog,[&]{
        if(job.wait_for(std::chrono::seconds(0))!=std::future_status::ready)return;
        timer.stop();
        const auto result=job.get();
        if(!result.error.empty()){status_message(state,StatusTone::error,QStringLiteral("Local remediation research failed: ")+QString::fromStdString(result.error));return;}
        text->setPlainText(context+QStringLiteral("\n\n")+QString::fromStdString(result.text));
        status_message(state,StatusTone::success,QStringLiteral("Local source evidence loaded — no applicability or remediation confirmed."));
    });timer.start(30);prepare_accessible_dialog(&dialog);dialog.exec();timer.stop();
    // A closed view discards results. The single read-only lookup has a bounded SQLite deadline.
    if(job.valid())job.wait();
}
}
