// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage.hpp"
#include "incident_report.hpp"
#include "status_message.hpp"
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QMessageBox>
#include <QTemporaryFile>
namespace ks {
// Incident report export: explicit per-export operator consent, an explicitly chosen
// private directory, two new unique files (JSON + Markdown) with owner-only permissions,
// all-or-nothing creation, and an operational journal entry on success. No upload, no
// encryption, no automatic retention; the report reflects the retained state at export
// time and any read failure refuses the whole export (fail closed).
struct ReportFiles { QString json_path, markdown_path; };
// File creation only; callers must first obtain explicit operator consent and gather
// the input through report::gather. Exposed separately so tests can exercise the exact
// writer used by the interactive flow.
inline ReportFiles write_incident_report_files(const report::Input& input,const QString& directory) {
    ReportFiles result;
    const QFileInfo info(directory);
    if(!info.isDir()||info.isSymLink()||input.row.key<=0||input.generated_ms<=0)return result;
    const auto write_one=[&](const QString& pattern,const std::string& text,QString& path){
        QTemporaryFile file(QDir(directory).filePath(pattern));
        if(!file.open())return false;
        path=file.fileName();
        if(path.isEmpty()||!file.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner))return false;
        const QByteArray bytes(text.data(),static_cast<qsizetype>(text.size()));
        if(file.write(bytes)!=bytes.size()||!file.flush())return false;
        file.close();
        if(file.error()!=QFileDevice::NoError)return false;
        file.setAutoRemove(false);
        return true;
    };
    if(!write_one(QStringLiteral("knetsentry-incident-report-XXXXXX.json"),report::json(input),result.json_path))return {};
    if(!write_one(QStringLiteral("knetsentry-incident-report-XXXXXX.md"),report::markdown(input),result.markdown_path)){
        QFile::remove(result.json_path);
        return {};
    }
    return result;
}
inline void export_incident_report(QWidget* parent,Storage& storage,std::int64_t key,QLabel* status) {
    if(key<=0||!status)return;
    const auto prompt=QStringLiteral("Export a full report for incident #%1 as two new private files (JSON and Markdown) in a directory you choose? The report reflects the retained state at export time and contains the case fields (including owner and description), the original alert endpoints and session identity, evidence segment names with association-time integrity digests, analyst note authors and bodies, playbook progress, response history and the unified timeline. Private IPs, local paths and scoped identity claims may be included. Files are created with owner-only permissions; no upload, encryption or automatic retention applies, and a successful export is recorded in the operational journal. Keep the resulting files private.").arg(QString::number(static_cast<qlonglong>(key)));
    if(QMessageBox::question(parent,QStringLiteral("Approve incident report export"),prompt,QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;
    const auto directory=QFileDialog::getExistingDirectory(parent,QStringLiteral("Select private export directory"),QString{},QFileDialog::ShowDirsOnly);
    if(directory.isEmpty())return;
    const auto path=storage.alert_history_path();
    if(path.isEmpty()||!QFileInfo::exists(path)){status_message(status,StatusTone::error,QStringLiteral("Report refused: history storage unavailable."));return;}
    report::Input input;
    std::string error;
    if(!report::gather(path.toUtf8().toStdString(),key,input,error)){
        status_message(status,StatusTone::error,QStringLiteral("Report refused: ")+QString::fromStdString(error));
        return;
    }
    input.generated_ms=QDateTime::currentMSecsSinceEpoch();
    const auto files=write_incident_report_files(input,directory);
    if(files.json_path.isEmpty()||files.markdown_path.isEmpty()){
        status_message(status,StatusTone::error,QStringLiteral("Export refused: unable to create both complete private files in the selected directory."));
        return;
    }
    storage.audit_event(audit::Kind::incident_report_exported,key);
    status_message(status,StatusTone::success,QStringLiteral("Incident report exported (recorded in the operational journal):\n%1\n%2").arg(files.json_path,files.markdown_path));
}
}
