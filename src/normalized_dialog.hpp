// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "normalized_event.hpp"
#include <QByteArray>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTemporaryFile>
#include <QVBoxLayout>

namespace ks {
// Local export helper: callers must first obtain explicit operator consent.
// QTemporaryFile supplies exclusive unique creation; normal errors remove the file.
inline QString write_normalized_export(const events::Event& event,const QString& directory) {
    if(!event.exportable())return {};
    const QFileInfo info(directory);if(!info.isDir()||info.isSymLink())return {};
    const auto text=events::json(event);const QByteArray bytes(text.data(),static_cast<qsizetype>(text.size()));
    QTemporaryFile file(QDir(directory).filePath(QStringLiteral("knetsentry-event-XXXXXX.json")));
    if(!file.open())return {};
    // Some Qt/Linux builds initially use O_TMPFILE; naming materializes the file.
    const auto path=file.fileName();
    if(path.isEmpty()||!file.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner)||file.write(bytes)!=bytes.size()||!file.flush())return {};
    file.close();if(file.error()!=QFileDevice::NoError)return {};
    file.setAutoRemove(false);return path;
}
// Formatting for display only; never parse through a floating-point JSON number.
inline QString normalized_preview_text(const QByteArray& bytes) {
    QByteArray formatted;bool quoted=false,escaped=false;int depth=0;
    const auto indent=[&]{formatted.append('\n');formatted.append(QByteArray(depth*2,' '));};
    for(const char c:bytes){
        if(quoted){formatted.append(c);if(escaped)escaped=false;else if(c=='\\')escaped=true;else if(c=='"')quoted=false;continue;}
        if(c=='"'){quoted=true;formatted.append(c);}
        else if(c=='{'){formatted.append(c);++depth;indent();}
        else if(c=='}'){if(depth>0)--depth;indent();formatted.append(c);}
        else if(c==','){formatted.append(c);indent();}
        else if(c==':'){formatted.append(": ");}
        else formatted.append(c);
    }
    return QString::fromUtf8(formatted);
}
// No automatic export. Unique new file in an explicitly selected directory,
// never overwrite a catalog, evidence file or configuration. No upload.
inline void show_normalized(QWidget* parent,const std::optional<events::Event>& event) {
    if(!event){QMessageBox::warning(parent,QStringLiteral("Normalized observation"),QStringLiteral("Selected evidence is unavailable or outside the supported mapping bounds."));return;}
    const auto text=events::json(*event);
    const QByteArray bytes(text.data(),static_cast<qsizetype>(text.size()));
    // Keep exact integer representation in the preview rather than round-tripping JSON through doubles.
    QDialog dialog(parent);dialog.setWindowTitle(QStringLiteral("OCSF-aligned normalized observation"));dialog.resize(920,620);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(event->exportable()?QStringLiteral("OCSF 1.4.0-aligned KnetSentry projection (mapping revision 1), not a fully conformant OCSF record. Retained evidence snapshot; no proof of compromise. Export creates a separate private file containing endpoint and provenance details only after explicit approval."):QStringLiteral("OCSF 1.4.0-aligned KnetSentry projection (mapping revision 1). Temporary or derived observation: preview only, no file export. DNS names and free-form protocol hints omitted. Unknown outcome is not success or failure."),&dialog);
    note->setTextFormat(Qt::PlainText);note->setWordWrap(true);layout->addWidget(note);
    auto* preview=new QPlainTextEdit(&dialog);preview->setObjectName(QStringLiteral("normalizedEventPreview"));preview->setReadOnly(true);preview->setPlainText(normalized_preview_text(bytes));layout->addWidget(preview,1);
    auto* export_button=new QPushButton(QStringLiteral("Export this normalized record..."),&dialog);export_button->setObjectName(QStringLiteral("exportNormalizedEvent"));export_button->setEnabled(event->exportable());layout->addWidget(export_button);
    QObject::connect(export_button,&QPushButton::clicked,&dialog,[&]{
        if(!event->exportable())return;
        if(QMessageBox::question(&dialog,QStringLiteral("Approve local event export"),QStringLiteral("Export the displayed retained summary? It may contain private network addresses, scoped identities and local evidence paths. Keep the resulting file private; no automatic retention or encryption applies."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;
        const auto dir=QFileDialog::getExistingDirectory(&dialog,QStringLiteral("Select private export directory"),QString{},QFileDialog::ShowDirsOnly);
        if(dir.isEmpty())return;
        const auto path=write_normalized_export(*event,dir);
        if(path.isEmpty()){QMessageBox::warning(&dialog,QStringLiteral("Export failed"),QStringLiteral("Could not create a complete private record in the selected directory."));return;}
        QMessageBox done(QMessageBox::Information,QStringLiteral("Local export completed"),QStringLiteral("Created a separate private record:\n")+path,QMessageBox::Ok,&dialog);done.setTextFormat(Qt::PlainText);done.exec();
    });
    auto* close=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(close);QObject::connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);dialog.exec();
}
}
