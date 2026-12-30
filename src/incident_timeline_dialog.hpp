// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage.hpp"
#include "alert_history.hpp"
#include "audit_dialog.hpp"
#include "playbook_registry.hpp"
#include "response_actions.hpp"
#include "sigma_model.hpp"
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QHeaderView>
#include <QVBoxLayout>
namespace ks {
inline void show_incident_timeline(QWidget* parent,Storage& storage,const HistoryRow& incident) {
    QDialog dialog(parent);dialog.setObjectName(QStringLiteral("incidentTimelineDialog"));
    dialog.setWindowTitle(QStringLiteral("Incident timeline and analyst notes"));dialog.resize(1150,760);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Timeline entries merge lifecycle transitions, analyst notes, evidence associations and case-field edits, newest first. Automatic events are operator actions attributed by UTC and journal kind; note authors are analyst claims, pre-filled from the case owner and editable per note. Notes are multi-line UTF-8 up to 2048 bytes (newlines only among control characters) and can be deleted with confirmation; deletion is journaled and never touches evidence associations or other timeline entries. Case-field edits record previous and new values from schema v4 forward; earlier edits are not reconstructable. Up to 128 notes and 256 most recent case-edit events per incident; transition history retains its existing 64 entries. Timeline features never modify evidence references."),&dialog);
    note->setWordWrap(true);note->setTextFormat(Qt::PlainText);layout->addWidget(note);
    auto* status=new QLabel(&dialog);status->setWordWrap(true);status->setTextFormat(Qt::PlainText);status->setObjectName(QStringLiteral("incidentTimelineStatus"));layout->addWidget(status);
    auto* compose_row=new QHBoxLayout;layout->addLayout(compose_row);
    auto* author_edit=new QLineEdit(QString::fromStdString(incident.owner),&dialog);author_edit->setObjectName(QStringLiteral("incidentNoteAuthor"));author_edit->setMaxLength(static_cast<int>(incident_note_author_limit));author_edit->setPlaceholderText(QStringLiteral("Author handle (empty = unattributed)"));
    compose_row->addWidget(new QLabel(QStringLiteral("Author"),&dialog));compose_row->addWidget(author_edit);
    auto* add_note=new QPushButton(QStringLiteral("Add note"),&dialog);add_note->setObjectName(QStringLiteral("incidentNoteAdd"));compose_row->addWidget(add_note);compose_row->addStretch(1);
    auto* body_edit=new QPlainTextEdit(&dialog);body_edit->setObjectName(QStringLiteral("incidentNoteBody"));body_edit->setPlaceholderText(QStringLiteral("Analyst note (multi-line, up to 2048 bytes)"));body_edit->setMaximumHeight(90);layout->addWidget(body_edit);
    auto* table=new QTableWidget(0,3,&dialog);table->setObjectName(QStringLiteral("incidentTimelineTable"));
    table->setHorizontalHeaderLabels({QStringLiteral("UTC"),QStringLiteral("Kind"),QStringLiteral("Summary")});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->setAlternatingRowColors(true);table->horizontalHeader()->setStretchLastSection(true);
    layout->addWidget(table,1);
    auto* details=new QPlainTextEdit(&dialog);details->setReadOnly(true);details->setMaximumHeight(110);details->setObjectName(QStringLiteral("incidentTimelineDetails"));layout->addWidget(details);
    auto* controls=new QHBoxLayout;layout->addLayout(controls);
    auto* delete_note=new QPushButton(QStringLiteral("Delete selected note..."),&dialog);delete_note->setObjectName(QStringLiteral("incidentNoteDelete"));controls->addWidget(delete_note);controls->addStretch(1);
    auto* close=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(close);
    std::vector<TimelineEntry> entries;
    const auto playbook_title=[&](const std::string& key){
        if(const auto* definition=find_playbook(key))return QString::fromLatin1(definition->title);
        return QStringLiteral("%1 (no longer in registry)").arg(QString::fromStdString(key));
    };
    const auto entry_summary=[&](const TimelineEntry& entry){
        switch(entry.kind){
        case TimelineKind::transition:return QString::fromLatin1(incident_state_title(entry.state));
        case TimelineKind::note:{QString author=entry.author.empty()?QStringLiteral("unattributed"):QString::fromStdString(entry.author);
            auto first_line=QString::fromStdString(entry.body).section(QLatin1Char('\n'),0,0);
            if(first_line.size()>80)first_line=first_line.left(80)+QStringLiteral("...");
            return author+QStringLiteral(" · ")+first_line;}
        case TimelineKind::evidence_association:{QString text=QString::fromLatin1(incident_evidence_kind_title(entry.evidence_kind))+QStringLiteral(" ")+QString::fromStdString(entry.segment);
            if(entry.evidence_kind==EvidenceKind::packet_record)text+=QStringLiteral(" ordinal %1").arg(QString::number(static_cast<qlonglong>(entry.ordinal)));
            return text;}
        case TimelineKind::case_fields_updated:return QString::fromStdString(entry.summary);
        case TimelineKind::playbook_started:return QStringLiteral("Started: ")+playbook_title(entry.playbook);
        case TimelineKind::playbook_step:return QStringLiteral("Step %1 checked · %2").arg(QString::number(static_cast<qlonglong>(entry.step+1)),playbook_title(entry.playbook));
        case TimelineKind::response_action:{const auto* definition=find_response_action(entry.action);
            return QStringLiteral("%1 · %2 · %3").arg(definition?QString::fromLatin1(definition->title):QString::fromStdString(entry.action),QString::fromStdString(entry.target),QString::fromLatin1(response_outcome_title(entry.outcome)));}
        }
        return QStringLiteral("Unknown");
    };
    const auto refresh=[&]{
        entries.clear();table->clearSelection();table->setCurrentItem(nullptr);details->clear();
        std::string error;const auto path=storage.alert_history_path();
        if(path.isEmpty())error="History storage unavailable";else if(QFileInfo::exists(path))entries=read_incident_timeline(path.toUtf8().toStdString(),incident.key,error);
        table->setRowCount(static_cast<int>(entries.size()));
        for(std::size_t i=0;i<entries.size();++i){const auto& entry=entries[i];
            const QStringList cells{audit_time(entry.at_ms),QString::fromLatin1(incident_timeline_kind_title(entry.kind)),entry_summary(entry)};
            for(int c=0;c<cells.size();++c)table->setItem(static_cast<int>(i),c,new QTableWidgetItem(cells.at(c)));
        }
        table->resizeColumnsToContents();delete_note->setEnabled(false);
        if(!error.empty())status->setText(QString::fromStdString(error));
    };
    const auto selection=[&]{
        const int idx=table->currentRow();const bool have=idx>=0&&static_cast<std::size_t>(idx)<entries.size();
        delete_note->setEnabled(have&&entries[static_cast<std::size_t>(idx)].kind==TimelineKind::note);
        if(!have){details->clear();return;}
        const auto& entry=entries[static_cast<std::size_t>(idx)];
        QString text=QString::fromLatin1(incident_timeline_kind_title(entry.kind))+QStringLiteral("\nUTC: ")+audit_time(entry.at_ms);
        switch(entry.kind){
        case TimelineKind::transition:text+=QStringLiteral("\nState: ")+QString::fromLatin1(incident_state_title(entry.state))+QStringLiteral("\nSequence: ")+QString::number(static_cast<qlonglong>(entry.sequence));break;
        case TimelineKind::note:text+=QStringLiteral("\nAuthor: ")+(entry.author.empty()?QStringLiteral("unattributed"):QString::fromStdString(entry.author))+QStringLiteral("\nSequence: ")+QString::number(static_cast<qlonglong>(entry.sequence))+QStringLiteral("\n\n")+QString::fromStdString(entry.body);break;
        case TimelineKind::evidence_association:text+=QStringLiteral("\nKind: ")+QString::fromLatin1(incident_evidence_kind_title(entry.evidence_kind))+QStringLiteral("\nSegment: ")+QString::fromStdString(entry.segment)+(entry.evidence_kind==EvidenceKind::packet_record?QStringLiteral("\nOrdinal: ")+QString::number(static_cast<qlonglong>(entry.ordinal)):QString{});break;
        case TimelineKind::case_fields_updated:text+=QStringLiteral("\nSequence: ")+QString::number(static_cast<qlonglong>(entry.sequence))+QStringLiteral("\n\n")+QString::fromStdString(entry.summary);break;
        case TimelineKind::playbook_started:text+=QStringLiteral("\nPlaybook: ")+playbook_title(entry.playbook)+QStringLiteral("\nKey: ")+QString::fromStdString(entry.playbook);break;
        case TimelineKind::playbook_step:text+=QStringLiteral("\nPlaybook: ")+playbook_title(entry.playbook)+QStringLiteral("\nStep: ")+QString::number(static_cast<qlonglong>(entry.step+1))+QStringLiteral("\nKey: ")+QString::fromStdString(entry.playbook);break;
        case TimelineKind::response_action:{const auto* definition=find_response_action(entry.action);
            text+=QStringLiteral("\nAction: ")+(definition?QString::fromLatin1(definition->title):QString::fromStdString(entry.action))+QStringLiteral("\nTarget: ")+QString::fromStdString(entry.target)+QStringLiteral("\nOutcome: ")+QString::fromLatin1(response_outcome_title(entry.outcome))+QStringLiteral("\nSequence: ")+QString::number(static_cast<qlonglong>(entry.sequence));
            if(!entry.detail.empty())text+=QStringLiteral("\n\n")+QString::fromStdString(entry.detail);
            break;}
        }
        details->setPlainText(text);
    };
    QObject::connect(table,&QTableWidget::itemSelectionChanged,&dialog,selection);
    QObject::connect(add_note,&QPushButton::clicked,&dialog,[&]{
        auto body_text=body_edit->toPlainText();
        body_text.replace(QStringLiteral("\r\n"),QStringLiteral("\n"));body_text.replace(QStringLiteral("\r"),QStringLiteral("\n"));
        const auto body=body_text.toStdString(),author=author_edit->text().toStdString();
        if(!sigma::valid_multiline_text(body,incident_note_body_limit)){status->setText(QStringLiteral("Note body must be UTF-8 up to 2048 bytes; only newlines are allowed among control characters."));return;}
        if(!sigma::valid_text(author,incident_note_author_limit,true)){status->setText(QStringLiteral("Author must be single-line UTF-8 up to 64 bytes."));return;}
        std::string error;
        if(!add_incident_note(storage.alert_history_path(true).toUtf8().toStdString(),incident.key,author,body,QDateTime::currentMSecsSinceEpoch(),error)){status->setText(QString::fromStdString(error));return;}
        storage.audit_event(audit::Kind::incident_note_added,incident.key);
        body_edit->clear();status->setText(QStringLiteral("Note added to the investigation history."));refresh();
    });
    QObject::connect(delete_note,&QPushButton::clicked,&dialog,[&]{
        const int idx=table->currentRow();if(idx<0||static_cast<std::size_t>(idx)>=entries.size())return;
        const auto target=entries[static_cast<std::size_t>(idx)];
        if(target.kind!=TimelineKind::note){status->setText(QStringLiteral("Only analyst notes can be deleted; other timeline entries are retained history."));return;}
        if(QMessageBox::question(&dialog,QStringLiteral("Delete note"),QStringLiteral("Delete this analyst note from the investigation history? The deletion is journaled; evidence associations and other entries are not touched."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;
        std::string error;
        if(!delete_incident_note(storage.alert_history_path(true).toUtf8().toStdString(),incident.key,target.sequence,error)){status->setText(QString::fromStdString(error));return;}
        storage.audit_event(audit::Kind::incident_note_deleted,incident.key);
        status->setText(QStringLiteral("Note deleted; the deletion is recorded in the operational journal."));refresh();
    });
    QObject::connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    refresh();dialog.exec();
}
}
