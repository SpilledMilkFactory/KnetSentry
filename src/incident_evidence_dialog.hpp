// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage.hpp"
#include "alert_history.hpp"
#include "audit_dialog.hpp"
#include <QDialog>
#include <QDialogButtonBox>
#include <QComboBox>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>
#include <QHeaderView>
#include <QVBoxLayout>
namespace ks {
inline void show_incident_evidence(QWidget* parent,Storage& storage,const HistoryRow& incident) {
    QDialog dialog(parent);dialog.setObjectName(QStringLiteral("incidentEvidenceDialog"));
    dialog.setWindowTitle(QStringLiteral("Incident evidence associations"));dialog.resize(1150,680);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Evidence associations link this incident to original packet records (completed-capture segment plus session-relative packet ordinal) and segment artifacts (whole finalized PCAP files). Each association retains provenance (segment, ordinal, UTC added) and an integrity snapshot taken at association time: SHA-256 digest, byte count, last-check state and protection as retained then; No baseline retained is recorded honestly when absent. Snapshots are not live surveillance and survive later baseline forgetfulness; recheck live state in the operational audit dialog. Any segment named by an association of an open or investigating incident is held from automatic raw deletion; resolving the incident or removing the association releases the hold. Associations never modify or delete evidence bytes; removal is explicit, confirmed and journaled. At most 64 associations per incident; deleting the incident row removes its associations. Ordinals are session-relative claims, not verified packet identity, and provenance suggestions are retained claims, not verified linkage."),&dialog);
    note->setWordWrap(true);note->setTextFormat(Qt::PlainText);layout->addWidget(note);
    auto* status=new QLabel(&dialog);status->setWordWrap(true);status->setTextFormat(Qt::PlainText);status->setObjectName(QStringLiteral("incidentEvidenceStatus"));layout->addWidget(status);
    auto* suggest_row=new QHBoxLayout;layout->addLayout(suggest_row);
    auto* session_label=new QLabel(QStringLiteral("Incident session %1").arg(QString::fromStdString(incident.session)),&dialog);suggest_row->addWidget(session_label);
    auto* suggest=new QPushButton(QStringLiteral("Suggest segment from capture provenance..."),&dialog);suggest->setObjectName(QStringLiteral("incidentEvidenceSuggest"));suggest_row->addWidget(suggest);
    suggest_row->addStretch(1);
    auto* input_row=new QHBoxLayout;layout->addLayout(input_row);
    auto* kind=new QComboBox(&dialog);kind->setObjectName(QStringLiteral("incidentEvidenceKind"));kind->addItems({QStringLiteral("Packet record"),QStringLiteral("Segment artifact")});
    auto* segment_edit=new QLineEdit(&dialog);segment_edit->setObjectName(QStringLiteral("incidentEvidenceSegment"));segment_edit->setPlaceholderText(QStringLiteral("capture-<uuid>.pcap"));
    auto* ordinal_label=new QLabel(QStringLiteral("Ordinal"),&dialog);
    auto* ordinal=new QSpinBox(&dialog);ordinal->setObjectName(QStringLiteral("incidentEvidenceOrdinal"));ordinal->setRange(1,2147483647);
    auto* associate=new QPushButton(QStringLiteral("Associate"),&dialog);associate->setObjectName(QStringLiteral("incidentEvidenceAssociate"));
    input_row->addWidget(kind);input_row->addWidget(segment_edit,1);input_row->addWidget(ordinal_label);input_row->addWidget(ordinal);input_row->addWidget(associate);
    auto* table=new QTableWidget(0,5,&dialog);table->setObjectName(QStringLiteral("incidentEvidenceTable"));
    table->setHorizontalHeaderLabels({QStringLiteral("Kind"),QStringLiteral("Segment"),QStringLiteral("Ordinal"),QStringLiteral("Added UTC"),QStringLiteral("Integrity snapshot at association")});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->setAlternatingRowColors(true);table->horizontalHeader()->setStretchLastSection(true);
    layout->addWidget(table,1);
    auto* details=new QPlainTextEdit(&dialog);details->setReadOnly(true);details->setMaximumHeight(96);details->setObjectName(QStringLiteral("incidentEvidenceDetails"));layout->addWidget(details);
    auto* controls=new QHBoxLayout;layout->addLayout(controls);
    auto* remove=new QPushButton(QStringLiteral("Remove selected association..."),&dialog);remove->setObjectName(QStringLiteral("incidentEvidenceRemove"));controls->addWidget(remove);controls->addStretch(1);
    auto* close=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(close);
    std::vector<IncidentEvidence> rows;
    const auto refresh=[&]{
        rows.clear();table->clearSelection();table->setCurrentItem(nullptr);details->clear();
        std::string error;const auto path=storage.alert_history_path();
        if(path.isEmpty())error="History storage unavailable";else if(QFileInfo::exists(path))rows=read_incident_evidence(path.toUtf8().toStdString(),incident.key,error);
        table->setRowCount(static_cast<int>(rows.size()));
        for(std::size_t i=0;i<rows.size();++i){const auto& row=rows[i];
            const auto integrity=row.digest.empty()?QStringLiteral("No baseline retained at association"):QStringLiteral("%1... | %2 | %3 B | %4").arg(QString::fromStdString(row.digest).left(16),evidence_check_title(static_cast<audit::Check>(row.check_state)),QString::number(static_cast<qlonglong>(row.bytes)),row.pinned?QStringLiteral("protected"):QStringLiteral("not protected"));
            const QStringList cells{QString::fromLatin1(incident_evidence_kind_title(row.kind)),QString::fromStdString(row.segment),row.kind==EvidenceKind::packet_record?QString::number(static_cast<qlonglong>(row.ordinal)):QStringLiteral("—"),audit_time(row.added_ms),integrity};
            for(int c=0;c<cells.size();++c)table->setItem(static_cast<int>(i),c,new QTableWidgetItem(cells.at(c)));
        }
        table->resizeColumnsToContents();remove->setEnabled(false);
        if(!error.empty())status->setText(QString::fromStdString(error));
    };
    const auto selection=[&]{
        const int idx=table->currentRow();const bool have=idx>=0&&static_cast<std::size_t>(idx)<rows.size();
        remove->setEnabled(have);if(!have){details->clear();return;}
        const auto& row=rows[static_cast<std::size_t>(idx)];
        details->setPlainText(QStringLiteral("Kind: %1\nSegment: %2\nOrdinal: %3\nAdded UTC: %4\nSHA-256 at association: %5\nBytes at association: %6\nLast-check state at association: %7\nProtected at association: %8")
            .arg(QString::fromLatin1(incident_evidence_kind_title(row.kind)),QString::fromStdString(row.segment),row.kind==EvidenceKind::packet_record?QString::number(static_cast<qlonglong>(row.ordinal)):QStringLiteral("—"),audit_time(row.added_ms),row.digest.empty()?QStringLiteral("No baseline retained at association"):QString::fromStdString(row.digest),QString::number(static_cast<qlonglong>(row.bytes)),row.digest.empty()?QStringLiteral("—"):evidence_check_title(static_cast<audit::Check>(row.check_state)),row.pinned?QStringLiteral("Yes"):QStringLiteral("No")));
    };
    QObject::connect(kind,&QComboBox::currentIndexChanged,&dialog,[&](int index){ordinal->setEnabled(index==0);ordinal_label->setEnabled(index==0);});
    QObject::connect(table,&QTableWidget::itemSelectionChanged,&dialog,selection);
    QObject::connect(suggest,&QPushButton::clicked,&dialog,[&]{
        QString error;const auto name=storage.session_segment_suggestion(QString::fromStdString(incident.session),error);
        if(!error.isEmpty()){status->setText(error);return;}
        if(name.isEmpty()){status->setText(QStringLiteral("No unique segment record claims this session in retained provenance; enter the segment manually."));return;}
        segment_edit->setText(name);
        status->setText(QStringLiteral("Provenance claim only: a retained segment record names this session. Verify the segment before associating."));
    });
    QObject::connect(associate,&QPushButton::clicked,&dialog,[&]{
        const auto kind_value=kind->currentIndex()==0?EvidenceKind::packet_record:EvidenceKind::segment_artifact;
        const auto segment=segment_edit->text().toStdString();
        const auto ordinal_value=kind_value==EvidenceKind::packet_record?static_cast<std::int64_t>(ordinal->value()):0;
        if(!audit::valid_segment(segment)){status->setText(QStringLiteral("Segment must be a completed-capture identity (capture-<uuid>.pcap)."));return;}
        std::string error,digest;std::int64_t bytes=0;int check_state=0;bool pinned=false;
        const auto audit_path=storage.audit_path();
        if(audit_path.isEmpty()){status->setText(QStringLiteral("Audit storage unavailable; no integrity snapshot can be taken."));return;}
        if(QFileInfo::exists(audit_path)){
            audit::Fingerprint fp;
            if(audit::fingerprint(audit_path.toUtf8().toStdString(),segment,fp,error)){digest=fp.digest;bytes=fp.bytes;check_state=static_cast<int>(fp.check);pinned=fp.pinned;}
            else if(!error.empty()){status->setText(QString::fromStdString(error));return;}
        }
        if(!associate_incident_evidence(storage.alert_history_path(true).toUtf8().toStdString(),incident.key,kind_value,segment,ordinal_value,QDateTime::currentMSecsSinceEpoch(),digest,bytes,check_state,pinned,error)){status->setText(QString::fromStdString(error));return;}
        storage.audit_event(audit::Kind::evidence_associated,incident.key);
        status->setText(digest.empty()?QStringLiteral("Associated; no baseline was retained for this segment at association time."):QStringLiteral("Associated; integrity snapshot retained."));
        refresh();
    });
    QObject::connect(remove,&QPushButton::clicked,&dialog,[&]{
        const int idx=table->currentRow();if(idx<0||static_cast<std::size_t>(idx)>=rows.size())return;
        const auto target=rows[static_cast<std::size_t>(idx)];
        if(QMessageBox::question(&dialog,QStringLiteral("Remove association"),QStringLiteral("Remove this evidence association from the incident? Evidence bytes and fingerprints are not deleted; the removal is journaled."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;
        std::string error;
        if(!remove_incident_evidence(storage.alert_history_path(true).toUtf8().toStdString(),incident.key,target.kind,target.segment,target.ordinal,error)){status->setText(QString::fromStdString(error));return;}
        storage.audit_event(audit::Kind::evidence_disassociated,incident.key);
        status->setText(QStringLiteral("Association removed; evidence bytes and fingerprints unchanged."));
        refresh();
    });
    QObject::connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    ordinal->setEnabled(kind->currentIndex()==0);ordinal_label->setEnabled(kind->currentIndex()==0);
    refresh();dialog.exec();
}
}
