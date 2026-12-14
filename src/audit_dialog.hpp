// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage.hpp"
#include <QDialog>
#include <QDialogButtonBox>
#include <QDateTime>
#include <QTimeZone>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QHeaderView>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QTabWidget>
#include <QTimer>
#include <QStringList>
#include <chrono>
namespace ks {
inline QString audit_time(std::int64_t at) {return QDateTime::fromMSecsSinceEpoch(at,QTimeZone::utc()).toString(Qt::ISODateWithMs);}
inline QString evidence_check_title(audit::Check check) {
    switch(check) {
    case audit::Check::baseline:return QStringLiteral("Baseline only");
    case audit::Check::match:return QStringLiteral("Matched at last check");
    case audit::Check::modified:return QStringLiteral("Mismatch at last check");
    case audit::Check::missing:return QStringLiteral("Missing at last check");
    case audit::Check::unavailable:return QStringLiteral("Unavailable at last check");
    }
    return QStringLiteral("Unknown");
}
inline void show_operational_audit(QWidget* parent,Storage& storage) {
    QDialog dialog(parent);dialog.setWindowTitle(QStringLiteral("Operational journal and evidence integrity"));dialog.resize(1200,720);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Local operational journal is on by default: fixed action categories, UTC and numeric detail only; no packet contents, DNS names or credentials. Up to 4096 journal rows / 30 days at append. SHA-256 baselines compare file contents, not original authenticity. Protected raw files are excluded from automatic age/pressure deletion; open incidents conservatively hold raw deletion. Indexed metadata and external deletion are not protected. No automatic baseline replacement."),&dialog);
    note->setWordWrap(true);note->setTextFormat(Qt::PlainText);layout->addWidget(note);
    auto* status=new QLabel(&dialog);status->setWordWrap(true);status->setTextFormat(Qt::PlainText);layout->addWidget(status);
    auto* tabs=new QTabWidget(&dialog);layout->addWidget(tabs,1);
    auto* journal_page=new QWidget(tabs);auto* journal_layout=new QVBoxLayout(journal_page);tabs->addTab(journal_page,QStringLiteral("Operational history"));
    auto* journal_table=new QTableWidget(0,4,journal_page);journal_table->setObjectName(QStringLiteral("operationalJournalTable"));journal_table->setHorizontalHeaderLabels({QStringLiteral("ID"),QStringLiteral("UTC"),QStringLiteral("Action"),QStringLiteral("Numeric detail")});journal_table->setEditTriggers(QAbstractItemView::NoEditTriggers);journal_table->horizontalHeader()->setStretchLastSection(true);journal_layout->addWidget(journal_table,1);
    auto* journal_buttons=new QHBoxLayout;journal_layout->addLayout(journal_buttons);
    auto* newest=new QPushButton(QStringLiteral("Refresh / newest"),journal_page);auto* older=new QPushButton(QStringLiteral("Older"),journal_page);journal_buttons->addWidget(newest);journal_buttons->addWidget(older);
    auto* evidence_page=new QWidget(tabs);auto* evidence_layout=new QVBoxLayout(evidence_page);tabs->addTab(evidence_page,QStringLiteral("Finalized PCAP fingerprints"));
    auto* explanation=new QLabel(QStringLiteral("Select a completed PCAP from a configured raw location to establish a legacy/import baseline. Files without baselines are unverified. Recheck existing IDs to distinguish missing, unavailable, match and modification. At most 4096 baselines; explicit protection limited to 128 files / 512 MiB of baseline sizes. Last-check status is not continuous surveillance."),evidence_page);explanation->setWordWrap(true);evidence_layout->addWidget(explanation);
    auto* table=new QTableWidget(0,6,evidence_page);table->setObjectName(QStringLiteral("evidenceFingerprintTable"));table->setHorizontalHeaderLabels({QStringLiteral("Segment"),QStringLiteral("Bytes"),QStringLiteral("Origin"),QStringLiteral("Protected"),QStringLiteral("Last check"),QStringLiteral("Checked UTC")});table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->horizontalHeader()->setStretchLastSection(true);evidence_layout->addWidget(table,1);
    auto* digest=new QPlainTextEdit(evidence_page);digest->setReadOnly(true);digest->setMaximumHeight(90);evidence_layout->addWidget(digest);
    auto* controls=new QHBoxLayout;evidence_layout->addLayout(controls);
    auto* refresh=new QPushButton(QStringLiteral("Refresh / first"),evidence_page);auto* next=new QPushButton(QStringLiteral("Next page"),evidence_page);auto* baseline=new QPushButton(QStringLiteral("Choose completed PCAP..."),evidence_page);auto* verify=new QPushButton(QStringLiteral("Verify selected"),evidence_page);auto* protect=new QPushButton(QStringLiteral("Protect selected"),evidence_page);auto* release=new QPushButton(QStringLiteral("Release protection"),evidence_page);auto* forget=new QPushButton(QStringLiteral("Forget baseline..."),evidence_page);
    for(auto* button:{refresh,next,baseline,verify,protect,release,forget})controls->addWidget(button);
    std::vector<audit::Entry> entries;std::vector<audit::Fingerprint> rows;
    const auto update_status=[&]{status->setText(storage.audit_status());};
    const auto fill_journal=[&](std::int64_t before){
        std::string error;const auto path=storage.audit_path();entries.clear();
        if(path.isEmpty())error="Journal storage unavailable";else if(QFileInfo::exists(path))entries=audit::journal(path.toUtf8().toStdString(),before,error);
        journal_table->setRowCount(static_cast<int>(entries.size()));
        for(std::size_t i=0;i<entries.size();++i){const auto& row=entries[i];const QStringList cells{QString::number(static_cast<qlonglong>(row.id)),audit_time(row.at),QString::fromLatin1(audit::title(row.kind)),QString::number(static_cast<qlonglong>(row.detail))};for(int c=0;c<cells.size();++c)journal_table->setItem(static_cast<int>(i),c,new QTableWidgetItem(cells.at(c)));}
        older->setEnabled(entries.size()==200u);journal_table->resizeColumnsToContents();if(!error.empty())status->setText(QString::fromStdString(error));
    };
    const auto selected=[&]()->const audit::Fingerprint*{const int idx=table->currentRow();return idx>=0&&static_cast<std::size_t>(idx)<rows.size()?&rows[static_cast<std::size_t>(idx)]:nullptr;};
    const auto selection=[&]{const auto* row=selected();verify->setEnabled(row);protect->setEnabled(row&&!row->pinned);release->setEnabled(row&&row->pinned);forget->setEnabled(row&&!row->pinned);digest->setPlainText(row?QStringLiteral("SHA-256: %1\nBaseline UTC: %2").arg(QString::fromStdString(row->digest),audit_time(row->at)):QString{});};
    const auto fill_evidence=[&](const std::string& after){
        std::string error;const auto path=storage.audit_path();table->clearSelection();table->setCurrentItem(nullptr);rows.clear();
        if(path.isEmpty())error="Fingerprint storage unavailable";else if(QFileInfo::exists(path))rows=audit::fingerprints(path.toUtf8().toStdString(),after,error);
        table->setRowCount(static_cast<int>(rows.size()));
        for(std::size_t i=0;i<rows.size();++i){const auto& row=rows[i];const QStringList cells{QString::fromStdString(row.segment),QString::number(static_cast<qlonglong>(row.bytes)),row.legacy?QStringLiteral("Legacy / imported baseline"):QStringLiteral("Finalized locally"),row.pinned?QStringLiteral("Yes"):QStringLiteral("No"),evidence_check_title(row.check),audit_time(row.checked)};for(int c=0;c<cells.size();++c)table->setItem(static_cast<int>(i),c,new QTableWidgetItem(cells.at(c)));}
        next->setEnabled(rows.size()==200u);table->resizeColumnsToContents();selection();if(!error.empty())status->setText(QString::fromStdString(error));
    };
    QObject::connect(newest,&QPushButton::clicked,&dialog,[&]{update_status();fill_journal(0);});
    QObject::connect(older,&QPushButton::clicked,&dialog,[&]{if(!entries.empty())fill_journal(entries.back().id);});
    QObject::connect(refresh,&QPushButton::clicked,&dialog,[&]{update_status();fill_evidence({});});
    QObject::connect(next,&QPushButton::clicked,&dialog,[&]{if(!rows.empty()){const auto cursor=rows.back().segment;fill_evidence(cursor);}});
    QObject::connect(table,&QTableWidget::itemSelectionChanged,&dialog,selection);
    QObject::connect(baseline,&QPushButton::clicked,&dialog,[&]{
        const auto path=QFileDialog::getOpenFileName(&dialog,QStringLiteral("Choose finalized PCAP in configured raw storage"),{},QStringLiteral("Completed captures (capture-*.pcap)"));if(path.isEmpty())return;
        const QFileInfo info(path);bool unavailable=false;
        if(storage.find_evidence(info.fileName(),unavailable)!=path||unavailable){QMessageBox::warning(&dialog,QStringLiteral("Evidence refused"),QStringLiteral("Choose a unique regular completed capture in an available configured raw folder."));return;}
        if(QMessageBox::question(&dialog,QStringLiteral("Approve evidence baseline"),QStringLiteral("Read this completed file and retain its SHA-256 fingerprint and segment ID locally? This establishes a baseline now, not at original capture time. An existing baseline will only be compared."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;
        storage.queue_evidence(info.fileName(),true,true);update_status();
    });
    QObject::connect(verify,&QPushButton::clicked,&dialog,[&]{if(const auto* row=selected()){storage.queue_evidence(QString::fromStdString(row->segment),false,false);update_status();}});
    const auto change=[&](bool pin){const auto* row=selected();if(!row)return;const auto id=QString::fromStdString(row->segment);if(QMessageBox::question(&dialog,QStringLiteral("Change evidence protection"),pin?QStringLiteral("Exclude this raw file from automatic deletion within the protection budget?"):QStringLiteral("Release explicit protection? Existing retention settings may then remove the raw file when no incident hold applies."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;storage.change_protection(id,pin);update_status();fill_evidence({});};
    QObject::connect(protect,&QPushButton::clicked,&dialog,[&]{change(true);});QObject::connect(release,&QPushButton::clicked,&dialog,[&]{change(false);});
    QObject::connect(forget,&QPushButton::clicked,&dialog,[&]{const auto* row=selected();if(!row)return;const auto id=QString::fromStdString(row->segment);if(QMessageBox::question(&dialog,QStringLiteral("Forget fingerprint"),QStringLiteral("Permanently discard the unprotected baseline? The file is not deleted; subsequent baselining cannot establish its original contents."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;storage.forget_fingerprint(id);update_status();fill_evidence({});});
    auto* receipt_page=new QWidget(tabs);auto* receipt_layout=new QVBoxLayout(receipt_page);tabs->addTab(receipt_page,QStringLiteral("Catalog import receipts"));
    auto* receipt_note=new QLabel(QStringLiteral("Up to 512 receipts for successful local NVD JSON imports and ATT&CK imports. These fingerprint consumed input bytes, not the mutable catalog database. Source paths are not saved. Select the original file yourself to compare; remote NVD bulk pages are not individually fingerprinted."),receipt_page);receipt_note->setWordWrap(true);receipt_layout->addWidget(receipt_note);
    auto* receipts=new QTableWidget(0,5,receipt_page);receipts->setObjectName(QStringLiteral("catalogReceiptTable"));receipts->setHorizontalHeaderLabels({QStringLiteral("ID"),QStringLiteral("UTC"),QStringLiteral("Catalog"),QStringLiteral("Bytes"),QStringLiteral("SHA-256")});receipts->setSelectionBehavior(QAbstractItemView::SelectRows);receipts->setSelectionMode(QAbstractItemView::SingleSelection);receipts->setEditTriggers(QAbstractItemView::NoEditTriggers);receipts->horizontalHeader()->setStretchLastSection(true);receipt_layout->addWidget(receipts,1);
    auto* receipt_status=new QLabel(receipt_page);receipt_status->setTextFormat(Qt::PlainText);receipt_status->setWordWrap(true);receipt_layout->addWidget(receipt_status);
    auto* receipt_buttons=new QHBoxLayout;receipt_layout->addLayout(receipt_buttons);
    auto* receipt_refresh=new QPushButton(QStringLiteral("Refresh / newest"),receipt_page);auto* receipt_older=new QPushButton(QStringLiteral("Older"),receipt_page);auto* compare=new QPushButton(QStringLiteral("Compare selected receipt with file..."),receipt_page);
    for(auto* button:{receipt_refresh,receipt_older,compare})receipt_buttons->addWidget(button);
    std::vector<audit::Receipt> receipt_rows;std::atomic_bool receipt_stop{false};std::future<EvidenceHash> receipt_job;audit::Receipt expected;
    const auto fill_receipts=[&](std::int64_t before){
        std::string error;const auto path=storage.audit_path();receipt_rows.clear();
        if(path.isEmpty())error="Receipt storage unavailable";else if(QFileInfo::exists(path))receipt_rows=audit::imports(path.toUtf8().toStdString(),before,error);
        receipts->setRowCount(static_cast<int>(receipt_rows.size()));receipts->clearSelection();receipts->setCurrentItem(nullptr);
        for(std::size_t i=0;i<receipt_rows.size();++i){const auto& row=receipt_rows[i];const QStringList catalogs{QStringLiteral("CVE"),QStringLiteral("CPE"),QStringLiteral("Match Criteria"),QStringLiteral("ATT&CK")};const QStringList cells{QString::number(static_cast<qlonglong>(row.id)),audit_time(row.at),catalogs.at(row.catalog-1),QString::number(static_cast<qlonglong>(row.bytes)),QString::fromStdString(row.digest)};for(int c=0;c<cells.size();++c)receipts->setItem(static_cast<int>(i),c,new QTableWidgetItem(cells.at(c)));}
        receipts->resizeColumnsToContents();receipt_older->setEnabled(receipt_rows.size()==200u);compare->setEnabled(false);if(!error.empty())receipt_status->setText(QString::fromStdString(error));
    };
    QObject::connect(receipts,&QTableWidget::itemSelectionChanged,&dialog,[&]{compare->setEnabled(!receipt_job.valid()&&receipts->currentRow()>=0);});
    QObject::connect(receipt_refresh,&QPushButton::clicked,&dialog,[&]{fill_receipts(0);});
    QObject::connect(receipt_older,&QPushButton::clicked,&dialog,[&]{if(!receipt_rows.empty())fill_receipts(receipt_rows.back().id);});
    QObject::connect(compare,&QPushButton::clicked,&dialog,[&]{
        const int index=receipts->currentRow();if(receipt_job.valid()||index<0||static_cast<std::size_t>(index)>=receipt_rows.size())return;
        expected=receipt_rows[static_cast<std::size_t>(index)];
        const auto path=QFileDialog::getOpenFileName(&dialog,QStringLiteral("Select original authorized import file"),{},QStringLiteral("JSON files (*.json);;All files (*)"));if(path.isEmpty())return;
        receipt_stop.store(false);
        try {receipt_job=std::async(std::launch::async,[path,&receipt_stop]{return hash_import_file(path,receipt_stop);});compare->setEnabled(false);receipt_status->setText(QStringLiteral("Comparing selected file in background..."));}
        catch(const std::exception&){receipt_status->setText(QStringLiteral("Could not start comparison"));}
    });
    QTimer receipt_tick;QObject::connect(&receipt_tick,&QTimer::timeout,&dialog,[&]{
        if(!receipt_job.valid()||receipt_job.wait_for(std::chrono::seconds(0))!=std::future_status::ready)return;
        try {const auto result=receipt_job.get();const bool match=result.error.isEmpty()&&result.value.bytes==expected.bytes&&result.value.digest==expected.digest;
            receipt_status->setText(QStringLiteral("Receipt %1: ").arg(static_cast<qlonglong>(expected.id))+(result.error.isEmpty()?(match?QStringLiteral("Selected file matches imported bytes"):QStringLiteral("Selected file differs from imported bytes")):result.error));
        } catch(const std::exception&){receipt_status->setText(QStringLiteral("Comparison failed"));}
        compare->setEnabled(receipts->currentRow()>=0);
    });receipt_tick.start(250);fill_receipts(0);
    auto* close=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(close);QObject::connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    QTimer tick;QObject::connect(&tick,&QTimer::timeout,&dialog,update_status);tick.start(1000);update_status();fill_journal(0);fill_evidence({});dialog.exec();
    receipt_tick.stop();receipt_stop.store(true);if(receipt_job.valid())receipt_job.wait();
}
}
