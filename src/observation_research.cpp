// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "observation_research.hpp"
#include "applicability.hpp"
#include "remediation_dialog.hpp"
#include "table_copy_menu.hpp"
#include <QDateTime>
#include <QDialog>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>
#include <chrono>
#include <future>
#include <QDialogButtonBox>
#include <QFileInfo>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QTableWidget>
#include <QTimeZone>
#include <atomic>
#include <exception>
namespace ks {
namespace {
QString q(const std::string& value){return QString::fromStdString(value);}
QString time_text(std::int64_t at){return QDateTime::fromMSecsSinceEpoch(at,QTimeZone::utc()).toString(Qt::ISODateWithMs);}
QString number(std::size_t value){return QString::number(static_cast<qulonglong>(value));}
void setup_table(QTableWidget* table,const QStringList& labels){
    table->setColumnCount(static_cast<int>(labels.size()));table->setHorizontalHeaderLabels(labels);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);table->setAlternatingRowColors(true);
    table->horizontalHeader()->setStretchLastSection(true);install_table_copy_menu(table);
}
void fill_row(QTableWidget* table,int row,const QStringList& values){
    table->insertRow(row);
    for(int col=0;col<values.size();++col){auto* item=new QTableWidgetItem(values.at(col));item->setToolTip(values.at(col).toHtmlEscaped());table->setItem(row,col,item);}
}
}
void show_observation_research(QWidget* parent,Storage& storage,const ObservationAnchor& anchor,const QString& origin){
    QDialog dialog(parent);dialog.setWindowTitle(QStringLiteral("Local vulnerability context for observation"));dialog.resize(1250,800);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Offline research only. Match retained software claims by exact observed IPv4 address within the preceding 30 days (including observation time), subject to indexed retention. The software inventory has no alert-time MAC or VLAN binding. Address reuse, overlapping networks, stale banners and changed software are possible. Select a scoped historical candidate explicitly; no automatic device, installed-version, service-port, vulnerability or exploitation claim. Tagged VLAN/IPv6 and unknown times are unsupported. Only the supplied example endpoints are considered; other peers may be absent. The current local CVE catalog is used, not a historical catalog snapshot."),&dialog);
    note->setTextFormat(Qt::PlainText);note->setWordWrap(true);layout->addWidget(note);
    auto* context=new QLabel(origin+QStringLiteral("\nSource: %1 · Example destination: %2 · VLAN: %3 · Reference UTC: %4")
        .arg(anchor.source?q(address_text(anchor.source)):QStringLiteral("Unavailable"),anchor.destination?q(address_text(anchor.destination)):QStringLiteral("Unavailable"),anchor.vlan?QString::number(anchor.vlan):QStringLiteral("Untagged"),anchor.at_ms>0?time_text(anchor.at_ms):QStringLiteral("Unknown")),&dialog);
    context->setObjectName(QStringLiteral("observationResearchContext"));context->setTextFormat(Qt::PlainText);context->setWordWrap(true);layout->addWidget(context);
    auto* status=new QLabel(&dialog);status->setObjectName(QStringLiteral("observationAssociationStatus"));status->setTextFormat(Qt::PlainText);status->setWordWrap(true);layout->addWidget(status);
    const auto associations=storage.observation_history(anchor);
    status_message(status,!associations.error.empty()||associations.partial?StatusTone::warning:StatusTone::notice,
        QStringLiteral("%1 historical address candidate(s); %2. No candidate is not a clean-device guarantee. %3")
        .arg(number(associations.rows.size()),associations.partial?QStringLiteral("Partial: location/row/work limit, invalid row or unavailable store"):QStringLiteral("Within bounded search"),q(associations.error)));
    auto* candidates=new QTableWidget(&dialog);candidates->setObjectName(QStringLiteral("observationSoftwareCandidates"));
    setup_table(candidates,{QStringLiteral("Observed IP"),QStringLiteral("Observed UTC"),QStringLiteral("TCP port"),QStringLiteral("Reported vendor"),QStringLiteral("Product"),QStringLiteral("Version"),QStringLiteral("Scoped MAC association")});layout->addWidget(candidates,1);
    for(const auto& entry:associations.rows){const auto& row=entry.row;fill_row(candidates,candidates->rowCount(),{q(row.address),time_text(row.at),QString::number(row.port),q(row.vendor),q(row.product),q(row.version),q(entry.scoped_key)});}
    candidates->resizeColumnsToContents();candidates->setColumnWidth(6,270);
    auto* selected_context=new QPlainTextEdit(&dialog);selected_context->setObjectName(QStringLiteral("observationSoftwareEvidence"));selected_context->setReadOnly(true);selected_context->setMaximumHeight(105);layout->addWidget(selected_context);
    auto* controls=new QHBoxLayout;
    auto* product=new QPushButton(QStringLiteral("Research selected product (any version)"),&dialog);product->setObjectName(QStringLiteral("observationProductResearch"));
    auto* version=new QPushButton(QStringLiteral("Compare historical reported version"),&dialog);version->setObjectName(QStringLiteral("observationVersionResearch"));
    auto* next=new QPushButton(QStringLiteral("Continue catalog"),&dialog);next->setObjectName(QStringLiteral("observationContinueResearch"));
    auto* cancel=new QPushButton(QStringLiteral("Stop research"),&dialog);
    for(auto* button:{product,version,next,cancel})controls->addWidget(button);
    layout->addLayout(controls);
    auto* research_status=new QLabel(&dialog);research_status->setObjectName(QStringLiteral("observationResearchStatus"));research_status->setTextFormat(Qt::PlainText);research_status->setWordWrap(true);layout->addWidget(research_status);
    auto* results=new QTableWidget(&dialog);results->setObjectName(QStringLiteral("observationCveResults"));setup_table(results,{QStringLiteral("CVE"),QStringLiteral("Research interpretation"),QStringLiteral("Score"),QStringLiteral("Source CPE criteria")});layout->addWidget(results,1);
    auto* criteria=new QPlainTextEdit(&dialog);criteria->setReadOnly(true);criteria->setObjectName(QStringLiteral("observationCriteriaEvidence"));layout->addWidget(criteria,1);
    auto* remediation=new QPushButton(QStringLiteral("Research selected CVE remediation locally..."),&dialog);remediation->setObjectName(QStringLiteral("observationRemediation"));layout->addWidget(remediation);
    auto* buttons=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(buttons);QObject::connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    const auto selected=[&]()->const SoftwareAssociation*{const int index=candidates->currentRow();return !candidates->selectedItems().isEmpty()&&index>=0&&static_cast<std::size_t>(index)<associations.rows.size()?&associations.rows[static_cast<std::size_t>(index)]:nullptr;};
    const auto selected_text=[&](){const auto* entry=selected();if(!entry)return QString{};const auto& row=entry->row;
        return QStringLiteral("Observation ID: %1 · %2 · %3 · TCP %4 · %5 %6 %7\nScoped inventory key: %8\nLocal store: %9\nHistorical reported product only; the inspected TCP port is not proof of the observed alert's service.")
            .arg(q(row.id),time_text(row.at),q(row.address),QString::number(row.port),q(row.vendor),q(row.product),q(row.version),q(entry->scoped_key),q(entry->location));};
    cve::Assessment assessment;std::atomic_bool stop{false};std::future<cve::Assessment> job;QTimer poll;
    cve::ResearchMode mode=cve::ResearchMode::product_only;std::int64_t cursor=0;bool more=false;QString active_path;
    const auto catalog_path=[&](){const auto path=storage.intelligence_path();const QFileInfo info(path);return !path.isEmpty()&&info.isFile()&&!info.isSymLink()?path:QString{};};
    const auto controls_state=[&](){const auto* entry=selected();const bool idle=!job.valid(), available=!catalog_path().isEmpty();
        product->setEnabled(idle&&entry&&available);version->setEnabled(idle&&entry&&available&&identity::valid_product({entry->row.vendor,entry->row.product,entry->row.version}));
        next->setEnabled(idle&&entry&&more&&available&&catalog_path()==active_path);cancel->setEnabled(!idle);candidates->setEnabled(idle);
        remediation->setEnabled(idle&&available&&catalog_path()==active_path&&results->currentRow()>=0&&static_cast<std::size_t>(results->currentRow())<assessment.rows.size());};
    const auto clear_results=[&](){assessment={};results->setRowCount(0);criteria->clear();};
    QObject::connect(candidates,&QTableWidget::itemSelectionChanged,&dialog,[&]{if(job.valid())return;more=false;cursor=0;active_path.clear();clear_results();selected_context->setPlainText(selected_text());status_message(research_status,StatusTone::notice,catalog_path().isEmpty()?QStringLiteral("Local CVE catalog unavailable; import/sync separately in Intelligence."):QStringLiteral("Select a historical product explicitly, then choose a research mode. No vulnerability is established."));controls_state();});
    QObject::connect(results,&QTableWidget::itemSelectionChanged,&dialog,[&]{const int index=results->currentRow();criteria->setPlainText(index>=0&&static_cast<std::size_t>(index)<assessment.rows.size()?q(assessment.rows[static_cast<std::size_t>(index)].details):QString{});controls_state();});
    const auto begin=[&](bool continuation,cve::ResearchMode wanted){
        const auto* entry=selected();const auto path=catalog_path();if(job.valid()||!entry||path.isEmpty()||(continuation&&(!more||path!=active_path)))return;
        const identity::Product input{entry->row.vendor,entry->row.product,wanted==cve::ResearchMode::product_only?std::string{}:entry->row.version};
        if(!identity::valid_product({input.vendor,input.name,wanted==cve::ResearchMode::product_only?std::string("1"):input.version}))return;
        if(!continuation)cursor=0;
        mode=wanted;active_path=path;more=false;clear_results();stop.store(false);
        try{job=std::async(std::launch::async,[db=path.toUtf8().toStdString(),input,after=cursor,wanted,&stop]{return cve::assess(db,input,after,&stop,wanted);});poll.start(50);status_message(research_status,StatusTone::notice,QStringLiteral("Reading local catalog; no network requests..."));}
        catch(const std::exception& error){status_message(research_status,StatusTone::error,QString::fromUtf8(error.what()));}
        controls_state();
    };
    QObject::connect(&poll,&QTimer::timeout,&dialog,[&]{
        if(!job.valid()||job.wait_for(std::chrono::seconds(0))!=std::future_status::ready)return;
        poll.stop();try{assessment=job.get();}catch(const std::exception& error){assessment={};assessment.error=error.what();}
        cursor=assessment.next;more=assessment.more&&assessment.error.empty();
        for(const auto& result:assessment.rows)fill_row(results,results->rowCount(),{q(result.id),assessment.product_only?QStringLiteral("Product association only"):result.version_match?QStringLiteral("Historical upstream version lead"):QStringLiteral("Conditions unknown / manual review"),q(result.score),q(result.criteria)});
        results->resizeColumnsToContents();results->setColumnWidth(3,320);
        status_message(research_status,!assessment.error.empty()?StatusTone::error:StatusTone::warning,
            QStringLiteral("%1 candidate(s) · %2 records examined · %3 · %4. Historical claims do not establish current applicability or exploitation. No match is not a clean-device guarantee. Catalog updates between pages may affect results. %5")
            .arg(number(assessment.rows.size()),QString::number(assessment.examined),assessment.indexed?QStringLiteral("Indexed lookup"):QStringLiteral("Catalog scan (index absent or stale)"),stop.load()?QStringLiteral("Stopped / partial"):!assessment.error.empty()?QStringLiteral("Incomplete / failed"):more?QStringLiteral("Partial: continue"):QStringLiteral("End of this lookup"),q(assessment.error)));
        controls_state();
    });
    QObject::connect(product,&QPushButton::clicked,&dialog,[&]{begin(false,cve::ResearchMode::product_only);});
    QObject::connect(version,&QPushButton::clicked,&dialog,[&]{begin(false,cve::ResearchMode::version_specific);});
    QObject::connect(next,&QPushButton::clicked,&dialog,[&]{begin(true,mode);});
    QObject::connect(cancel,&QPushButton::clicked,&dialog,[&]{stop.store(true);});
    QObject::connect(remediation,&QPushButton::clicked,&dialog,[&]{const int index=results->currentRow();if(!job.valid()&&catalog_path()==active_path&&!active_path.isEmpty()&&index>=0&&static_cast<std::size_t>(index)<assessment.rows.size())show_remediation(&dialog,active_path,q(assessment.rows[static_cast<std::size_t>(index)].id),origin+QStringLiteral("\n")+selected_text());});
    status_message(research_status,StatusTone::notice,catalog_path().isEmpty()?QStringLiteral("Local CVE catalog unavailable; import/sync separately in Intelligence."):QStringLiteral("Select a historical candidate to research; no current applicability is established."));
    controls_state();prepare_accessible_dialog(&dialog);buttons->button(QDialogButtonBox::Close)->setFocus(Qt::OtherFocusReason);dialog.exec();poll.stop();stop.store(true);if(job.valid())job.wait();
    QObject::disconnect(candidates,nullptr,&dialog,nullptr);QObject::disconnect(results,nullptr,&dialog,nullptr);
}
}
