// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "reports_page.hpp"
#include "private_export.hpp"
#include "status_message.hpp"
#include "table_copy_menu.hpp"
#include <QDateTime>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <chrono>
#include <stdexcept>
namespace ks {
namespace {
QString number(unsigned long long value) { return QString::number(static_cast<qulonglong>(value)); }
QTableWidget* make_table(QWidget* parent,const char* name,const QStringList& headers) {
    auto* table=new QTableWidget(0,headers.size(),parent);
    table->setObjectName(QString::fromLatin1(name));
    install_table_copy_menu(table);
    table->setHorizontalHeaderLabels(headers);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setAlternatingRowColors(true);
    table->horizontalHeader()->setStretchLastSection(true);
    return table;
}
void set_row(QTableWidget* table,int row,const QStringList& cells) {
    for(int c=0;c<cells.size();++c)table->setItem(row,c,new QTableWidgetItem(cells.at(c)));
}
}
ReportsPage::ReportsPage(Storage& storage,QWidget* parent) : QWidget(parent), storage_(storage) {
    auto* layout=new QVBoxLayout(this);
    auto* note=new QLabel(QStringLiteral("Operational security metrics derived only from retained stored data, read through existing fail-closed validated stores. Every source shows its availability state and limitation label; absent data is never rendered as zero and counts are bounded samples, not lifetime totals. Session-local state (live capture, discovery, custom Sigma or authored rules) is never persisted and is excluded from stored metrics. No new acquisition, egress or retention occurs; export requires explicit per-export consent and is recorded in the operational journal."),this);
    note->setWordWrap(true);note->setTextFormat(Qt::PlainText);layout->addWidget(note);
    status_=new QLabel(this);status_->setWordWrap(true);status_->setTextFormat(Qt::PlainText);status_->setObjectName(QStringLiteral("securityReportStatus"));layout->addWidget(status_);
    session_note_=new QLabel(this);session_note_->setWordWrap(true);session_note_->setTextFormat(Qt::PlainText);session_note_->setObjectName(QStringLiteral("securityReportSessionNote"));layout->addWidget(session_note_);
    auto* buttons=new QHBoxLayout;layout->addLayout(buttons);
    refresh_button_=new QPushButton(QStringLiteral("Refresh metrics"),this);refresh_button_->setObjectName(QStringLiteral("securityReportRefresh"));buttons->addWidget(refresh_button_);
    export_button_=new QPushButton(QStringLiteral("Export security report..."),this);export_button_->setObjectName(QStringLiteral("securityReportExport"));buttons->addWidget(export_button_);
    buttons->addStretch(1);
    auto* coverage_group=new QGroupBox(QStringLiteral("Detection coverage"),this);
    auto* coverage_layout=new QVBoxLayout(coverage_group);
    rules_table_=make_table(this,"securityReportRulesTable",{QStringLiteral("Rule"),QStringLiteral("Title"),QStringLiteral("Technique"),QStringLiteral("Level"),QStringLiteral("Threshold"),QStringLiteral("Firings (retained)")});
    coverage_layout->addWidget(rules_table_);
    catalog_table_=make_table(this,"securityReportCatalogTable",{QStringLiteral("Catalog"),QStringLiteral("Status"),QStringLiteral("Retained"),QStringLiteral("Version"),QStringLiteral("Last import UTC"),QStringLiteral("Limitation")});
    coverage_layout->addWidget(catalog_table_);
    layout->addWidget(coverage_group);
    auto* assets_group=new QGroupBox(QStringLiteral("Monitored assets"),this);
    auto* assets_layout=new QVBoxLayout(assets_group);
    assets_table_=make_table(this,"securityReportAssetsTable",{QStringLiteral("Metric"),QStringLiteral("Value"),QStringLiteral("Limitation")});
    assets_layout->addWidget(assets_table_);
    layout->addWidget(assets_group);
    auto* trends_group=new QGroupBox(QStringLiteral("Security trends"),this);
    auto* trends_layout=new QVBoxLayout(trends_group);
    trends_table_=make_table(this,"securityReportTrendsTable",{QStringLiteral("UTC day"),QStringLiteral("Retained alerts")});
    trends_layout->addWidget(trends_table_);
    layout->addWidget(trends_group);
    auto* volumes_group=new QGroupBox(QStringLiteral("Event volumes"),this);
    auto* volumes_layout=new QVBoxLayout(volumes_group);
    volumes_table_=make_table(this,"securityReportVolumesTable",{QStringLiteral("Source"),QStringLiteral("Status"),QStringLiteral("Examined rows"),QStringLiteral("Detail"),QStringLiteral("Limitation")});
    volumes_layout->addWidget(volumes_table_);
    layout->addWidget(volumes_group);
    auto* activity_group=new QGroupBox(QStringLiteral("Incident activity"),this);
    auto* activity_layout=new QVBoxLayout(activity_group);
    activity_table_=make_table(this,"securityReportActivityTable",{QStringLiteral("Metric"),QStringLiteral("Count")});
    activity_layout->addWidget(activity_table_);
    activity_limitation_=new QLabel(this);activity_limitation_->setWordWrap(true);activity_limitation_->setTextFormat(Qt::PlainText);activity_limitation_->setObjectName(QStringLiteral("securityReportActivityLimitation"));activity_layout->addWidget(activity_limitation_);
    layout->addWidget(activity_group);
    connect(refresh_button_,&QPushButton::clicked,this,[this]{start_gather();});
    connect(export_button_,&QPushButton::clicked,this,[this]{export_report();});
    connect(&poll_,&QTimer::timeout,this,[this]{
        if(!busy_||!job_.valid())return;
        if(job_.wait_for(std::chrono::seconds(0))!=std::future_status::ready)return;
        poll_.stop();
        try{apply(job_.get());}
        catch(const std::exception& e){busy_=false;refresh_button_->setEnabled(true);export_button_->setEnabled(have_report_);status_message(status_,StatusTone::error,QStringLiteral("Metric gathering failed: ")+QString::fromUtf8(e.what()));}
    });
}
void ReportsPage::refresh() { start_gather(); }
void ReportsPage::start_gather() {
    if(busy_)return;
    busy_=true;have_report_=false;
    refresh_button_->setEnabled(false);export_button_->setEnabled(false);
    status_message(status_,StatusTone::neutral,QStringLiteral("Gathering retained metrics..."));
    secreport::Paths paths;
    const auto existing=[&](const QString& path){return!path.isEmpty()&&QFileInfo::exists(path)&&!QFileInfo(path).isSymLink();};
    const auto history=storage_.alert_history_path();
    if(existing(history))paths.alert_history=history.toUtf8().toStdString();
    if(index_path){const auto packet=index_path();if(existing(packet))paths.packet_index=packet.toUtf8().toStdString();}
    const auto audit=storage_.audit_path();
    if(existing(audit))paths.audit=audit.toUtf8().toStdString();
    const auto asset=storage_.asset_path();
    if(existing(asset))paths.asset=asset.toUtf8().toStdString();
    const auto log=storage_.local_log_path();
    if(existing(log))paths.local_log=log.toUtf8().toStdString();
    const auto intelligence=storage_.intelligence_path();
    if(existing(intelligence))paths.intelligence=intelligence.toUtf8().toStdString();
    const auto cpe=storage_.cpe_path();
    if(existing(cpe))paths.cpe=cpe.toUtf8().toStdString();
    const auto match=storage_.match_path();
    if(existing(match))paths.match=match.toUtf8().toStdString();
    const auto attack=storage_.attack_path();
    if(existing(attack))paths.attack=attack.toUtf8().toStdString();
    for(const auto& volume:storage_.indexed){
        const auto dir=storage_.output_path(volume,false);
        if(dir.isEmpty())continue;
        const auto path=QDir(dir).filePath(QStringLiteral("software.sqlite"));
        if(existing(path))paths.software.push_back(path.toUtf8().toStdString());
    }
    const auto now=QDateTime::currentMSecsSinceEpoch();
    try{
        job_=std::async(std::launch::async,[paths,now]{
            secreport::Report report;std::string error;
            if(!secreport::gather(paths,now,report,error))throw std::runtime_error(error);
            return report;
        });
    }catch(const std::exception& e){
        busy_=false;refresh_button_->setEnabled(true);
        status_message(status_,StatusTone::error,QStringLiteral("Metric worker unavailable: ")+QString::fromUtf8(e.what()));
        return;
    }
    poll_.start(120);
}
void ReportsPage::apply(const secreport::Report& report) {
    busy_=false;have_report_=true;
    last_=report;
    refresh_button_->setEnabled(true);export_button_->setEnabled(true);
    status_message(status_,StatusTone::success,QStringLiteral("Metrics gathered from retained stores at ")+QString::fromStdString(ks::report::utc_text(report.generated_ms))+QStringLiteral(". Bounded samples with the stated limitations; not lifetime totals."));
    if(session_rules){
        const auto count=session_rules();
        session_note_->setText(QStringLiteral("Session-local custom Sigma/authored rules loaded this session: %1 (never persisted; excluded from stored metrics above).").arg(static_cast<qulonglong>(count)));
    }else session_note_->clear();
    rules_table_->setRowCount(static_cast<int>(report.rules.size()));
    for(std::size_t i=0;i<report.rules.size();++i){
        const auto& rule=report.rules[i];
        set_row(rules_table_,static_cast<int>(i),{QString::fromStdString(rule.key),QString::fromStdString(rule.title),QString::fromStdString(rule.technique),QString::fromStdString(rule.level),QString::number(rule.threshold),number(rule.fired)});
    }
    catalog_table_->setRowCount(static_cast<int>(report.catalogs.size()));
    for(std::size_t i=0;i<report.catalogs.size();++i){
        const auto& row=report.catalogs[i];
        set_row(catalog_table_,static_cast<int>(i),{QString::fromStdString(row.name),row.available?QStringLiteral("available"):QStringLiteral("unavailable"),row.available?number(static_cast<unsigned long long>(row.count)):QStringLiteral("—"),QString::fromStdString(row.version),row.last_import_ms>0?QString::fromStdString(ks::report::utc_text(row.last_import_ms)):QStringLiteral("—"),QString::fromStdString(row.limitation)});
    }
    {
        QStringList rows;
        const auto add=[&](const QString& metric,const QString& value,const QString& limitation){rows.append(metric);rows.append(value);rows.append(limitation);};
        const auto& r=report;
        add(QStringLiteral("Scoped observations"),r.asset_available?number(r.asset_examined)+(r.asset_partial?QStringLiteral(" (partial page)"):QString{}):QStringLiteral("unavailable"),QString::fromStdString(r.asset_limitation));
        if(r.asset_available){
            add(QStringLiteral("Distinct addresses"),number(r.asset_distinct),QStringLiteral("Scoped claims within the examined page; not verified identity"));
            static constexpr const char* kind_names[]={"neighbor","local_os","dhcp","tcp_response","flow","software"};
            for(std::size_t k=0;k<6;++k)add(QStringLiteral("Kind: ")+QString::fromLatin1(kind_names[k]),number(r.asset_kinds[k]),QStringLiteral("Retained observation kind counts within the examined page"));
        }
        add(QStringLiteral("Software inventory rows"),r.software_available?number(r.software_examined)+(r.software_partial?QStringLiteral(" (partial page)"):QString{}):QStringLiteral("unavailable"),QString::fromStdString(r.software_limitation));
        assets_table_->setRowCount(static_cast<int>(rows.size()/3));
        for(int i=0;i<assets_table_->rowCount();++i)set_row(assets_table_,i,{rows.at(i*3),rows.at(i*3+1),rows.at(i*3+2)});
    }
    trends_table_->setRowCount(static_cast<int>(report.alert_days.size()));
    for(std::size_t i=0;i<report.alert_days.size();++i)
        set_row(trends_table_,static_cast<int>(i),{QString::fromStdString(report.alert_days[i].first),number(report.alert_days[i].second)});
    {
        const auto volume=[&](int row,const char* name,bool available,std::size_t examined,const QString& detail,const std::string& limitation){
            set_row(volumes_table_,row,{QString::fromLatin1(name),available?QStringLiteral("available"):QStringLiteral("unavailable"),available?number(examined):QStringLiteral("—"),detail,QString::fromStdString(limitation)});
        };
        volumes_table_->setRowCount(3);
        volume(0,"Alert history",report.history_available,report.history_examined,report.history_partial?QStringLiteral("partial page"):QStringLiteral("full retained page"),report.history_limitation);
        QString packet_detail;
        if(report.packet_available)packet_detail=QStringLiteral("TCP %1 · UDP %2 · ICMP %3 · other %4").arg(number(report.packet_protocols[0]),number(report.packet_protocols[1]),number(report.packet_protocols[2]),number(report.packet_protocols[3]));
        volume(1,"Packet index",report.packet_available,report.packet_examined,packet_detail,report.packet_limitation);
        volume(2,"Imported logs",report.log_available,report.log_examined,report.log_partial?QStringLiteral("partial page"):QStringLiteral("full retained page"),report.log_limitation);
    }
    {
        QStringList rows;
        const auto add=[&](const QString& metric,std::uint64_t value){rows.append(metric);rows.append(number(value));};
        add(QStringLiteral("Alert-only rows"),report.incidents_by_state[0]);
        add(QStringLiteral("Open incidents"),report.incidents_by_state[1]);
        add(QStringLiteral("Investigating incidents"),report.incidents_by_state[2]);
        add(QStringLiteral("Resolved incidents"),report.incidents_by_state[3]);
        add(QStringLiteral("Severity low"),report.incidents_by_severity[0]);
        add(QStringLiteral("Severity medium"),report.incidents_by_severity[1]);
        add(QStringLiteral("Severity high"),report.incidents_by_severity[2]);
        add(QStringLiteral("Severity critical"),report.incidents_by_severity[3]);
        add(QStringLiteral("Lifecycle transitions"),report.transitions);
        add(QStringLiteral("Analyst notes"),report.notes);
        add(QStringLiteral("Evidence associations"),report.evidence_associations);
        add(QStringLiteral("Case-field edits"),report.case_edits);
        add(QStringLiteral("Playbooks started"),report.playbooks_started);
        add(QStringLiteral("Playbook steps checked"),report.playbook_steps);
        add(QStringLiteral("Response actions"),report.responses);
        add(QStringLiteral("Timelines examined"),report.timelines_examined);
        add(QStringLiteral("Timelines unreadable (excluded)"),report.timelines_unreadable);
        activity_table_->setRowCount(static_cast<int>(rows.size()/2));
        for(int i=0;i<activity_table_->rowCount();++i)set_row(activity_table_,i,{rows.at(i*2),rows.at(i*2+1)});
        QString limitation=QStringLiteral("Aggregated over the examined history page (newest 200 retained rows); per-incident retention limits apply. Unreadable timelines are excluded from activity counts.");
        activity_limitation_->setText(limitation);
    }
    for(auto* table:{rules_table_,catalog_table_,assets_table_,trends_table_,volumes_table_,activity_table_})table->resizeColumnsToContents();
}
void ReportsPage::export_report() {
    if(busy_||!have_report_)return;
    const auto stamp=QString::fromStdString(ks::report::utc_text(last_.generated_ms));
    const auto prompt=QStringLiteral("Export the operational security report gathered at %1 as two new private files (JSON and Markdown) in a directory you choose? The report contains retained metric counts and limitation labels only - no endpoints, digests or paths beyond catalog names. Files are created with owner-only permissions; no upload, encryption or automatic retention applies, and a successful export is recorded in the operational journal. Refresh first if you need newer data. Keep the resulting files private.").arg(stamp);
    if(QMessageBox::question(this,QStringLiteral("Approve security report export"),prompt,QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;
    const auto directory=QFileDialog::getExistingDirectory(this,QStringLiteral("Select private export directory"),QString{},QFileDialog::ShowDirsOnly);
    if(directory.isEmpty())return;
    const auto files=write_private_pair(directory,QStringLiteral("knetsentry-security-report-XXXXXX.json"),secreport::json(last_),QStringLiteral("knetsentry-security-report-XXXXXX.md"),secreport::markdown(last_));
    if(files.first.isEmpty()||files.second.isEmpty()){
        status_message(status_,StatusTone::error,QStringLiteral("Export refused: unable to create both complete private files in the selected directory."));
        return;
    }
    storage_.audit_event(audit::Kind::security_report_exported);
    status_message(status_,StatusTone::success,QStringLiteral("Security report exported (recorded in the operational journal):\n%1\n%2").arg(files.first,files.second));
}
}
