// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "playbooks_page.hpp"
#include "playbook_registry.hpp"
#include "response_actions.hpp"
#include "audit_dialog.hpp"
#include "incident_report_dialog.hpp"
#include "table_copy_menu.hpp"
#include <QComboBox>
#include <QDateTime>
#include <QFileInfo>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <algorithm>
namespace ks {
namespace {
QString incident_label(const HistoryRow& row) {
    return QStringLiteral("#%1 · %2 · %3 · %4")
        .arg(QString::number(static_cast<qlonglong>(row.key)),
             QString::fromStdString(row.rule),
             audit_time(row.started_ms),
             QString::fromLatin1(incident_state_title(row.state)));
}
}
PlaybooksPage::PlaybooksPage(Storage& storage, QWidget* parent) : QWidget(parent), storage_(storage) {
    auto* layout=new QVBoxLayout(this);
    auto* note=new QLabel(QStringLiteral("Response playbooks are documented, code-reviewed procedures covering investigation, containment planning, remediation, recovery and lessons learned. Starting a playbook or checking a step records analyst progress only and never initiates any action; containment, remediation and recovery changes are documented as analyst notes and executing them belongs to the separate approval-gated response workflow. Progress is retained per incident, journaled and shown in the incident timeline. Definitions ship with the application; analyst-authored playbooks are a planned later increment."),this);
    note->setWordWrap(true);note->setTextFormat(Qt::PlainText);layout->addWidget(note);
    status_=new QLabel(this);status_->setWordWrap(true);status_->setTextFormat(Qt::PlainText);status_->setObjectName(QStringLiteral("playbookStatus"));layout->addWidget(status_);
    auto* incident_row=new QHBoxLayout;layout->addLayout(incident_row);
    incident_row->addWidget(new QLabel(QStringLiteral("Incident"),this));
    incident_combo_=new QComboBox(this);incident_combo_->setObjectName(QStringLiteral("playbookIncidentCombo"));incident_row->addWidget(incident_combo_,1);
    auto* refresh_button=new QPushButton(QStringLiteral("Refresh incidents"),this);refresh_button->setObjectName(QStringLiteral("playbookRefreshIncidents"));incident_row->addWidget(refresh_button);
    export_button_=new QPushButton(QStringLiteral("Export incident report..."),this);export_button_->setObjectName(QStringLiteral("playbookExportReport"));incident_row->addWidget(export_button_);
    auto* playbook_row=new QHBoxLayout;layout->addLayout(playbook_row);
    playbook_row->addWidget(new QLabel(QStringLiteral("Playbook"),this));
    playbook_combo_=new QComboBox(this);playbook_combo_->setObjectName(QStringLiteral("playbookDefinitionCombo"));playbook_row->addWidget(playbook_combo_,1);
    for(const auto& definition:playbook_registry)
        playbook_combo_->addItem(QStringLiteral("%1 (%2)").arg(QString::fromLatin1(definition.title),QString::fromLatin1(definition.key)),QString::fromLatin1(definition.key));
    progress_=new QLabel(this);progress_->setWordWrap(true);progress_->setTextFormat(Qt::PlainText);progress_->setObjectName(QStringLiteral("playbookProgress"));layout->addWidget(progress_);
    step_table_=new QTableWidget(0,4,this);step_table_->setObjectName(QStringLiteral("playbookStepTable"));install_table_copy_menu(step_table_);
    step_table_->setHorizontalHeaderLabels({QStringLiteral("Phase"),QStringLiteral("#"),QStringLiteral("Instruction"),QStringLiteral("Status")});
    step_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);step_table_->setSelectionBehavior(QAbstractItemView::SelectRows);step_table_->setSelectionMode(QAbstractItemView::SingleSelection);step_table_->setAlternatingRowColors(true);step_table_->horizontalHeader()->setStretchLastSection(false);step_table_->setColumnWidth(2,720);
    layout->addWidget(step_table_,1);
    auto* buttons=new QHBoxLayout;layout->addLayout(buttons);
    start_button_=new QPushButton(QStringLiteral("Start playbook on selected incident"),this);start_button_->setObjectName(QStringLiteral("playbookStart"));
    remove_button_=new QPushButton(QStringLiteral("Remove playbook from incident..."),this);remove_button_->setObjectName(QStringLiteral("playbookRemove"));
    done_button_=new QPushButton(QStringLiteral("Mark selected step done"),this);done_button_->setObjectName(QStringLiteral("playbookStepDone"));
    undone_button_=new QPushButton(QStringLiteral("Mark selected step not done"),this);undone_button_=new QPushButton(QStringLiteral("playbookStepUndone"));
    for(auto* button:{start_button_,remove_button_,done_button_,undone_button_})buttons->addWidget(button);
    buttons->addStretch(1);
    connect(refresh_button,&QPushButton::clicked,this,[this]{load_incidents();});
    connect(export_button_,&QPushButton::clicked,this,[this]{
        const auto key=incident_combo_->currentData().toLongLong();
        if(key<=0)return;
        export_incident_report(this,storage_,key,status_);
    });
    connect(incident_combo_,&QComboBox::currentIndexChanged,this,[this](int){load_steps();});
    connect(playbook_combo_,&QComboBox::currentIndexChanged,this,[this](int){load_steps();});
    connect(step_table_,&QTableWidget::itemSelectionChanged,this,[this]{update_buttons();});
    connect(start_button_,&QPushButton::clicked,this,[this]{
        const auto key=incident_combo_->currentData().toLongLong();
        const auto playbook=playbook_combo_->currentData().toString().toStdString();
        if(key<=0||playbook.empty())return;
        std::string error;
        if(!start_incident_playbook(storage_.alert_history_path(true).toUtf8().toStdString(),key,playbook,QDateTime::currentMSecsSinceEpoch(),error)){status_->setText(QString::fromStdString(error));return;}
        storage_.audit_event(audit::Kind::playbook_started,key);
        status_->setText(QStringLiteral("Playbook started; progress is documentation only and initiates no action."));
        load_steps();
    });
    connect(remove_button_,&QPushButton::clicked,this,[this]{
        const auto key=incident_combo_->currentData().toLongLong();
        const auto playbook=playbook_combo_->currentData().toString().toStdString();
        if(key<=0||playbook.empty()||!instance_started_)return;
        if(QMessageBox::question(this,QStringLiteral("Remove playbook"),QStringLiteral("Remove this playbook and its checked-step progress from the incident? The removal is journaled; notes, evidence associations and other history are not touched."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;
        std::string error;
        if(!remove_incident_playbook(storage_.alert_history_path(true).toUtf8().toStdString(),key,playbook,error)){status_->setText(QString::fromStdString(error));return;}
        storage_.audit_event(audit::Kind::playbook_removed,key);
        status_->setText(QStringLiteral("Playbook removed; the removal is recorded in the operational journal."));
        load_steps();
    });
    const auto set_step=[this](bool done){
        const int row=step_table_->currentRow();
        if(row<0||!instance_started_)return;
        const auto* item=step_table_->item(row,0);
        if(!item)return;
        const auto step=static_cast<std::size_t>(item->data(Qt::UserRole).toULongLong());
        const auto key=incident_combo_->currentData().toLongLong();
        const auto playbook=playbook_combo_->currentData().toString().toStdString();
        std::string error;
        if(!set_incident_playbook_step(storage_.alert_history_path(true).toUtf8().toStdString(),key,playbook,step,done,QDateTime::currentMSecsSinceEpoch(),error)){status_->setText(QString::fromStdString(error));return;}
        storage_.audit_event(done?audit::Kind::playbook_step_checked:audit::Kind::playbook_step_unchecked,key);
        status_->setText(done?QStringLiteral("Step checked; progress recorded without initiating any action."):QStringLiteral("Step unchecked; the change is recorded in the operational journal."));
        load_steps();
        step_table_->selectRow(row);
    };
    connect(done_button_,&QPushButton::clicked,this,[set_step]{set_step(true);});
    connect(undone_button_,&QPushButton::clicked,this,[set_step]{set_step(false);});
    auto* response_group=new QGroupBox(QStringLiteral("Response actions"),this);
    response_group->setObjectName(QStringLiteral("responseActionsGroup"));
    auto* response_layout=new QVBoxLayout(response_group);
    auto* response_note=new QLabel(QStringLiteral("Local, evidence-preserving actions on segments already associated with the selected incident. The framework is disabled by default (Settings); every execution requires its own explicit approval; every request outcome is recorded in the incident response log and timeline. No action performs containment, changes configuration, or acts against monitored endpoints."),this);
    response_note->setWordWrap(true);response_note->setTextFormat(Qt::PlainText);response_layout->addWidget(response_note);
    response_status_=new QLabel(this);response_status_->setWordWrap(true);response_status_->setTextFormat(Qt::PlainText);response_status_->setObjectName(QStringLiteral("responseActionsStatus"));response_layout->addWidget(response_status_);
    auto* response_row=new QHBoxLayout;response_layout->addLayout(response_row);
    response_row->addWidget(new QLabel(QStringLiteral("Segment"),this));
    response_segment_combo_=new QComboBox(this);response_segment_combo_->setObjectName(QStringLiteral("responseSegmentCombo"));response_row->addWidget(response_segment_combo_,1);
    response_row->addWidget(new QLabel(QStringLiteral("Action"),this));
    response_action_combo_=new QComboBox(this);response_action_combo_->setObjectName(QStringLiteral("responseActionCombo"));
    for(const auto& definition:response_action_registry)
        response_action_combo_->addItem(QString::fromLatin1(definition.title),QString::fromLatin1(definition.key));
    response_row->addWidget(response_action_combo_,1);
    response_request_button_=new QPushButton(QStringLiteral("Request action..."),this);response_request_button_->setObjectName(QStringLiteral("responseActionRequest"));response_row->addWidget(response_request_button_);
    response_log_table_=new QTableWidget(0,5,this);response_log_table_->setObjectName(QStringLiteral("responseLogTable"));install_table_copy_menu(response_log_table_);
    response_log_table_->setHorizontalHeaderLabels({QStringLiteral("UTC"),QStringLiteral("Action"),QStringLiteral("Target"),QStringLiteral("Outcome"),QStringLiteral("Detail")});
    response_log_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);response_log_table_->setSelectionBehavior(QAbstractItemView::SelectRows);response_log_table_->setSelectionMode(QAbstractItemView::SingleSelection);response_log_table_->setAlternatingRowColors(true);response_log_table_->horizontalHeader()->setStretchLastSection(true);
    response_layout->addWidget(response_log_table_);
    layout->addWidget(response_group);
    connect(response_segment_combo_,&QComboBox::currentIndexChanged,this,[this](int){update_response_buttons();});
    connect(response_action_combo_,&QComboBox::currentIndexChanged,this,[this](int){update_response_buttons();});
    connect(response_request_button_,&QPushButton::clicked,this,[this]{
        const auto key=incident_combo_->currentData().toLongLong();
        const auto segment=response_segment_combo_->currentData().toString().toStdString();
        const auto action_key=response_action_combo_->currentData().toString().toStdString();
        if(key<=0||segment.empty()||action_key.empty())return;
        const auto now=QDateTime::currentMSecsSinceEpoch();
        const auto path=storage_.alert_history_path(true).toUtf8().toStdString();
        const auto log=[&](ResponseOutcome outcome,const std::string& detail){
            std::string error;
            if(!log_response_action(path,key,action_key,segment,outcome,detail,now,error))
                response_status_->setText(QStringLiteral("Response log unavailable: ")+QString::fromStdString(error));
        };
        if(!storage_.response_actions_enabled){
            log(ResponseOutcome::refused_disabled,"Framework disabled; enable it in Settings.");
            response_status_->setText(QStringLiteral("Refused: the response-action framework is disabled. The refusal was recorded in the incident response log."));
            load_response();return;
        }
        const auto* definition=find_response_action(action_key);
        if(!definition){
            log(ResponseOutcome::refused_invalid,"Unknown action.");
            response_status_->setText(QStringLiteral("Refused: unknown action. The refusal was recorded in the incident response log."));
            load_response();return;
        }
        bool associated=false;
        {   std::string error;const auto read_path=storage_.alert_history_path();
            if(!read_path.isEmpty()&&QFileInfo::exists(read_path))
                for(const auto& entry:read_incident_evidence(read_path.toUtf8().toStdString(),key,error))
                    if(entry.segment==segment){associated=true;break;}
        }
        if(!associated){
            log(ResponseOutcome::refused_unauthorized,"Target segment is not associated with this incident.");
            response_status_->setText(QStringLiteral("Refused: the target segment is not associated with this incident. The refusal was recorded in the incident response log."));
            load_response();return;
        }
        const auto prompt=QStringLiteral("Action: %1\nTarget: %2\n\n%3\n\nApprove this action?")
            .arg(QString::fromLatin1(definition->title),QString::fromStdString(segment),QString::fromLatin1(definition->effect));
        if(QMessageBox::question(this,QStringLiteral("Approve response action"),prompt,QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes){
            log(ResponseOutcome::refused_cancelled,"Operator cancelled the approval dialog.");
            response_status_->setText(QStringLiteral("Cancelled; the refusal was recorded in the incident response log."));
            load_response();return;
        }
        ResponseOutcome outcome=ResponseOutcome::completed;std::string detail;
        if(definition->id==ResponseAction::protect_segment){
            if(storage_.change_protection(QString::fromStdString(segment),true))detail="Protection enabled within the existing budget.";
            else{outcome=ResponseOutcome::failed;detail=storage_.evidence_status().toStdString();}
        } else {
            storage_.queue_evidence(QString::fromStdString(segment),false,false);
            outcome=ResponseOutcome::deferred;
            detail="Queued for asynchronous fingerprint recheck; the result arrives via the evidence fingerprint journal entries.";
        }
        log(outcome,detail);
        response_status_->setText(QString::fromLatin1(response_outcome_title(outcome))+(detail.empty()?QString{}:QStringLiteral(" · ")+QString::fromStdString(detail)));
        load_response();
    });
    load_incidents();
}
void PlaybooksPage::refresh() { load_incidents(); }
void PlaybooksPage::load_incidents() {
    const auto previous=incident_combo_->currentData().toLongLong();
    incidents_.clear();incident_combo_->clear();
    std::string error;const auto path=storage_.alert_history_path();
    if(path.isEmpty())error="History storage unavailable";
    else if(QFileInfo::exists(path)){const auto page=read_alert_history(path.toUtf8().toStdString(),0);error=page.error;incidents_=page.rows;}
    int restore=-1;
    for(std::size_t i=0;i<incidents_.size();++i){
        incident_combo_->addItem(incident_label(incidents_[i]),QVariant::fromValue<qlonglong>(static_cast<qlonglong>(incidents_[i].key)));
        if(static_cast<qlonglong>(incidents_[i].key)==previous)restore=static_cast<int>(i);
    }
    if(restore>=0)incident_combo_->setCurrentIndex(restore);
    if(!error.empty())status_->setText(QString::fromStdString(error));
    else if(incidents_.empty())status_->setText(QStringLiteral("No retained incidents; playbooks can be browsed below and started once alerts are retained."));
    else status_->clear();
    load_steps();
}
void PlaybooksPage::load_steps() {
    step_table_->setRowCount(0);step_table_->clearSelection();progress_rows_.clear();instance_started_=false;
    const auto key=incident_combo_->currentData().toLongLong();
    const auto playbook=playbook_combo_->currentData().toString().toStdString();
    const auto* definition=find_playbook(playbook);
    std::int64_t started_ms=0;
    if(key>0&&!playbook.empty()){
        std::string error;const auto path=storage_.alert_history_path();
        if(!path.isEmpty()&&QFileInfo::exists(path)){
            for(const auto& instance:read_incident_playbooks(path.toUtf8().toStdString(),key,error))
                if(instance.playbook==playbook){instance_started_=true;started_ms=instance.started_ms;}
            if(instance_started_)progress_rows_=read_incident_playbook_progress(path.toUtf8().toStdString(),key,playbook,error);
            if(!error.empty())status_->setText(QString::fromStdString(error));
        }
    }
    if(!definition){
        progress_->setText(playbook.empty()?QStringLiteral("Select a playbook."):QStringLiteral("Playbook '%1' is no longer in the registry; retained progress is preserved.").arg(QString::fromStdString(playbook)));
        update_buttons();
        load_response();
        return;
    }
    std::size_t checked=0,outside=0;
    for(const auto& row:progress_rows_){if(row.step<definition->step_count)++checked;else ++outside;}
    step_table_->setRowCount(static_cast<int>(definition->step_count));
    for(std::size_t i=0;i<definition->step_count;++i){
        const auto& step=definition->steps[i];
        const PlaybookProgress* done_row=nullptr;
        for(const auto& row:progress_rows_)if(row.step==i){done_row=&row;break;}
        auto* phase_item=new QTableWidgetItem(QString::fromLatin1(playbook_phase_title(step.phase)));
        phase_item->setData(Qt::UserRole,QVariant::fromValue<qulonglong>(static_cast<qulonglong>(i)));
        step_table_->setItem(static_cast<int>(i),0,phase_item);
        step_table_->setItem(static_cast<int>(i),1,new QTableWidgetItem(QString::number(static_cast<qulonglong>(i+1))));
        step_table_->setItem(static_cast<int>(i),2,new QTableWidgetItem(QString::fromLatin1(step.text)));
        step_table_->setItem(static_cast<int>(i),3,new QTableWidgetItem(done_row?QStringLiteral("Done · ")+audit_time(done_row->done_ms):QStringLiteral("—")));
    }
    step_table_->resizeColumnsToContents();step_table_->setColumnWidth(2,720);
    QString progress_text;
    if(instance_started_){
        progress_text=QStringLiteral("Started %1 · %2/%3 steps checked").arg(audit_time(started_ms)).arg(static_cast<qulonglong>(checked)).arg(static_cast<qulonglong>(definition->step_count));
        if(outside)progress_text+=QStringLiteral(" · %1 checked steps not in the current definition").arg(static_cast<qulonglong>(outside));
    } else if(key<=0) progress_text=QStringLiteral("Select an incident to start this playbook.");
    else progress_text=QStringLiteral("Not started on the selected incident.");
    progress_->setText(progress_text);
    update_buttons();
    load_response();
}
void PlaybooksPage::load_response() {
    response_status_->setText(storage_.response_actions_enabled
        ? QStringLiteral("Framework enabled. Every action requires explicit approval and targets only segments associated with the selected incident.")
        : QStringLiteral("Framework disabled; enable it in Settings. Requests are refused and recorded in the response log."));
    const auto key=incident_combo_->currentData().toLongLong();
    const auto previous=response_segment_combo_->currentData().toString();
    response_segment_combo_->clear();response_segments_.clear();
    std::string error;const auto path=storage_.alert_history_path();
    std::vector<ResponseLogEntry> entries;
    if(key>0&&!path.isEmpty()&&QFileInfo::exists(path)){
        for(const auto& entry:read_incident_evidence(path.toUtf8().toStdString(),key,error)){
            if(std::find(response_segments_.begin(),response_segments_.end(),entry.segment)==response_segments_.end()){
                response_segments_.push_back(entry.segment);
                response_segment_combo_->addItem(QString::fromStdString(entry.segment),QString::fromStdString(entry.segment));
            }
        }
        entries=read_response_log(path.toUtf8().toStdString(),key,error);
    }
    int restore=-1;
    for(int i=0;i<response_segment_combo_->count();++i)
        if(response_segment_combo_->itemData(i).toString()==previous)restore=i;
    if(restore>=0)response_segment_combo_->setCurrentIndex(restore);
    response_log_table_->setRowCount(0);
    const std::size_t shown=std::min<std::size_t>(entries.size(),50);
    response_log_table_->setRowCount(static_cast<int>(shown));
    for(std::size_t i=0;i<shown;++i){
        const auto& entry=entries[i];
        const auto* definition=find_response_action(entry.action);
        const QStringList cells{audit_time(entry.at_ms),
            definition?QString::fromLatin1(definition->title):QString::fromStdString(entry.action),
            QString::fromStdString(entry.target),
            QString::fromLatin1(response_outcome_title(entry.outcome)),
            QString::fromStdString(entry.detail)};
        for(int c=0;c<cells.size();++c)response_log_table_->setItem(static_cast<int>(i),c,new QTableWidgetItem(cells.at(c)));
    }
    response_log_table_->resizeColumnsToContents();
    if(!error.empty())response_status_->setText(QString::fromStdString(error));
    else if(entries.size()>shown)response_status_->setText(QStringLiteral("Showing newest %1 of %2 response log entries.").arg(static_cast<qulonglong>(shown)).arg(static_cast<qulonglong>(entries.size())));
    update_response_buttons();
}
void PlaybooksPage::update_response_buttons() {
    response_request_button_->setEnabled(storage_.response_actions_enabled
        &&incident_combo_->currentData().toLongLong()>0
        &&!response_segment_combo_->currentData().toString().isEmpty()
        &&!response_action_combo_->currentData().toString().isEmpty());
}
void PlaybooksPage::update_buttons() {
    const bool incident_selected=incident_combo_->currentData().toLongLong()>0;
    const bool playbook_selected=!playbook_combo_->currentData().toString().isEmpty();
    export_button_->setEnabled(incident_selected);
    start_button_->setEnabled(incident_selected&&playbook_selected&&!instance_started_);
    remove_button_->setEnabled(instance_started_);
    const int row=step_table_->currentRow();
    bool row_done=false;
    if(row>=0)if(const auto* item=step_table_->item(row,3))row_done=item->text().startsWith(QStringLiteral("Done"));
    done_button_->setEnabled(instance_started_&&row>=0&&!row_done);
    undone_button_->setEnabled(instance_started_&&row>=0&&row_done);
}
}
