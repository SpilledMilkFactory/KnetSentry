// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "playbooks_page.hpp"
#include "playbook_registry.hpp"
#include "audit_dialog.hpp"
#include "table_copy_menu.hpp"
#include <QComboBox>
#include <QDateTime>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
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
        update_buttons();return;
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
}
void PlaybooksPage::update_buttons() {
    const bool incident_selected=incident_combo_->currentData().toLongLong()>0;
    const bool playbook_selected=!playbook_combo_->currentData().toString().isEmpty();
    start_button_->setEnabled(incident_selected&&playbook_selected&&!instance_started_);
    remove_button_->setEnabled(instance_started_);
    const int row=step_table_->currentRow();
    bool row_done=false;
    if(row>=0)if(const auto* item=step_table_->item(row,3))row_done=item->text().startsWith(QStringLiteral("Done"));
    done_button_->setEnabled(instance_started_&&row>=0&&!row_done);
    undone_button_->setEnabled(instance_started_&&row>=0&&row_done);
}
}
