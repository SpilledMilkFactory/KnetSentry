// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "rule_registry.hpp"
#include "rule_review.hpp"
#include "normalized_dialog.hpp"
#include "storage.hpp"
#include "table_copy_menu.hpp"
#include "keyboard_navigation.hpp"
#include <QStringList>
#include <QCheckBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileInfo>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>
#include <QVBoxLayout>
namespace ks {
inline bool edit_rule_policy(QWidget* parent,RulePolicy& policy,bool active){
    QDialog dialog(parent);dialog.setObjectName(QStringLiteral("ruleRegistryDialog"));dialog.setWindowTitle(QStringLiteral("Defensive rule registry and policy"));dialog.resize(1200,660);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Version 1 rules. Review hints only, not verified attacks. Threshold 0 means default; overrides may lower bounded diversity thresholds only. Unchecking suppresses future evaluation, not existing evidence. Policy is temporary, defaults on restart; applies to next approved capture and subsequent saved/DNS/log reviews. Existing history is unchanged. Capture-active policy is read-only."),&dialog);note->setWordWrap(true);layout->addWidget(note);
    auto* table=new QTableWidget(static_cast<int>(rule_registry.size()),8,&dialog);table->setObjectName(QStringLiteral("ruleRegistryTable"));table->setHorizontalHeaderLabels({QStringLiteral("Rule ID / version"),QStringLiteral("Rule"),QStringLiteral("Evidence"),QStringLiteral("Window"),QStringLiteral("Default"),QStringLiteral("Enabled"),QStringLiteral("Override"),QStringLiteral("Level / ATT&CK lead")});table->setEditTriggers(QAbstractItemView::NoEditTriggers);layout->addWidget(table);install_table_copy_menu(table);
    std::array<QCheckBox*,rule_registry.size()> enabled{};std::array<QSpinBox*,rule_registry.size()> threshold{};
    for(std::size_t i=0;i<rule_registry.size();++i){const auto& d=rule_registry[i];const auto row=static_cast<int>(i);
        const auto item=[&](int col,const QString& text){table->setItem(row,col,new QTableWidgetItem(text));};
        item(0,QString::fromLatin1(d.key)+QStringLiteral(" / v1"));item(1,QString::fromLatin1(d.title));item(2,QString::fromLatin1(d.evidence));item(3,QString::fromLatin1(d.window));item(4,d.id==RuleId::dns_rcode?QStringLiteral("5 / 8"):QString::number(d.threshold));item(7,QString::fromLatin1(d.level)+QStringLiteral(" / ")+QString::fromLatin1(d.attack));
        enabled[i]=new QCheckBox(table);enabled[i]->setChecked(policy.enabled(d.id));enabled[i]->setEnabled(!active);enabled[i]->setAccessibleName(QString::fromLatin1(d.key)+QStringLiteral(" enabled"));table->setCellWidget(row,5,enabled[i]);
        threshold[i]=new QSpinBox(table);threshold[i]->setRange(0,static_cast<int>(d.threshold));threshold[i]->setSpecialValueText(QStringLiteral("Default"));threshold[i]->setValue(static_cast<int>(policy.override_value(d.id)));threshold[i]->setEnabled(!active&&d.minimum<d.threshold);threshold[i]->setAccessibleName(QString::fromLatin1(d.key)+QStringLiteral(" threshold"));table->setCellWidget(row,6,threshold[i]);
    }
    table->resizeColumnsToContents();table->horizontalHeader()->setStretchLastSection(true);
    auto* error=new QLabel(&dialog);error->setWordWrap(true);layout->addWidget(error);
    auto* buttons=new QDialogButtonBox(QDialogButtonBox::Cancel|QDialogButtonBox::Apply|QDialogButtonBox::RestoreDefaults,&dialog);layout->addWidget(buttons);buttons->button(QDialogButtonBox::Apply)->setEnabled(!active);buttons->button(QDialogButtonBox::RestoreDefaults)->setEnabled(!active);
    QObject::connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    QObject::connect(buttons->button(QDialogButtonBox::RestoreDefaults),&QPushButton::clicked,&dialog,[&]{for(std::size_t i=0;i<rule_registry.size();++i){enabled[i]->setChecked(true);threshold[i]->setValue(0);}error->clear();});
    QObject::connect(buttons->button(QDialogButtonBox::Apply),&QPushButton::clicked,&dialog,[&]{RulePolicy candidate;for(std::size_t i=0;i<rule_registry.size();++i){const auto& d=rule_registry[i];if(!candidate.set(d.id,enabled[i]->isChecked(),static_cast<unsigned>(threshold[i]->value()))){error->setText(QStringLiteral("Invalid override for %1; use 0 or %2–%3.").arg(QString::fromLatin1(d.key)).arg(d.minimum).arg(d.threshold));return;}}policy=candidate;dialog.accept();});
    prepare_accessible_dialog(&dialog);return dialog.exec()==QDialog::Accepted;
}
inline void show_imported_rule_review(QWidget* parent,Storage& storage){
    QDialog dialog(parent);dialog.setObjectName(QStringLiteral("importedRuleDialog"));dialog.setWindowTitle(QStringLiteral("Retained endpoint log rule review"));dialog.resize(1050,630);auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Read-only review of retained, unexpired source records, 200 per page. One finding per matching retained record; duplicate imports are handled by the log store. No network activity, new alert persistence, identity binding or real-time endpoint visibility. Source claims are not proof of an attack. Use source record IDs in local log history; deletion/expiry removes review evidence."),&dialog);note->setWordWrap(true);layout->addWidget(note);
    auto* status=new QLabel(&dialog);status->setWordWrap(true);status->setTextFormat(Qt::PlainText);layout->addWidget(status);
    auto* table=new QTableWidget(0,7,&dialog);table->setObjectName(QStringLiteral("importedRuleTable"));table->setHorizontalHeaderLabels({QStringLiteral("Retained ID"),QStringLiteral("Rule ID / v1"),QStringLiteral("Source label"),QStringLiteral("Sender claim"),QStringLiteral("Outcome claim"),QStringLiteral("Reported time"),QStringLiteral("Record SHA-256")});table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->horizontalHeader()->setStretchLastSection(true);install_table_copy_menu(table);layout->addWidget(table);
    auto* newest=new QPushButton(QStringLiteral("Review newest page"),&dialog);auto* older=new QPushButton(QStringLiteral("Older source page"),&dialog);layout->addWidget(newest);layout->addWidget(older);auto* normalized=new QPushButton(QStringLiteral("Preview normalized log finding..."),&dialog);layout->addWidget(normalized);auto* close=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(close);QObject::connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    std::int64_t cursor=0;const auto policy=storage.rule_policy;std::vector<events::Event> projections;
    const auto load=[&](std::int64_t before){table->setRowCount(0);projections.clear();normalized->setEnabled(false);older->setEnabled(false);cursor=0;const auto path=storage.local_log_path();if(path.isEmpty()){status->setText(QStringLiteral("Local log store unavailable"));return;}if(!QFileInfo::exists(path)){status->setText(QStringLiteral("No retained local logs"));return;}const auto page=logs::read(path.toUtf8().toStdString(),before,QDateTime::currentMSecsSinceEpoch());if(!page.error.empty()){status->setText(QString::fromStdString(page.error));return;}
        for(const auto& row:page.rows){const auto id=imported_rule(row,policy);if(!id)continue;const auto event=events::imported_finding(row,path.toUtf8().toStdString(),policy);if(!event){table->setRowCount(0);projections.clear();status->setText(QStringLiteral("Invalid normalized source record; review unavailable"));return;}projections.push_back(*event);const int i=table->rowCount();table->insertRow(i);const QStringList cells{QString::number(static_cast<qlonglong>(row.id)),QString::fromLatin1(definition(*id).key),QString::fromStdString(row.scope),QString::fromStdString(row.record.sender),QString::fromLatin1(logs::title(row.record.outcome)),QString::fromStdString(row.record.reported),QString::fromStdString(row.record_digest)};for(int c=0;c<cells.size();++c)table->setItem(i,c,new QTableWidgetItem(cells[c]));}
        if(!page.rows.empty())cursor=page.rows.back().id;
        older->setEnabled(page.more&&cursor>0);table->resizeColumnsToContents();status->setText(QStringLiteral("%1 review findings / %2 source records examined · %3 · no match is not a safety verdict").arg(table->rowCount()).arg(static_cast<qulonglong>(page.rows.size())).arg(page.more?QStringLiteral("more source pages available"):QStringLiteral("end of page set")));};
    QObject::connect(table,&QTableWidget::itemSelectionChanged,&dialog,[&]{normalized->setEnabled(table->currentRow()>=0&&static_cast<std::size_t>(table->currentRow())<projections.size()&&!table->selectedItems().isEmpty());});
    QObject::connect(normalized,&QPushButton::clicked,&dialog,[&]{const int row=table->currentRow();if(row>=0&&static_cast<std::size_t>(row)<projections.size()&&!table->selectedItems().isEmpty())show_normalized(&dialog,projections[static_cast<std::size_t>(row)]);});
    QObject::connect(newest,&QPushButton::clicked,&dialog,[&]{load(0);});QObject::connect(older,&QPushButton::clicked,&dialog,[&]{if(cursor>0)load(cursor);});prepare_accessible_dialog(&dialog);load(0);dialog.exec();
}
}
