// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "rule_registry.hpp"
#include "rule_review.hpp"
#include "normalized_dialog.hpp"
#include "storage.hpp"
#include "sigma_model.hpp"
#include "rule_authoring_dialog.hpp"
#include "table_copy_menu.hpp"
#include "keyboard_navigation.hpp"
#include <QStringList>
#include <QCheckBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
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
    QDialog dialog(parent);dialog.setObjectName(QStringLiteral("importedRuleDialog"));dialog.setWindowTitle(QStringLiteral("Retained endpoint log rule review"));dialog.resize(1050,700);auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Read-only review of retained, unexpired source records, 200 per page. One finding per matching retained record; duplicate imports are handled by the log store. Imported Sigma subset rules and analyst-authored custom rules (both session-local, never persisted) also match retained endpoint records; unsupported Sigma constructs are rejected with explicit reasons, licensing is acknowledged at import, and authored rules are validated and testable in the editor before saving. No network activity, new alert persistence, identity binding or real-time endpoint visibility. Source claims are not proof of an attack. Use source record IDs in local log history; deletion/expiry removes review evidence."),&dialog);note->setWordWrap(true);layout->addWidget(note);
    auto* status=new QLabel(&dialog);status->setWordWrap(true);status->setTextFormat(Qt::PlainText);layout->addWidget(status);
    auto* sigma_bar=new QHBoxLayout;
    auto* sigma_import=new QPushButton(QStringLiteral("Import Sigma rule (bounded subset)..."),&dialog);sigma_import->setObjectName(QStringLiteral("sigmaImportButton"));
    auto* author_button=new QPushButton(QStringLiteral("Author custom rule..."),&dialog);author_button->setObjectName(QStringLiteral("authorRuleButton"));
    auto* sigma_remove=new QPushButton(QStringLiteral("Remove selected custom rule"),&dialog);sigma_remove->setObjectName(QStringLiteral("sigmaRemoveButton"));
    sigma_bar->addWidget(sigma_import);sigma_bar->addWidget(author_button);sigma_bar->addWidget(sigma_remove);layout->addLayout(sigma_bar);
    auto* sigma_list=new QListWidget(&dialog);sigma_list->setObjectName(QStringLiteral("sigmaRuleList"));sigma_list->setMaximumHeight(90);sigma_list->setAccessibleName(QStringLiteral("Custom rules (imported Sigma and analyst-authored, session-local)"));layout->addWidget(sigma_list);
    auto* table=new QTableWidget(0,8,&dialog);table->setObjectName(QStringLiteral("importedRuleTable"));table->setHorizontalHeaderLabels({QStringLiteral("Retained ID"),QStringLiteral("Rule ID / v1"),QStringLiteral("Source label"),QStringLiteral("Sender claim"),QStringLiteral("Outcome claim"),QStringLiteral("Reported time"),QStringLiteral("Record SHA-256"),QStringLiteral("Custom rule matches")});table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->horizontalHeader()->setStretchLastSection(true);install_table_copy_menu(table);layout->addWidget(table);
    auto* newest=new QPushButton(QStringLiteral("Review newest page"),&dialog);auto* older=new QPushButton(QStringLiteral("Older source page"),&dialog);layout->addWidget(newest);layout->addWidget(older);auto* normalized=new QPushButton(QStringLiteral("Preview normalized log finding..."),&dialog);layout->addWidget(normalized);auto* close=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(close);QObject::connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    std::int64_t cursor=0,current_before=0;const auto policy=storage.rule_policy;std::vector<std::optional<events::Event>> projections;
    const auto refresh_sigma=[&]{
        sigma_list->clear();
        for(const auto& rule:storage.imported_rules)sigma_list->addItem(QStringLiteral("%1 — %2 [%3] (%4)").arg(QString::fromStdString(rule.key),QString::fromStdString(rule.title),QString::fromStdString(rule.license),QString::fromStdString(rule.source)));
        sigma_remove->setEnabled(!storage.imported_rules.empty());
    };
    const auto load=[&](std::int64_t before){
        current_before=before;table->setRowCount(0);projections.clear();normalized->setEnabled(false);older->setEnabled(false);cursor=0;
        const auto path=storage.local_log_path();
        if(path.isEmpty()){status->setText(QStringLiteral("Local log store unavailable"));return;}
        if(!QFileInfo::exists(path)){status->setText(QStringLiteral("No retained local logs"));return;}
        const auto page=logs::read(path.toUtf8().toStdString(),before,QDateTime::currentMSecsSinceEpoch());
        if(!page.error.empty()){status->setText(QString::fromStdString(page.error));return;}
        for(const auto& row:page.rows){
            const auto id=imported_rule(row,policy);
            QStringList sigma_keys;
            for(const auto& rule:storage.imported_rules)if(sigma::matches(rule,row.record))sigma_keys.append(QString::fromStdString(rule.key));
            if(!id&&sigma_keys.isEmpty())continue;
            std::optional<events::Event> projection;
            if(id){
                const auto event=events::imported_finding(row,path.toUtf8().toStdString(),policy);
                if(!event){table->setRowCount(0);projections.clear();status->setText(QStringLiteral("Invalid normalized source record; review unavailable"));return;}
                projection=*event;
            }
            projections.push_back(std::move(projection));
            const int i=table->rowCount();table->insertRow(i);
            const QStringList cells{QString::number(static_cast<qlonglong>(row.id)),
                id?QString::fromLatin1(definition(*id).key):QStringLiteral("—"),
                QString::fromStdString(row.scope),QString::fromStdString(row.record.sender),
                QString::fromLatin1(logs::title(row.record.outcome)),QString::fromStdString(row.record.reported),
                QString::fromStdString(row.record_digest),sigma_keys.join(QStringLiteral(", "))};
            for(int c=0;c<cells.size();++c)table->setItem(i,c,new QTableWidgetItem(cells[c]));
        }
        if(!page.rows.empty())cursor=page.rows.back().id;
        older->setEnabled(page.more&&cursor>0);table->resizeColumnsToContents();
        status->setText(QStringLiteral("%1 review findings / %2 source records examined · %3 · %4 custom rules (session-local) · no match is not a safety verdict")
            .arg(table->rowCount()).arg(static_cast<qulonglong>(page.rows.size()))
            .arg(page.more?QStringLiteral("more source pages available"):QStringLiteral("end of page set"))
            .arg(static_cast<qulonglong>(storage.imported_rules.size())));
    };
    const auto import_sigma=[&]{
        const auto path=QFileDialog::getOpenFileName(&dialog,QStringLiteral("Import Sigma rule (documented bounded subset)"),QString{},QStringLiteral("Sigma rules (*.yml *.yaml);;All files (*)"));
        if(path.isEmpty())return;
        const QFileInfo info(path);
        if(info.isSymLink()||!info.isFile()||info.size()>static_cast<qint64>(sigma::max_rule_bytes)){status->setText(QStringLiteral("Sigma import refused: choose a regular non-symlink file up to %1 bytes.").arg(static_cast<qulonglong>(sigma::max_rule_bytes)));return;}
        QFile file(path);
        if(!file.open(QIODevice::ReadOnly)){status->setText(QStringLiteral("Sigma import refused: file unreadable."));return;}
        const auto bytes=file.read(static_cast<qint64>(sigma::max_rule_bytes)+1);
        file.close();
        if(bytes.size()>static_cast<qint64>(sigma::max_rule_bytes)){status->setText(QStringLiteral("Sigma import refused: file exceeds the 64 KiB bound."));return;}
        const auto result=sigma::convert(std::string_view(bytes.constData(),static_cast<std::size_t>(bytes.size())),info.fileName().toStdString());
        if(!result.rule){status->setText(QStringLiteral("Sigma import rejected: %1").arg(QString::fromStdString(result.error)));return;}
        if(storage.imported_rules.size()>=sigma::max_imported_rules){status->setText(QStringLiteral("Imported rule limit (%1) reached; remove one first.").arg(static_cast<qulonglong>(sigma::max_imported_rules)));return;}
        QDialog preview(&dialog);preview.setObjectName(QStringLiteral("sigmaPreviewDialog"));preview.setWindowTitle(QStringLiteral("Sigma import preview and licensing review"));preview.resize(760,540);
        auto* playout=new QVBoxLayout(&preview);
        auto* pnote=new QLabel(QStringLiteral("Review the converted rule and its licensing before import. Imported rules are session-local (never persisted) and match only retained endpoint records in this review. Unsupported Sigma constructs are rejected, never silently reinterpreted. Importing acquires no data and contacts no network."),&preview);
        pnote->setWordWrap(true);pnote->setTextFormat(Qt::PlainText);playout->addWidget(pnote);
        auto* ptext=new QPlainTextEdit(&preview);ptext->setReadOnly(true);ptext->setObjectName(QStringLiteral("sigmaPreviewText"));
        QString preview_text=QStringLiteral("Key: %1").arg(QString::fromStdString(result.rule->key));
        preview_text+=QStringLiteral("\nTitle: %1").arg(QString::fromStdString(result.rule->title));
        preview_text+=QStringLiteral("\nDigest: %1").arg(QString::fromStdString(result.rule->digest));
        preview_text+=QStringLiteral("\nRevision: %1").arg(result.rule->revision);
        preview_text+=QStringLiteral("\nLevel: %1").arg(QString::fromStdString(result.rule->level));
        preview_text+=QStringLiteral("\nATT&CK: %1").arg(result.rule->attack.empty()?QStringLiteral("(none)"):QString::fromStdString(result.rule->attack));
        preview_text+=QStringLiteral("\nLicense (from file): %1").arg(result.rule->license.empty()?QStringLiteral("(none — state it below)"):QString::fromStdString(result.rule->license));
        preview_text+=QStringLiteral("\nSource file: %1").arg(QString::fromStdString(result.rule->source));
        preview_text+=QStringLiteral("\nLogsource claim: %1").arg(QString::fromStdString(result.rule->logsource));
        preview_text+=QStringLiteral("\n\nConversion evidence:\n%1").arg(QString::fromStdString(result.rule->evidence));
        ptext->setPlainText(preview_text);playout->addWidget(ptext);
        playout->addWidget(new QLabel(QStringLiteral("License claim (required):"),&preview));
        auto* license_edit=new QLineEdit(QString::fromStdString(result.rule->license),&preview);license_edit->setObjectName(QStringLiteral("sigmaLicenseEdit"));license_edit->setMaxLength(static_cast<int>(sigma::max_license));playout->addWidget(license_edit);
        auto* ack=new QCheckBox(QStringLiteral("I have reviewed the third-party rule licensing and accept responsibility for this import."),&preview);ack->setObjectName(QStringLiteral("sigmaLicenseAck"));playout->addWidget(ack);
        auto* pbuttons=new QDialogButtonBox(QDialogButtonBox::Cancel|QDialogButtonBox::Ok,&preview);pbuttons->button(QDialogButtonBox::Ok)->setText(QStringLiteral("Import"));playout->addWidget(pbuttons);
        const auto validate=[&]{pbuttons->button(QDialogButtonBox::Ok)->setEnabled(sigma::valid_text(license_edit->text().toStdString(),sigma::max_license)&&ack->isChecked());};
        QObject::connect(license_edit,&QLineEdit::textChanged,&preview,[&]{validate();});
        QObject::connect(ack,&QCheckBox::toggled,&preview,[&]{validate();});
        QObject::connect(pbuttons,&QDialogButtonBox::rejected,&preview,&QDialog::reject);
        QObject::connect(pbuttons,&QDialogButtonBox::accepted,&preview,[&]{
            auto rule=*result.rule;
            rule.license=license_edit->text().toStdString();
            storage.imported_rules.push_back(std::move(rule));
            status->setText(QStringLiteral("Imported %1 (session-local; license recorded; not persisted).").arg(QString::fromStdString(storage.imported_rules.back().key)));
            preview.accept();
        });
        validate();
        prepare_accessible_dialog(&preview);
        if(preview.exec()==QDialog::Accepted){refresh_sigma();load(current_before);}
    };
    QObject::connect(sigma_import,&QPushButton::clicked,&dialog,[&]{import_sigma();});
    QObject::connect(author_button,&QPushButton::clicked,&dialog,[&]{if(show_rule_authoring(&dialog,storage)){refresh_sigma();load(current_before);}});
    QObject::connect(sigma_remove,&QPushButton::clicked,&dialog,[&]{
        const int row=sigma_list->currentRow();
        if(row<0||static_cast<std::size_t>(row)>=storage.imported_rules.size()){status->setText(QStringLiteral("Select a custom rule first."));return;}
        storage.imported_rules.erase(storage.imported_rules.begin()+row);
        status->setText(QStringLiteral("Custom rule removed (session-local)."));refresh_sigma();load(current_before);
    });
    QObject::connect(table,&QTableWidget::itemSelectionChanged,&dialog,[&]{
        const int row=table->currentRow();
        normalized->setEnabled(row>=0&&static_cast<std::size_t>(row)<projections.size()&&projections[static_cast<std::size_t>(row)].has_value()&&!table->selectedItems().isEmpty());
    });
    QObject::connect(normalized,&QPushButton::clicked,&dialog,[&]{
        const int row=table->currentRow();
        if(row>=0&&static_cast<std::size_t>(row)<projections.size()&&projections[static_cast<std::size_t>(row)]&&!table->selectedItems().isEmpty())show_normalized(&dialog,*projections[static_cast<std::size_t>(row)]);
    });
    QObject::connect(newest,&QPushButton::clicked,&dialog,[&]{load(0);});QObject::connect(older,&QPushButton::clicked,&dialog,[&]{if(cursor>0)load(cursor);});
    refresh_sigma();prepare_accessible_dialog(&dialog);load(0);dialog.exec();
}
}
