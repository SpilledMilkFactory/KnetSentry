// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "rule_authoring.hpp"
#include "storage.hpp"
#include "keyboard_navigation.hpp"
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>
namespace ks {
// Analyst rule editor over the bounded endpoint-log exact-match subset.
// Drafts are validated live, tested against synthetic fixtures and retained
// endpoint records, and saved as session-local custom rules that participate
// in the retained endpoint log review. Returns true when a rule was saved.
inline bool show_rule_authoring(QWidget* parent,Storage& storage){
    QDialog dialog(parent);dialog.setObjectName(QStringLiteral("ruleAuthoringDialog"));dialog.setWindowTitle(QStringLiteral("Author custom detection rule (session-local)"));dialog.resize(860,760);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Author a custom rule over the bounded endpoint-log exact-match subset (kind / outcome / sender / application; at least one matcher required). The draft is validated as you type and can be tested against synthetic fixtures and retained endpoint records before saving. Saved rules are session-local (never persisted), appear alongside imported Sigma rules in the retained endpoint log review, and match only retained endpoint-format records. Saving acquires no data, contacts no network and writes no files. Source claims are not proof of an attack."),&dialog);
    note->setWordWrap(true);note->setTextFormat(Qt::PlainText);layout->addWidget(note);
    auto* form=new QFormLayout;
    auto* title_edit=new QLineEdit(&dialog);title_edit->setObjectName(QStringLiteral("authorTitleEdit"));title_edit->setMaxLength(static_cast<int>(sigma::max_title));title_edit->setPlaceholderText(QStringLiteral("Required, single line, up to 200 characters"));
    auto* kind_combo=new QComboBox(&dialog);kind_combo->setObjectName(QStringLiteral("authorKindCombo"));kind_combo->addItems({QStringLiteral("Any"),QStringLiteral("syslog"),QStringLiteral("authentication"),QStringLiteral("privilege"),QStringLiteral("integrity")});
    auto* outcome_combo=new QComboBox(&dialog);outcome_combo->setObjectName(QStringLiteral("authorOutcomeCombo"));outcome_combo->addItems({QStringLiteral("Any"),QStringLiteral("unknown"),QStringLiteral("success"),QStringLiteral("failure"),QStringLiteral("changed"),QStringLiteral("unchanged")});
    auto* sender_edit=new QLineEdit(&dialog);sender_edit->setObjectName(QStringLiteral("authorSenderEdit"));sender_edit->setMaxLength(64);sender_edit->setPlaceholderText(QStringLiteral("Any (exact label, not '-')"));
    auto* application_edit=new QLineEdit(&dialog);application_edit->setObjectName(QStringLiteral("authorApplicationEdit"));application_edit->setMaxLength(64);application_edit->setPlaceholderText(QStringLiteral("Any (exact label, not '-')"));
    auto* level_combo=new QComboBox(&dialog);level_combo->setObjectName(QStringLiteral("authorLevelCombo"));level_combo->addItems({QStringLiteral("Review"),QStringLiteral("Information")});
    auto* attack_edit=new QLineEdit(&dialog);attack_edit->setObjectName(QStringLiteral("authorAttackEdit"));attack_edit->setMaxLength(5);attack_edit->setPlaceholderText(QStringLiteral("Optional, T plus four digits (for example T1110)"));
    form->addRow(QStringLiteral("Title"),title_edit);
    form->addRow(QStringLiteral("Kind matcher"),kind_combo);
    form->addRow(QStringLiteral("Outcome matcher"),outcome_combo);
    form->addRow(QStringLiteral("Sender matcher"),sender_edit);
    form->addRow(QStringLiteral("Application matcher"),application_edit);
    form->addRow(QStringLiteral("Level"),level_combo);
    form->addRow(QStringLiteral("ATT&CK lead"),attack_edit);
    layout->addLayout(form);
    auto* validation=new QLabel(&dialog);validation->setObjectName(QStringLiteral("authorValidationLabel"));validation->setWordWrap(true);validation->setTextFormat(Qt::PlainText);layout->addWidget(validation);
    auto* test_bar=new QHBoxLayout;
    auto* test_fixtures=new QPushButton(QStringLiteral("Test against synthetic fixtures"),&dialog);test_fixtures->setObjectName(QStringLiteral("authorTestFixturesButton"));
    auto* test_retained=new QPushButton(QStringLiteral("Test against retained records"),&dialog);test_retained->setObjectName(QStringLiteral("authorTestRetainedButton"));
    test_bar->addWidget(test_fixtures);test_bar->addWidget(test_retained);layout->addLayout(test_bar);
    auto* test_output=new QPlainTextEdit(&dialog);test_output->setObjectName(QStringLiteral("authorTestOutput"));test_output->setReadOnly(true);test_output->setPlaceholderText(QStringLiteral("Test feedback appears here."));layout->addWidget(test_output);
    auto* buttons=new QDialogButtonBox(QDialogButtonBox::Cancel|QDialogButtonBox::Save,&dialog);buttons->button(QDialogButtonBox::Save)->setText(QStringLiteral("Save rule"));layout->addWidget(buttons);
    const auto read_draft=[&]{
        authoring::Draft draft;
        draft.title=title_edit->text().toStdString();
        const int kind_index=kind_combo->currentIndex();
        if(kind_index>0)draft.kind=static_cast<logs::Kind>(kind_index);
        const int outcome_index=outcome_combo->currentIndex();
        if(outcome_index>0)draft.outcome=static_cast<logs::Outcome>(outcome_index-1);
        draft.sender=sender_edit->text().toStdString();
        draft.application=application_edit->text().toStdString();
        draft.level=level_combo->currentText().toStdString();
        draft.attack=attack_edit->text().toStdString();
        return draft;
    };
    auto* save_button=buttons->button(QDialogButtonBox::Save);
    const auto refresh_validation=[&]{
        const auto error=authoring::validate(read_draft());
        validation->setText(error.empty()?QStringLiteral("Valid draft — ready to test and save."):QString::fromStdString(error));
        save_button->setEnabled(error.empty());
        test_fixtures->setEnabled(error.empty());
        test_retained->setEnabled(error.empty());
    };
    const auto build_rule=[&]() -> std::optional<sigma::Rule>{
        const auto draft=read_draft();
        if(!authoring::validate(draft).empty())return {};
        return authoring::build(draft);
    };
    QObject::connect(title_edit,&QLineEdit::textChanged,&dialog,[&]{refresh_validation();});
    QObject::connect(sender_edit,&QLineEdit::textChanged,&dialog,[&]{refresh_validation();});
    QObject::connect(application_edit,&QLineEdit::textChanged,&dialog,[&]{refresh_validation();});
    QObject::connect(attack_edit,&QLineEdit::textChanged,&dialog,[&]{refresh_validation();});
    QObject::connect(kind_combo,&QComboBox::currentIndexChanged,&dialog,[&]{refresh_validation();});
    QObject::connect(outcome_combo,&QComboBox::currentIndexChanged,&dialog,[&]{refresh_validation();});
    QObject::connect(level_combo,&QComboBox::currentIndexChanged,&dialog,[&]{refresh_validation();});
    QObject::connect(test_fixtures,&QPushButton::clicked,&dialog,[&]{
        const auto rule=build_rule();
        if(!rule){test_output->setPlainText(QStringLiteral("Draft is not valid; fix the validation message first."));return;}
        const auto records=authoring::fixtures();
        const auto result=authoring::evaluate(*rule,records);
        QString text=QStringLiteral("Fixture evaluation: %1 examined, %2 matched.\n\n").arg(static_cast<qulonglong>(result.examined)).arg(static_cast<qulonglong>(result.matched));
        for(std::size_t i=0;i<records.size();++i){
            const auto& record=records[i];
            const bool hit=sigma::matches(*rule,record);
            text+=QStringLiteral("%1 %2. kind=%3 outcome=%4 sender=%5 application=%6 reported=%7\n")
                .arg(hit?QStringLiteral("[match]   "):QStringLiteral("[no match]"))
                .arg(static_cast<qulonglong>(i+1))
                .arg(QString::fromLatin1(sigma::kind_name(record.kind)),QString::fromLatin1(sigma::outcome_name(record.outcome)),
                     QString::fromStdString(record.sender),QString::fromStdString(record.application),QString::fromStdString(record.reported));
        }
        text+=QStringLiteral("\nFixtures are original synthetic records; every fixture is a valid endpoint-format record.");
        test_output->setPlainText(text);
    });
    QObject::connect(test_retained,&QPushButton::clicked,&dialog,[&]{
        const auto rule=build_rule();
        if(!rule){test_output->setPlainText(QStringLiteral("Draft is not valid; fix the validation message first."));return;}
        const auto path=storage.local_log_path();
        if(path.isEmpty()){test_output->setPlainText(QStringLiteral("Local log store unavailable."));return;}
        if(!QFileInfo::exists(path)){test_output->setPlainText(QStringLiteral("No retained local logs."));return;}
        const auto page=logs::read(path.toUtf8().toStdString(),0,QDateTime::currentMSecsSinceEpoch());
        if(!page.error.empty()){test_output->setPlainText(QString::fromStdString(page.error));return;}
        std::vector<logs::Record> records;
        std::vector<std::int64_t> ids;
        for(const auto& row:page.rows)if(row.record.format==logs::Format::endpoint){records.push_back(row.record);ids.push_back(row.id);}
        const auto result=authoring::evaluate(*rule,records);
        QString text=QStringLiteral("Retained-record evaluation (newest page): %1 endpoint records examined, %2 matched.\n").arg(static_cast<qulonglong>(result.examined)).arg(static_cast<qulonglong>(result.matched));
        if(page.more)text+=QStringLiteral("(more source pages exist; only the newest page was evaluated)\n");
        if(records.empty())text+=QStringLiteral("\nNo retained endpoint-format records on this page; non-endpoint records never match.");
        if(result.matched>0){
            text+=QStringLiteral("\nMatched retained IDs: ");
            const std::size_t shown=result.matched<20u?result.matched:20u;
            for(std::size_t i=0;i<shown;++i){
                if(i)text+=QStringLiteral(", ");
                text+=QString::number(static_cast<qlonglong>(ids[result.matched_indices[i]]));
            }
            if(result.matched>shown)text+=QStringLiteral(", ... and %1 more").arg(static_cast<qulonglong>(result.matched-shown));
        }
        test_output->setPlainText(text);
    });
    QObject::connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    QObject::connect(save_button,&QPushButton::clicked,&dialog,[&]{
        const auto rule=build_rule();
        if(!rule){refresh_validation();return;}
        if(storage.imported_rules.size()>=sigma::max_imported_rules){validation->setText(QStringLiteral("Custom rule limit (%1) reached; remove one in the review dialog first.").arg(static_cast<qulonglong>(sigma::max_imported_rules)));return;}
        for(const auto& existing:storage.imported_rules)if(existing.key==rule->key){validation->setText(QStringLiteral("An identical rule already exists (%1); duplicates are refused.").arg(QString::fromStdString(rule->key)));return;}
        storage.imported_rules.push_back(*rule);
        dialog.accept();
    });
    refresh_validation();
    prepare_accessible_dialog(&dialog);
    return dialog.exec()==QDialog::Accepted;
}
}
