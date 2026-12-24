// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage.hpp"
#include "risk_events.hpp"
#include "table_copy_menu.hpp"
#include "keyboard_navigation.hpp"
#include <array>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTableWidget>
#include <QVBoxLayout>
namespace ks {
inline bool edit_risk_weights(QWidget* parent,risk::Weights& weights){
    QDialog dialog(parent);dialog.setObjectName(QStringLiteral("riskWeightsDialog"));dialog.setWindowTitle(QStringLiteral("Session-local risk review weights"));
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Review-indicator weights only; arbitrary heuristics, not calibrated measurements, and not safety or compromise verdicts. Session-local policy: temporary, defaults on restart, not persisted. Weight 0 excludes that factor category from scoring. Applies to the current review immediately."),&dialog);
    note->setTextFormat(Qt::PlainText);note->setWordWrap(true);layout->addWidget(note);
    auto* form=new QFormLayout;
    const std::array kinds{risk::FactorKind::saved_finding,risk::FactorKind::live_alert,risk::FactorKind::asset_observation,risk::FactorKind::software_observation};
    std::array<QSpinBox*,kinds.size()> spins{};
    for(std::size_t i=0;i<kinds.size();++i){
        spins[i]=new QSpinBox(&dialog);spins[i]->setRange(0,static_cast<int>(risk::max_weight));spins[i]->setValue(static_cast<int>(weights.get(kinds[i])));
        spins[i]->setAccessibleName(QString::fromLatin1(risk::factor_kind_name(kinds[i]))+QStringLiteral(" weight"));
        form->addRow(QString::fromLatin1(risk::factor_kind_name(kinds[i]))+QStringLiteral(" (default %1)").arg(risk::Weights::default_weight(kinds[i])),spins[i]);
    }
    layout->addLayout(form);
    auto* buttons=new QDialogButtonBox(QDialogButtonBox::Cancel|QDialogButtonBox::Apply|QDialogButtonBox::RestoreDefaults,&dialog);layout->addWidget(buttons);
    QObject::connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    QObject::connect(buttons->button(QDialogButtonBox::RestoreDefaults),&QPushButton::clicked,&dialog,[&]{for(std::size_t i=0;i<kinds.size();++i)spins[i]->setValue(static_cast<int>(risk::Weights::default_weight(kinds[i])));});
    QObject::connect(buttons->button(QDialogButtonBox::Apply),&QPushButton::clicked,&dialog,[&]{risk::Weights candidate;for(std::size_t i=0;i<kinds.size();++i)candidate.set(kinds[i],static_cast<unsigned>(spins[i]->value()));weights=candidate;dialog.accept();});
    prepare_accessible_dialog(&dialog);return dialog.exec()==QDialog::Accepted;
}
inline void show_risk_review(QWidget* parent,Storage& storage,const std::vector<events::Event>& rows){
    QDialog dialog(parent);dialog.setObjectName(QStringLiteral("riskReviewDialog"));dialog.setWindowTitle(QStringLiteral("Address risk review indicators"));dialog.resize(1100,640);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Review indicators only, not safety or compromise verdicts. Inputs are unverified claims attributed by observed address: saved findings, live alerts, scoped asset observations and software observations from the current bounded explorer snapshot. No identity resolution, no compromise inference, no new collection. Alert-history rows and imported log findings are not scored (they can double-count session alerts). Weights are session-local (defaults on restart); weight 0 excludes a category. Score = sum over factor groups of min(claim count, 10) x category weight, capped at 1000."),&dialog);
    note->setTextFormat(Qt::PlainText);note->setWordWrap(true);layout->addWidget(note);
    auto* status=new QLabel(&dialog);status->setObjectName(QStringLiteral("riskReviewStatus"));status->setTextFormat(Qt::PlainText);status->setWordWrap(true);layout->addWidget(status);
    auto* table=new QTableWidget(&dialog);table->setObjectName(QStringLiteral("riskScoreTable"));table->setColumnCount(5);table->setHorizontalHeaderLabels({QStringLiteral("Address"),QStringLiteral("Score"),QStringLiteral("Factor groups"),QStringLiteral("Top factor"),QStringLiteral("Note")});
    table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->horizontalHeader()->setStretchLastSection(true);install_table_copy_menu(table);table->setAccessibleName(QStringLiteral("Address risk review indicators"));layout->addWidget(table,2);
    auto* detail=new QPlainTextEdit(&dialog);detail->setReadOnly(true);detail->setObjectName(QStringLiteral("riskFactorDetail"));detail->setAccessibleName(QStringLiteral("Risk score factor breakdown"));layout->addWidget(detail,1);
    auto* actions=new QHBoxLayout;auto* weigh=new QPushButton(QStringLiteral("Configure weights..."),&dialog);weigh->setObjectName(QStringLiteral("riskWeightsButton"));actions->addWidget(weigh);auto* rescore_button=new QPushButton(QStringLiteral("Re-score"),&dialog);actions->addWidget(rescore_button);layout->addLayout(actions);
    auto* close=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(close);QObject::connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    risk::Report report;
    const auto rescore=[&]{
        std::vector<risk::Claim> claims;const auto extraction=risk::claims_from_events(rows,claims);
        report=risk::score_claims(claims,storage.risk_weights);
        status->setText(QStringLiteral("%1 events examined · %2 claims attributed · %3 events not risk inputs · %4 claims scored · %5 claims excluded (weight 0) · %6 addresses scored%7%8 · review indicators only; inputs are claims, not verified identity or compromise").arg(static_cast<qulonglong>(extraction.examined)).arg(static_cast<qulonglong>(extraction.attributed)).arg(static_cast<qulonglong>(extraction.omitted)).arg(static_cast<qulonglong>(report.claims_scored)).arg(static_cast<qulonglong>(report.claims_excluded)).arg(static_cast<qulonglong>(report.scores.size())).arg(report.addresses_omitted?QStringLiteral(" · %1 addresses omitted (cap)").arg(static_cast<qulonglong>(report.addresses_omitted)):QString{}).arg(report.truncated?QStringLiteral(" · TRUNCATED"):QString{}));
        const QSignalBlocker blocked(table);table->clearContents();table->setRowCount(static_cast<int>(report.scores.size()));
        for(std::size_t i=0;i<report.scores.size();++i){
            const auto& score=report.scores[i];QStringList notes;
            if(score.score_capped)notes.append(QStringLiteral("score capped at %1").arg(risk::score_cap));
            if(score.factors_truncated)notes.append(QStringLiteral("factor list capped at %1").arg(risk::factor_cap));
            for(const auto& factor:score.factors)if(factor.count_capped){notes.append(QStringLiteral("group count capped at %1").arg(risk::factor_count_cap));break;}
            const auto& top=score.factors.front();
            const QStringList cells{QString::fromStdString(address_text(score.address)),QString::number(score.score),QString::number(static_cast<qulonglong>(score.factors.size())),QString::fromStdString(top.label)+QStringLiteral(" (+%1)").arg(top.contribution),notes.join(QStringLiteral("; "))};
            for(int col=0;col<cells.size();++col)table->setItem(static_cast<int>(i),col,new QTableWidgetItem(cells[col]));
        }
        table->clearSelection();table->setCurrentItem(nullptr);detail->clear();
    };
    QObject::connect(table,&QTableWidget::itemSelectionChanged,&dialog,[&]{
        const int row=table->currentRow();
        if(row<0||static_cast<std::size_t>(row)>=report.scores.size())return;
        const auto& score=report.scores[static_cast<std::size_t>(row)];
        QStringList lines{QStringLiteral("Address: %1").arg(QString::fromStdString(address_text(score.address))),
            QStringLiteral("Score: %1 (review indicator only; inputs are unverified claims, not verified identity or compromise)%2").arg(score.score).arg(score.score_capped?QStringLiteral(" · capped at %1").arg(risk::score_cap):QString{}),
            QStringLiteral("Factors (contribution = min(claim count, %1) x category weight):").arg(risk::factor_count_cap)};
        for(const auto& factor:score.factors)
            lines.append(QStringLiteral("  %1 · %2 · %3 claim(s) x weight %4 = %5%6").arg(QString::fromLatin1(risk::factor_kind_name(factor.kind)),QString::fromStdString(factor.label)).arg(factor.count).arg(factor.weight).arg(factor.contribution).arg(factor.count_capped?QStringLiteral(" · group count capped at %1").arg(risk::factor_count_cap):QString{}));
        if(score.factors_truncated)lines.append(QStringLiteral("Factor list capped at %1 groups; remaining groups not shown.").arg(risk::factor_cap));
        detail->setPlainText(lines.join(QLatin1Char('\n')));
    });
    QObject::connect(weigh,&QPushButton::clicked,&dialog,[&]{if(edit_risk_weights(&dialog,storage.risk_weights))rescore();});
    QObject::connect(rescore_button,&QPushButton::clicked,&dialog,[&]{rescore();});
    rescore();prepare_accessible_dialog(&dialog,true);dialog.exec();
}
}
