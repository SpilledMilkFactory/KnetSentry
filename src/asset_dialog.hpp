// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage.hpp"
#include "keyboard_navigation.hpp"
#include "table_copy_menu.hpp"
#include <QDialog>
#include <QDialogButtonBox>
#include <QDateTimeEdit>
#include <QTimeZone>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QHeaderView>
#include <QLineEdit>
#include <QSpinBox>
#include <QTableWidget>
#include <QPushButton>
#include <QPlainTextEdit>
namespace ks {
inline void show_asset_history(QWidget* parent,Storage& storage,const QString& initial_scope={},const QString& initial_address={}) {
    QDialog dialog(parent);dialog.setWindowTitle(QStringLiteral("Scoped asset history and relationships"));dialog.setObjectName(QStringLiteral("assetHistoryDialog"));
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Offline retained observations only, not verified assets. Exact acquisition scope separates discovery interfaces and capture inputs. VLAN 0 in discovery is the interface context, not proof of an untagged wire frame; in capture it means observed untagged. No MAC is inferred from packets, ports, or software. ARP/OS and no-expiry DHCP hints are considered for 5 minutes; finite DHCP claims end at reported expiry. Earlier claims are not backdated, conflicts are not merged. Sampling, retention and unavailable sources may omit evidence. Rows are newest inserted first; one point per unique discovery claim per sweep. A cache read time is not the time the cache entry was learned."),&dialog);
    note->setTextFormat(Qt::PlainText);note->setWordWrap(true);layout->addWidget(note);
    auto* form=new QFormLayout;auto* scope=new QLineEdit(initial_scope,&dialog);scope->setObjectName(QStringLiteral("assetScopeFilter"));scope->setPlaceholderText(QStringLiteral("Exact scope; blank for all (no identity assessment)"));
    auto* address=new QLineEdit(initial_address,&dialog);address->setObjectName(QStringLiteral("assetAddressFilter"));address->setPlaceholderText(QStringLiteral("IPv4 or IPv6; blank for all"));
    auto* mac=new QLineEdit(&dialog);mac->setObjectName(QStringLiteral("assetMacFilter"));mac->setPlaceholderText(QStringLiteral("Exact MAC claim; blank for all"));
    auto* vlan=new QSpinBox(&dialog);vlan->setRange(-1,4094);vlan->setSpecialValueText(QStringLiteral("All"));vlan->setValue(initial_scope.isEmpty()?-1:0);
    auto* time=new QDateTimeEdit(QDateTime::currentDateTimeUtc(),&dialog);time->setObjectName(QStringLiteral("assetTimeFilter"));
#if QT_VERSION >= QT_VERSION_CHECK(6,7,0)
    time->setTimeZone(QTimeZone::utc());
#else
    time->setTimeSpec(Qt::UTC);
#endif
    time->setDisplayFormat(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz 'UTC'"));time->setCalendarPopup(true);
    form->addRow(QStringLiteral("Exact acquisition scope"),scope);form->addRow(QStringLiteral("Address / peer"),address);form->addRow(QStringLiteral("MAC claim"),mac);form->addRow(QStringLiteral("Observed VLAN / context"),vlan);form->addRow(QStringLiteral("As of (inclusive)"),time);layout->addLayout(form);
    auto* status=new QLabel(&dialog);status->setObjectName(QStringLiteral("assetHistoryStatus"));status->setTextFormat(Qt::PlainText);status->setWordWrap(true);layout->addWidget(status);
    auto* table=new QTableWidget(&dialog);table->setObjectName(QStringLiteral("assetHistoryTable"));table->setColumnCount(7);table->setHorizontalHeaderLabels({QStringLiteral("ID"),QStringLiteral("Source / confidence"),QStringLiteral("Address"),QStringLiteral("MAC claim"),QStringLiteral("Peer"),QStringLiteral("VLAN"),QStringLiteral("Last UTC")});install_table_copy_menu(table);table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->horizontalHeader()->setStretchLastSection(true);layout->addWidget(table,2);
    auto* detail=new QPlainTextEdit(&dialog);detail->setReadOnly(true);layout->addWidget(detail,1);
    auto* buttons=new QHBoxLayout;auto* refresh=new QPushButton(QStringLiteral("Search / newest"),&dialog);auto* older=new QPushButton(QStringLiteral("Older"),&dialog);auto* selected=new QPushButton(QStringLiteral("Query selected event time"),&dialog);auto* now=new QPushButton(QStringLiteral("Set current UTC"),&dialog);buttons->addWidget(refresh);buttons->addWidget(older);buttons->addWidget(selected);buttons->addWidget(now);layout->addLayout(buttons);
    auto* clear=new QPushButton(QStringLiteral("Clear retained asset observations..."),&dialog);clear->setEnabled(!storage.asset_history_requested);layout->addWidget(clear);
    auto* close=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(close);QObject::connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    assets::Page page;assets::Query filter;
    const auto utc=[](std::int64_t ms){return QDateTime::fromMSecsSinceEpoch(ms,QTimeZone::utc()).toString(Qt::ISODateWithMs);};
    const auto q=[](const std::string& text){return QString::fromStdString(text);};
    const auto selection=[&]() -> const assets::Observation* {const auto row=table->currentRow();return row>=0&&!table->selectedItems().isEmpty()&&static_cast<std::size_t>(row)<page.rows.size()?&page.rows[static_cast<std::size_t>(row)]:nullptr;};
    const auto details=[&]{const auto* r=selection();selected->setEnabled(r!=nullptr);detail->clear();if(!r)return;
        detail->setPlainText(QStringLiteral("Exact scope: %1\nReference: %2 (source-local, not a packet ID)\nFirst: %3 · Last: %4\n%5")
            .arg(q(r->scope),q(r->reference),utc(r->first),utc(r->last),r->kind==assets::Kind::flow?QStringLiteral("Session-derived UTC; sampled canonical endpoints. IP protocol %1; observed direction bits %2 (1 A→B, 2 B→A). No identity or connection outcome.").arg(r->protocol).arg(r->directions):r->kind==assets::Kind::dhcp?QStringLiteral("Imported claim, not lease start; reported expiry: %1").arg(r->expiry?utc(r->expiry):QStringLiteral("unspecified / no expiry")):r->kind==assets::Kind::software?QStringLiteral("Original software locator contains the indexed store, observation ID and old scoped key. It may have expired or moved; research remains explicit."):QStringLiteral("Point observation; not verified physical identity.")));};
    const auto load=[&](bool next){
        if(!next){filter={};filter.scope=scope->text().toUtf8().toStdString();const auto value=address->text().trimmed().toStdString();if(!value.empty()){const auto parsed=parse_address(value);filter.address=parsed?address_text(*parsed):value;}const auto raw_mac=mac->text().trimmed().toStdString();if(!raw_mac.empty())filter.mac=normalize_mac(raw_mac).value_or(raw_mac);if(vlan->value()>=0)filter.vlan=static_cast<unsigned>(vlan->value());filter.at=time->dateTime().toMSecsSinceEpoch();filter.now=QDateTime::currentMSecsSinceEpoch();}
        else if(!page.rows.empty())filter.before=page.rows.back().id;
        page=storage.asset_page(filter);table->setRowCount(0);detail->clear();
        for(const auto& r:page.rows){const int i=table->rowCount();table->insertRow(i);const QStringList values{QString::number(static_cast<qlonglong>(r.id)),QString::fromLatin1(assets::title(r.kind)),q(r.address),q(r.mac),q(r.peer),QString::number(r.vlan),utc(r.last)};for(int c=0;c<values.size();++c)table->setItem(i,c,new QTableWidgetItem(values[c]));}
        older->setEnabled(page.more);selected->setEnabled(false);table->resizeColumnsToContents();
        QString assessment;
        switch(assets::assess(page,filter)){case assets::Association::unsupported:assessment=QStringLiteral("Association unsupported: select exact discovery scope, IPv4, context 0 and event time; remove MAC filter");break;case assets::Association::no_recent_claim:assessment=QStringLiteral("No recent retained MAC claim; identity unavailable");break;case assets::Association::single_claim:assessment=QStringLiteral("One retained candidate MAC; not verified identity");break;case assets::Association::conflicting_claims:assessment=QStringLiteral("Conflicting MAC claims; do not merge or assign identity");break;case assets::Association::incomplete:assessment=QStringLiteral("Incomplete result; no identity conclusion");break;}
        status_message(status,page.error.empty()?StatusTone::notice:StatusTone::error, page.error.empty()?QStringLiteral("%1 rows · %2 · %3. Bounded history, not exhaustive.").arg(static_cast<qulonglong>(page.rows.size())).arg(page.more?QStringLiteral("more available"):QStringLiteral("end of page set"),assessment):q(page.error));
    };
    QObject::connect(table,&QTableWidget::itemSelectionChanged,&dialog,details);
    QObject::connect(refresh,&QPushButton::clicked,&dialog,[&]{load(false);});QObject::connect(older,&QPushButton::clicked,&dialog,[&]{load(true);});QObject::connect(now,&QPushButton::clicked,&dialog,[&]{time->setDateTime(QDateTime::currentDateTimeUtc());load(false);});
    QObject::connect(selected,&QPushButton::clicked,&dialog,[&]{const auto* r=selection();if(!r)return;scope->setText(q(r->scope));address->setText(q(r->address));mac->clear();vlan->setValue(static_cast<int>(r->vlan));time->setDateTime(QDateTime::fromMSecsSinceEpoch(r->last,QTimeZone::utc()));load(false);});
    QObject::connect(clear,&QPushButton::clicked,&dialog,[&]{
        if(QMessageBox::question(&dialog,QStringLiteral("Clear asset history"),QStringLiteral("Permanently delete all retained rows from the separate asset history database? Existing inventory, software history, traffic, incidents and original evidence are unchanged. This is not a forensic secure-erasure guarantee."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;
        if(!storage.clear_assets()){status_message(status,StatusTone::error,QStringLiteral("Asset history deletion refused or unavailable"));return;}load(false);
    });
    prepare_accessible_dialog(&dialog);load(false);dialog.resize(1100,690);dialog.exec();
}
}
