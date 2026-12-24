// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage.hpp"
#include "hunt_explorer.hpp"
#include "keyboard_navigation.hpp"
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>
#include <QDateTime>
namespace ks {
// Hunt session dialog (M10.5 increment 1): saved searches and annotations via
// the validated portable configuration, session-local hypotheses, and an
// explicit analyst-chosen documentation export. Loading a saved search only
// returns a filter for the explorer form; the analyst presses Search themselves.
inline void show_hunt_session(QWidget* parent,Storage& storage,const explorer::Filter& applied,const std::optional<explorer::Key>& selected,const std::optional<Address>& pivot,std::optional<explorer::Filter>& apply_search){
    QDialog dialog(parent);dialog.setObjectName(QStringLiteral("huntSessionDialog"));dialog.setWindowTitle(QStringLiteral("Hunt session: saved searches, annotations, hypotheses"));dialog.resize(980,720);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Reproduce and document a threat-hunting session. Saved searches and annotations are stored in the validated portable configuration (owner-only file, no-op when settings are unavailable); hypotheses are session-local and never persisted. Loading a saved search only fills the explorer form; you press Search / refresh yourself. No automatic acquisition, no network egress. Annotations and hypotheses are single-line review notes, not verified identity or compromise verdicts."),&dialog);
    note->setWordWrap(true);note->setTextFormat(Qt::PlainText);layout->addWidget(note);
    auto* status=new QLabel(&dialog);status->setWordWrap(true);status->setTextFormat(Qt::PlainText);status->setObjectName(QStringLiteral("huntStatus"));layout->addWidget(status);
    auto* searches_box=new QGroupBox(QStringLiteral("Saved searches (portable configuration)"),&dialog);
    auto* searches_layout=new QVBoxLayout(searches_box);
    auto* search_list=new QListWidget(searches_box);search_list->setObjectName(QStringLiteral("huntSearchList"));searches_layout->addWidget(search_list);
    auto* search_buttons=new QHBoxLayout;
    auto* save_search=new QPushButton(QStringLiteral("Save applied search as..."),searches_box);
    auto* apply_button=new QPushButton(QStringLiteral("Apply selected to explorer form"),searches_box);
    auto* delete_search=new QPushButton(QStringLiteral("Delete selected"),searches_box);
    search_buttons->addWidget(save_search);search_buttons->addWidget(apply_button);search_buttons->addWidget(delete_search);searches_layout->addLayout(search_buttons);
    layout->addWidget(searches_box);
    auto* annotations_box=new QGroupBox(QStringLiteral("Annotations (portable configuration)"),&dialog);
    auto* annotations_layout=new QVBoxLayout(annotations_box);
    auto* selected_label=new QLabel(annotations_box);selected_label->setWordWrap(true);selected_label->setTextFormat(Qt::PlainText);annotations_layout->addWidget(selected_label);
    auto* annotation_list=new QListWidget(annotations_box);annotation_list->setObjectName(QStringLiteral("huntAnnotationList"));annotations_layout->addWidget(annotation_list);
    auto* annotation_buttons=new QHBoxLayout;
    auto* annotate=new QPushButton(QStringLiteral("Annotate selected event..."),annotations_box);
    auto* clear_annotation=new QPushButton(QStringLiteral("Clear annotation for selected event"),annotations_box);
    auto* delete_annotation=new QPushButton(QStringLiteral("Delete selected annotation"),annotations_box);
    annotation_buttons->addWidget(annotate);annotation_buttons->addWidget(clear_annotation);annotation_buttons->addWidget(delete_annotation);annotations_layout->addLayout(annotation_buttons);
    layout->addWidget(annotations_box);
    auto* hypotheses_box=new QGroupBox(QStringLiteral("Hypotheses (session-local, not persisted)"),&dialog);
    auto* hypotheses_layout=new QVBoxLayout(hypotheses_box);
    auto* hypothesis_list=new QListWidget(hypotheses_box);hypothesis_list->setObjectName(QStringLiteral("huntHypothesisList"));hypotheses_layout->addWidget(hypothesis_list);
    auto* hypothesis_buttons=new QHBoxLayout;
    auto* add_hypothesis=new QPushButton(QStringLiteral("Add hypothesis..."),hypotheses_box);
    auto* delete_hypothesis=new QPushButton(QStringLiteral("Delete selected"),hypotheses_box);
    hypothesis_buttons->addWidget(add_hypothesis);hypothesis_buttons->addWidget(delete_hypothesis);hypotheses_layout->addLayout(hypothesis_buttons);
    layout->addWidget(hypotheses_box);
    auto* assets_box=new QGroupBox(QStringLiteral("Related assets (retained scoped observations)"),&dialog);
    auto* assets_layout=new QVBoxLayout(assets_box);
    auto* assets_note=new QLabel(assets_box);assets_note->setWordWrap(true);assets_note->setTextFormat(Qt::PlainText);assets_layout->addWidget(assets_note);
    auto* asset_list=new QListWidget(assets_box);asset_list->setObjectName(QStringLiteral("huntRelatedAssetsList"));assets_layout->addWidget(asset_list);
    auto* refresh_assets=new QPushButton(QStringLiteral("Refresh related assets"),assets_box);assets_layout->addWidget(refresh_assets);
    layout->addWidget(assets_box);
    auto* document_button=new QPushButton(QStringLiteral("Document hunt session..."),&dialog);document_button->setObjectName(QStringLiteral("huntDocumentButton"));layout->addWidget(document_button);
    auto* close=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(close);
    QObject::connect(close,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    const auto refresh_searches=[&]{
        search_list->clear();
        for(const auto& search:storage.saved_searches)search_list->addItem(QString::fromStdString(search.name));
        apply_button->setEnabled(!storage.saved_searches.empty());delete_search->setEnabled(!storage.saved_searches.empty());
    };
    const auto refresh_annotations=[&]{
        annotation_list->clear();
        for(const auto& annotation:storage.hunt_annotations){
            const auto when=annotation.has_time?QString::fromStdString(hunt::utc_text(annotation.time_ms)):QStringLiteral("unknown time");
            annotation_list->addItem(QStringLiteral("%1 / %2 / %3 @ %4: %5").arg(QString::fromStdString(annotation.source),QString::fromStdString(annotation.scope),QString::fromStdString(annotation.record),when,QString::fromStdString(annotation.text)));
        }
        delete_annotation->setEnabled(!storage.hunt_annotations.empty());
        const auto found=selected?std::find_if(storage.hunt_annotations.begin(),storage.hunt_annotations.end(),[&](const hunt::Annotation& annotation){return hunt::matches(annotation,*selected);}):storage.hunt_annotations.end();
        if(selected){
            auto description=QStringLiteral("Selected event at open: %1 / %2 / %3%4").arg(QString::fromLatin1(events::source_name(selected->source)),QString::fromStdString(selected->scope),QString::fromStdString(selected->record),selected->time?QStringLiteral(" @ %1").arg(QString::fromStdString(hunt::utc_text(*selected->time))):QStringLiteral(" @ unknown time"));
            description+=found!=storage.hunt_annotations.end()?QStringLiteral("\nExisting annotation: %1").arg(QString::fromStdString(found->text)):QStringLiteral("\nNo annotation yet.");
            selected_label->setText(description);
            annotate->setEnabled(true);clear_annotation->setEnabled(found!=storage.hunt_annotations.end());
        }else{
            selected_label->setText(QStringLiteral("No event was selected when this dialog opened. Close, select an event in the explorer, and reopen to annotate it."));
            annotate->setEnabled(false);clear_annotation->setEnabled(false);
        }
    };
    const auto refresh_hypotheses=[&]{
        hypothesis_list->clear();
        for(const auto& hypothesis:storage.hunt_hypotheses)hypothesis_list->addItem(QString::fromStdString(hypothesis.text));
        delete_hypothesis->setEnabled(!storage.hunt_hypotheses.empty());
    };
    QObject::connect(save_search,&QPushButton::clicked,&dialog,[&]{
        bool accepted=false;
        const auto name=QInputDialog::getText(&dialog,QStringLiteral("Save applied search"),QStringLiteral("Name (single line, 1-%1 characters):").arg(hunt::max_name),QLineEdit::Normal,{},&accepted);
        if(!accepted)return;
        const auto text=name.toStdString();
        if(!hunt::valid_text(text,hunt::max_name)){status->setText(QStringLiteral("Invalid name: single line, 1-%1 characters, no control characters.").arg(hunt::max_name));return;}
        for(const auto& existing:storage.saved_searches)if(existing.name==text){status->setText(QStringLiteral("A saved search named '%1' already exists; delete it first or choose another name.").arg(name));return;}
        if(storage.saved_searches.size()>=hunt::max_saved_searches){status->setText(QStringLiteral("Saved search limit (%1) reached; delete one first.").arg(hunt::max_saved_searches));return;}
        const auto fields=hunt::fields_from(applied);
        if(!fields){status->setText(QStringLiteral("The applied filter exceeds saved-search field limits; not saved."));return;}
        storage.saved_searches.push_back(hunt::SavedSearch{text,*fields});
        storage.persist();
        status->setText(storage.settings_status.isEmpty()?QStringLiteral("Saved search '%1' stored in the portable configuration.").arg(name):storage.settings_status);
        refresh_searches();
    });
    QObject::connect(apply_button,&QPushButton::clicked,&dialog,[&]{
        const int row=search_list->currentRow();
        if(row<0||static_cast<std::size_t>(row)>=storage.saved_searches.size()){status->setText(QStringLiteral("Select a saved search first."));return;}
        const auto filter=hunt::filter_from(storage.saved_searches[static_cast<std::size_t>(row)].fields);
        if(!filter){status->setText(QStringLiteral("Saved search is invalid; delete it and save again."));return;}
        apply_search=*filter;
        dialog.accept();
    });
    QObject::connect(delete_search,&QPushButton::clicked,&dialog,[&]{
        const int row=search_list->currentRow();
        if(row<0||static_cast<std::size_t>(row)>=storage.saved_searches.size()){status->setText(QStringLiteral("Select a saved search first."));return;}
        storage.saved_searches.erase(storage.saved_searches.begin()+row);
        storage.persist();status->setText(QStringLiteral("Saved search deleted from the portable configuration."));refresh_searches();
    });
    QObject::connect(annotate,&QPushButton::clicked,&dialog,[&]{
        if(!selected)return;
        bool accepted=false;
        const auto text=QInputDialog::getText(&dialog,QStringLiteral("Annotate selected event"),QStringLiteral("Annotation (single line, 1-%1 characters):").arg(hunt::max_annotation_text),QLineEdit::Normal,{},&accepted);
        if(!accepted)return;
        const auto value=text.toStdString();
        if(!hunt::valid_text(value,hunt::max_annotation_text)){status->setText(QStringLiteral("Invalid annotation: single line, 1-%1 characters, no control characters.").arg(hunt::max_annotation_text));return;}
        const auto existing=std::find_if(storage.hunt_annotations.begin(),storage.hunt_annotations.end(),[&](const hunt::Annotation& annotation){return hunt::matches(annotation,*selected);});
        if(existing!=storage.hunt_annotations.end())existing->text=value;
        else{
            if(storage.hunt_annotations.size()>=hunt::max_annotations){status->setText(QStringLiteral("Annotation limit (%1) reached; delete one first.").arg(hunt::max_annotations));return;}
            storage.hunt_annotations.push_back(hunt::annotation_from(*selected,value));
        }
        storage.persist();
        status->setText(storage.settings_status.isEmpty()?QStringLiteral("Annotation stored in the portable configuration."):storage.settings_status);
        refresh_annotations();
    });
    QObject::connect(clear_annotation,&QPushButton::clicked,&dialog,[&]{
        if(!selected)return;
        const auto existing=std::find_if(storage.hunt_annotations.begin(),storage.hunt_annotations.end(),[&](const hunt::Annotation& annotation){return hunt::matches(annotation,*selected);});
        if(existing==storage.hunt_annotations.end()){status->setText(QStringLiteral("The selected event has no annotation."));return;}
        storage.hunt_annotations.erase(existing);
        storage.persist();status->setText(QStringLiteral("Annotation cleared from the portable configuration."));refresh_annotations();
    });
    QObject::connect(delete_annotation,&QPushButton::clicked,&dialog,[&]{
        const int row=annotation_list->currentRow();
        if(row<0||static_cast<std::size_t>(row)>=storage.hunt_annotations.size()){status->setText(QStringLiteral("Select an annotation first."));return;}
        storage.hunt_annotations.erase(storage.hunt_annotations.begin()+row);
        storage.persist();status->setText(QStringLiteral("Annotation deleted from the portable configuration."));refresh_annotations();
    });
    QObject::connect(add_hypothesis,&QPushButton::clicked,&dialog,[&]{
        bool accepted=false;
        const auto text=QInputDialog::getText(&dialog,QStringLiteral("Add hypothesis"),QStringLiteral("Hypothesis (single line, 1-%1 characters):").arg(hunt::max_hypothesis_text),QLineEdit::Normal,{},&accepted);
        if(!accepted)return;
        const auto value=text.toStdString();
        if(!hunt::valid_text(value,hunt::max_hypothesis_text)){status->setText(QStringLiteral("Invalid hypothesis: single line, 1-%1 characters, no control characters.").arg(hunt::max_hypothesis_text));return;}
        if(storage.hunt_hypotheses.size()>=hunt::max_hypotheses){status->setText(QStringLiteral("Hypothesis limit (%1) reached; delete one first.").arg(hunt::max_hypotheses));return;}
        storage.hunt_hypotheses.push_back(hunt::Hypothesis{value,QDateTime::currentMSecsSinceEpoch()});
        status->setText(QStringLiteral("Hypothesis recorded for this session (not persisted)."));refresh_hypotheses();
    });
    QObject::connect(delete_hypothesis,&QPushButton::clicked,&dialog,[&]{
        const int row=hypothesis_list->currentRow();
        if(row<0||static_cast<std::size_t>(row)>=storage.hunt_hypotheses.size()){status->setText(QStringLiteral("Select a hypothesis first."));return;}
        storage.hunt_hypotheses.erase(storage.hunt_hypotheses.begin()+row);
        status->setText(QStringLiteral("Hypothesis deleted."));refresh_hypotheses();
    });
    QObject::connect(document_button,&QPushButton::clicked,&dialog,[&]{
        const auto path=QFileDialog::getSaveFileName(&dialog,QStringLiteral("Document hunt session"),QDir::homePath()+QStringLiteral("/hunt-session-")+QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss"))+QStringLiteral(".txt"),QStringLiteral("Text files (*.txt)"));
        if(path.isEmpty()){status->setText(QStringLiteral("Documentation cancelled; no file written."));return;}
        const auto record=hunt::document(storage.hunt_hypotheses,storage.hunt_annotations,storage.saved_searches,QDateTime::currentMSecsSinceEpoch());
        QFile file(path);
        if(!file.open(QIODevice::WriteOnly|QIODevice::Truncate)){status->setText(QStringLiteral("Could not write %1.").arg(path));return;}
        const auto bytes=QByteArray::fromStdString(record);
        if(file.write(bytes)!=bytes.size()||!file.flush()){status->setText(QStringLiteral("Could not write %1.").arg(path));return;}
        file.close();
        QFile::setPermissions(path,QFileDevice::ReadOwner|QFileDevice::WriteOwner);
        status->setText(QStringLiteral("Hunt session record written to %1 (analyst-chosen file; no automatic acquisition).").arg(path));
    });
    const auto load_related=[&]{
        asset_list->clear();
        if(!pivot){
            assets_note->setText(QStringLiteral("No event was selected when this dialog opened; no pivot address for related assets."));
            refresh_assets->setEnabled(false);return;
        }
        refresh_assets->setEnabled(true);
        const auto text=address_text(*pivot);
        auto note=QStringLiteral("Pivot address %1 · offline retained scoped observations within the existing retention window; not verified assets; no identity assessment; matches address or peer.").arg(QString::fromStdString(text));
        const auto path=storage.asset_path();
        if(path.isEmpty()){assets_note->setText(note+QStringLiteral("\nAsset history store unavailable or not configured."));return;}
        const auto now=QDateTime::currentMSecsSinceEpoch();
        assets::Query filter;filter.address=text;filter.at=now;filter.now=now;
        const auto page=assets::query(path.toUtf8().toStdString(),filter);
        if(!page.error.empty()){assets_note->setText(note+QStringLiteral("\n%1").arg(QString::fromStdString(page.error)));return;}
        assets_note->setText(note+QStringLiteral("\n%1 retained observation(s)%2.").arg(static_cast<qulonglong>(page.rows.size())).arg(page.more?QStringLiteral(" · more rows available (use Pivot: asset history for paging)"):QString{}));
        for(const auto& row:page.rows)
            asset_list->addItem(QStringLiteral("%1 · %2 · MAC %3 · last %4").arg(QString::fromStdString(row.scope),QString::fromLatin1(assets::title(row.kind)),row.mac.empty()?QStringLiteral("-"):QString::fromStdString(row.mac),QString::fromStdString(hunt::utc_text(row.last))));
        if(page.rows.empty())asset_list->addItem(QStringLiteral("(no retained observations for this address)"));
    };
    QObject::connect(refresh_assets,&QPushButton::clicked,&dialog,[&]{load_related();});
    refresh_searches();refresh_annotations();refresh_hypotheses();load_related();
    prepare_accessible_dialog(&dialog,true);dialog.exec();
}
}
