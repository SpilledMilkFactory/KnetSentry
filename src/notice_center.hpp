// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage.hpp"
#include "table_copy_menu.hpp"
#include <QApplication>
#include <QCheckBox>
#include <QDateTime>
#include <QTimeZone>
#include <QDialog>
#include <QElapsedTimer>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMessageBox>
#include <QPushButton>
#include <QStatusBar>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFileInfo>
#include <QSignalBlocker>
#include <QSizePolicy>
#include <QStringList>
namespace ks {
class NoticeCenter final : public QObject {
public:
    QString dashboard_summary() const {
        const auto rows=model_.rows();const auto unread=std::count_if(rows.begin(),rows.end(),[](const auto& row){return !row.read;});
        return QStringLiteral("%1 unread notices · %2 attention updates suppressed%3").arg(static_cast<qlonglong>(unread)).arg(static_cast<qulonglong>(model_.suppressed())).arg(failed_?QStringLiteral(" · durable store unavailable"):QString{});
    }
    NoticeCenter(QMainWindow* window,Storage& storage,bool temporary):QObject(window),window_(window),storage_(storage),temporary_(temporary){
        clock_.start();
        if(!temporary_){
            const auto path=storage_.audit_path();std::string error;std::int64_t high{};
            if(path.isEmpty())failed_=true;
            else if(QFileInfo::exists(path)){const auto rows=notices::load(path.toUtf8().toStdString(),now(),error,&high);if(!error.empty()||!model_.restore(rows,high))failed_=true;}
        }
        auto* bar=window_->statusBar();
        banner_=new QLabel(bar);banner_->setObjectName(QStringLiteral("noticeBanner"));banner_->setTextFormat(Qt::PlainText);banner_->setMinimumWidth(0);banner_->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);bar->addWidget(banner_,1);
        button_=new QPushButton(bar);button_->setObjectName(QStringLiteral("notificationCenterButton"));bar->addPermanentWidget(button_);
        connect(button_,&QPushButton::clicked,this,[this]{show();});
        status_message(banner_,StatusTone::neutral,QStringLiteral("Notifications are local; desktop attention off."));
        update_badge();
        auto* expiry=new QTimer(this);expiry->setInterval(60000);connect(expiry,&QTimer::timeout,this,[this]{if(model_.expire(now())){++revision_;update_badge();}});expiry->start();
    }
    void publish(notices::Kind kind,std::int64_t count){
        if(model_.expire(now()))++revision_;
        const auto change=model_.publish(kind,now(),clock_.elapsed(),count);if(!change)return;
        ++revision_;
        if(notices::durable(kind))persist(change->row,change->inserted);
        if(change->attention){
            status_message(banner_,notices::warning(kind)?StatusTone::warning:StatusTone::notice,QStringLiteral("Last notice: ")+QString::fromLatin1(notices::title(kind)));
            banner_->setToolTip(banner_->text());
            if(attention_&&!window_->isActiveWindow())QApplication::alert(window_,3000); // no OS message body
        }
        update_badge();
    }
private:
    static qint64 now(){return QDateTime::currentMSecsSinceEpoch();}
    bool persist(const notices::Row& row,bool inserted){
        if(temporary_)return true;
        if(failed_)return false;
        std::string error;const auto path=storage_.audit_path(true);
        if(path.isEmpty()||!notices::save(path.toUtf8().toStdString(),row,inserted,now(),error)){failed_=true;return false;}return true;
    }
    void update_badge(){
        const auto rows=model_.rows();const auto unread=std::count_if(rows.begin(),rows.end(),[](const auto& r){return !r.read;});
        button_->setText(QStringLiteral("Notifications (%1 unread)%2").arg(static_cast<qlonglong>(unread)).arg(failed_?QStringLiteral(" · storage unavailable"):QString{}));
    }
    void show(){
        QDialog dialog(window_);dialog.setObjectName(QStringLiteral("notificationCenterDialog"));dialog.setWindowTitle(QStringLiteral("Notification center"));dialog.resize(1020,580);
        auto* layout=new QVBoxLayout(&dialog);auto* note=new QLabel(QStringLiteral("Generic local notices only. Read and acknowledge do not change alerts, incidents or evidence. Up to 256 generic durable notices / 30 days at append, plus 256 temporary notices. Live transport notices are memory-only; DNS alerts excluded. Repeated categories coalesce within 30 seconds; attention at most every 5 seconds. Desktop attention is optional, resets off on restart, and contains no message text."),&dialog);note->setWordWrap(true);layout->addWidget(note);
        auto* attention=new QCheckBox(QStringLiteral("Allow generic desktop attention for this launch"),&dialog);attention->setObjectName(QStringLiteral("desktopNoticeAttention"));attention->setChecked(attention_);layout->addWidget(attention);connect(attention,&QCheckBox::toggled,&dialog,[this](bool enabled){attention_=enabled;});
        auto* filters=new QHBoxLayout;auto* search=new QLineEdit(&dialog);search->setPlaceholderText(QStringLiteral("Search notice category (blank = all)"));search->setAccessibleName(QStringLiteral("Search notice category"));search->setMaxLength(128);filters->addWidget(search,1);auto* unread=new QCheckBox(QStringLiteral("Unread only"),&dialog);filters->addWidget(unread);layout->addLayout(filters);
        auto* status=new QLabel(&dialog);status->setWordWrap(true);layout->addWidget(status);
        auto* table=new QTableWidget(0,7,&dialog);table->setObjectName(QStringLiteral("notificationHistory"));table->setHorizontalHeaderLabels({QStringLiteral("ID"),QStringLiteral("Last UTC"),QStringLiteral("Notice"),QStringLiteral("Occurrences"),QStringLiteral("Storage"),QStringLiteral("Read"),QStringLiteral("Acknowledged")});table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);table->horizontalHeader()->setSectionResizeMode(2,QHeaderView::Stretch);install_table_copy_menu(table);layout->addWidget(table,1);
        auto* controls=new QHBoxLayout;auto* read=new QPushButton(QStringLiteral("Mark selected read"),&dialog);auto* ack=new QPushButton(QStringLiteral("Acknowledge selected"),&dialog);auto* clear=new QPushButton(QStringLiteral("Clear selected notice..."),&dialog);auto* close=new QPushButton(QStringLiteral("Close"),&dialog);for(auto* b:{read,ack,clear,close})controls->addWidget(b);layout->addLayout(controls);
        read->setObjectName(QStringLiteral("markNoticeRead"));ack->setObjectName(QStringLiteral("acknowledgeNotice"));clear->setObjectName(QStringLiteral("clearNotice"));
        const auto selected=[&]()->std::int64_t{return table->selectedItems().isEmpty()||!table->item(table->currentRow(),0)?0:table->item(table->currentRow(),0)->text().toLongLong();};
        const auto enable=[&]{const auto* row=model_.find(selected());const bool mutable_state=row&&(!notices::durable(row->kind)||!failed_);read->setEnabled(mutable_state&&!row->read);ack->setEnabled(mutable_state&&!row->acknowledged);clear->setEnabled(row&&(!notices::durable(row->kind)||!failed_));};
        std::uint64_t rendered_revision=0;
        const auto refresh=[&]{if(model_.expire(now()))++revision_;rendered_revision=revision_;const auto id=selected();const QSignalBlocker block(table);table->setRowCount(0);int restore=-1;for(const auto& row:model_.rows()){
            const auto title=QString::fromLatin1(notices::title(row.kind));if((unread->isChecked()&&row.read)||!title.contains(search->text(),Qt::CaseInsensitive))continue;
            const int at=table->rowCount();table->insertRow(at);const QStringList values{QString::number(static_cast<qlonglong>(row.id)),QDateTime::fromMSecsSinceEpoch(row.last,QTimeZone::utc()).toString(Qt::ISODateWithMs),title,QString::number(static_cast<qlonglong>(row.count)),notices::durable(row.kind)?(failed_||temporary_?QStringLiteral("Generic / save unconfirmed"):QStringLiteral("Generic durable")):QStringLiteral("Temporary"),row.read?QStringLiteral("Yes"):QStringLiteral("No"),row.acknowledged?QStringLiteral("Yes"):QStringLiteral("No")};
            for(int col=0;col<values.size();++col)table->setItem(at,col,new QTableWidgetItem(values.at(col)));
            if(row.id==id)restore=at;
        }if(restore>=0)table->selectRow(restore);else table->clearSelection();
            status_message(status,failed_?StatusTone::warning:StatusTone::notice,QStringLiteral("%1 matching notices · %2 attention updates suppressed this launch. %3").arg(table->rowCount()).arg(static_cast<qlonglong>(model_.suppressed())).arg(failed_?QStringLiteral("Durable notice history unavailable; no further writes this launch."):temporary_?QStringLiteral("Temporary test instance; no writes."):QStringLiteral("No safety or compromise verdict.")));update_badge();enable();};
        const auto change_state=[&](bool acknowledge){const auto id=selected();const auto* row=model_.find(id);if(!row)return;auto changed=*row;changed.read=true;changed.acknowledged=changed.acknowledged||acknowledge;if(notices::durable(changed.kind)&&!persist(changed,false)){refresh();return;}model_.state(id,acknowledge);++revision_;refresh();};
        connect(read,&QPushButton::clicked,&dialog,[&]{change_state(false);});connect(ack,&QPushButton::clicked,&dialog,[&]{change_state(true);});
        connect(clear,&QPushButton::clicked,&dialog,[&]{const auto id=selected();const auto* row=model_.find(id);if(!row)return;const auto copy=*row;if(QMessageBox::question(&dialog,QStringLiteral("Clear notice"),QStringLiteral("Remove this notice only? Alerts, incidents, audit entries and evidence remain unchanged."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;const auto* current=model_.find(id);if(!current||current->count!=copy.count||current->last!=copy.last){refresh();return;}if(notices::durable(copy.kind)&&!temporary_){std::string error;const auto path=storage_.audit_path(true);if(failed_||path.isEmpty()||!notices::remove(path.toUtf8().toStdString(),copy,error)){failed_=true;refresh();return;}}model_.erase(id);++revision_;refresh();});
        connect(table,&QTableWidget::itemSelectionChanged,&dialog,enable);connect(search,&QLineEdit::textChanged,&dialog,refresh);connect(unread,&QCheckBox::toggled,&dialog,refresh);connect(close,&QPushButton::clicked,&dialog,&QDialog::accept);
        QTimer timer;timer.setInterval(1000);connect(&timer,&QTimer::timeout,&dialog,[&]{if(!QApplication::activeModalWidget()||QApplication::activeModalWidget()==&dialog){if(!QApplication::activePopupWidget()&&rendered_revision!=revision_)refresh();}});refresh();timer.start();dialog.exec();
    }
    QMainWindow* window_;Storage& storage_;bool temporary_{},failed_{},attention_{};QElapsedTimer clock_;notices::Model model_;std::uint64_t revision_{};QLabel* banner_{};QPushButton* button_{};
};
}
