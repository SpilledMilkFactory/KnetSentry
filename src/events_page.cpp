// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "events_page.hpp"
#include "storage.hpp"
#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QStackedWidget>
#include <QTimer>
#include <QVBoxLayout>
namespace ks {
EventsPage::EventsPage(Storage& storage,TrafficPage& traffic,AlertsPage& alerts,QWidget* parent,std::function<void(const QString&,Address,std::int64_t,unsigned)> inspect)
    :QWidget(parent),storage_(storage){
    setObjectName(QStringLiteral("eventsPage"));
    auto* layout=new QVBoxLayout(this);
    auto* mode_row=new QHBoxLayout;
    auto* mode_label=new QLabel(QStringLiteral("View"),this);
    mode_=new QComboBox(this);
    mode_->setObjectName(QStringLiteral("eventsModeCombo"));
    mode_->addItem(QStringLiteral("Unified event explorer"));
    mode_->addItem(QStringLiteral("Investigative timeline"));
    mode_->setAccessibleName(QStringLiteral("Event view mode"));
    mode_label->setBuddy(mode_);
    mode_row->addWidget(mode_label);
    mode_row->addWidget(mode_);
    mode_row->addStretch(1);
    layout->addLayout(mode_row);
    stack_=new QStackedWidget(this);
    stack_->setObjectName(QStringLiteral("eventsModeStack"));
    persist_timer_=new QTimer(this);
    persist_timer_->setSingleShot(true);
    persist_timer_->setInterval(400);
    const auto split_moved=[this]{persist_timer_->start();};
    unified_=new EventExplorerView(stack_,storage_,traffic,alerts,inspect,explorer::Filter{},false,{},{},split_moved);
    timeline_=new EventExplorerView(stack_,storage_,traffic,alerts,inspect,explorer::Filter{},true,{},{},split_moved);
    stack_->addWidget(unified_);
    stack_->addWidget(timeline_);
    layout->addWidget(stack_,1);
    connect(persist_timer_,&QTimer::timeout,this,[this]{
        int share=-1;
        for(auto* view:{unified_,timeline_})if(view&&view->consume_split_changed())share=view->result_share();
        if(share<0)return;
        storage_.workspace_layout.result_share=share;
        storage_.persist();
        if(unified_)unified_->apply_result_share(share);
        if(timeline_)timeline_->apply_result_share(share);
    });
    connect(mode_,&QComboBox::currentIndexChanged,this,[this](int index){
        stack_->setCurrentIndex(index);
        apply_share();
    });
}
void EventsPage::apply_share(){
    if(auto* view=static_cast<EventExplorerView*>(stack_->currentWidget()))view->apply_result_share(storage_.workspace_layout.result_share);
}
}
