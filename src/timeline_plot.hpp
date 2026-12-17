// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "timeline.hpp"
#include <QWidget>
#include <QEvent>
#include <QPainter>
#include <QMouseEvent>
#include <QToolTip>
#include <functional>
namespace ks {
class TimelinePlot final:public QWidget {
    timeline::Markers marks_;
    std::set<std::size_t> conflicts_;
    std::optional<std::size_t> selected_;
    std::optional<std::pair<std::size_t,std::size_t>> last_;
    std::size_t cycle_{};
    int label_width() const {int w=155;for(const auto label:timeline::labels)w=std::max(w,fontMetrics().horizontalAdvance(QString::fromLatin1(label))+16);return w;}
    double step() const{return std::max(1.0,(width()-label_width()-12.0)/timeline::bins);}
    double row_height() const{return height()/static_cast<double>(timeline::lane_count);}
public:
    std::function<void(std::size_t)> choose;
    explicit TimelinePlot(QWidget* parent):QWidget(parent){setMinimumHeight(minimumSizeHint().height());setAccessibleName(QStringLiteral("Chronological lanes; select equivalent records with the table keyboard controls"));setObjectName(QStringLiteral("investigativeTimelinePlot"));setMouseTracking(true);}
    QSize minimumSizeHint() const override {return {label_width()+128,static_cast<int>(timeline::lane_count)*std::max(28,fontMetrics().height()+16)};}
    void present(timeline::Markers marks,std::set<std::size_t> conflicts){if(marks_!=marks)last_.reset();marks_=std::move(marks);conflicts_=std::move(conflicts);selected_.reset();update();}
    void highlight(std::optional<std::size_t> i){selected_=i;update();}
protected:
    void changeEvent(QEvent* event) override {QWidget::changeEvent(event);if(event->type()==QEvent::FontChange){setMinimumHeight(minimumSizeHint().height());updateGeometry();}}
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);p.fillRect(rect(),palette().base());const auto h=row_height(),dx=step();const int labels_width=label_width();
        p.setPen(palette().mid().color());for(std::size_t b=0;b<=timeline::bins;b+=8){const auto x=labels_width+static_cast<double>(b)*dx;p.drawLine(QPointF(x,0),QPointF(x,height()));}
        for(std::size_t l=0;l<timeline::lane_count;++l){
            const auto y=static_cast<double>(l)*h;
            p.setPen(palette().mid().color());p.drawLine(QPointF(0,y),QPointF(width(),y));
            p.setPen(palette().text().color());p.drawText(QRectF(5,y,labels_width-8,h),Qt::AlignLeft|Qt::AlignVCenter,QString::fromLatin1(timeline::labels[l]));
            for(std::size_t b=0;b<timeline::bins;++b){const auto& group=marks_[l][b];if(group.empty())continue;
                const auto x=labels_width+(static_cast<double>(b)+0.5)*dx;const auto cy=y+h/2;
                const bool chosen=selected_&&std::find(group.begin(),group.end(),*selected_)!=group.end();
                const bool conflict=std::any_of(group.begin(),group.end(),[&](auto i){return conflicts_.contains(i);});
                const double radius=std::min(7.0,std::max(2.0,dx/2-1));
                p.setPen(chosen?palette().text().color():palette().link().color());p.setBrush(chosen?palette().highlight():palette().link());
                p.drawEllipse(QPointF(x,cy),radius,radius);
                if(conflict){p.setPen(palette().text().color());p.drawLine(QPointF(x-4,cy-6),QPointF(x+4,cy+6));p.drawLine(QPointF(x+4,cy-6),QPointF(x-4,cy+6));}
                if(group.size()>1&&dx>=13){p.setPen(palette().text().color());p.drawText(QRectF(x-12,y,24,11),Qt::AlignCenter,QString::number(static_cast<qulonglong>(group.size())));}
            }
        }
    }
    std::optional<std::pair<std::size_t,std::size_t>> cell(const QPointF& pos) const{
        if(pos.x()<label_width()||pos.y()<0||pos.y()>=height())return {};
        const auto b=static_cast<std::size_t>((pos.x()-label_width())/step()),l=static_cast<std::size_t>(pos.y()/row_height());
        if(b>=timeline::bins||l>=timeline::lane_count||marks_[l][b].empty())return {};
        return std::pair{l,b};
    }
    void mousePressEvent(QMouseEvent* e) override{
        if(e->button()!=Qt::LeftButton)return;
        const auto c=cell(e->position());if(!c)return;const auto& group=marks_[c->first][c->second];
        cycle_=last_==c?(cycle_+1)%group.size():0;last_=c;if(choose)choose(group[cycle_]);
    }
    void mouseMoveEvent(QMouseEvent* e) override{
        const auto c=cell(e->position());if(!c){QToolTip::hideText();return;}
        QToolTip::showText(e->globalPosition().toPoint(),QStringLiteral("%1 sampled records in this bin; click repeatedly to cycle. Cross = source-order clock reversal.").arg(static_cast<qulonglong>(marks_[c->first][c->second].size())),this);
    }
};
}
