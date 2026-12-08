// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <QApplication>
#include <QColor>
#include <QEvent>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPalette>
#include <QVariant>
#include <cmath>
namespace ks {
enum class StatusTone { neutral, success, notice, warning, error };
inline double status_luminance(const QColor& color) {
    const auto channel=[](double c){return c<=0.04045?c/12.92:std::pow((c+0.055)/1.055,2.4);};
    return 0.2126*channel(color.redF())+0.7152*channel(color.greenF())+0.0722*channel(color.blueF());
}
inline double status_contrast(const QColor& a,const QColor& b) {
    const auto x=status_luminance(a), y=status_luminance(b);
    return (qMax(x,y)+0.05)/(qMin(x,y)+0.05);
}
inline QColor status_color(StatusTone tone,const QColor& background,const QColor& normal) {
    QColor bright, deep;
    switch(tone){
    case StatusTone::success: bright=QColor(100,255,115); deep=QColor(0,111,38); break;
    case StatusTone::notice: bright=QColor(255,231,88); deep=QColor(119,89,0); break;
    case StatusTone::warning: bright=QColor(255,171,70); deep=QColor(165,65,0); break;
    case StatusTone::error: bright=QColor(255,112,112); deep=QColor(176,0,32); break;
    case StatusTone::neutral: return normal;
    }
    if(status_contrast(bright,background)>=4.5) return bright;
    if(status_contrast(deep,background)>=4.5) return deep;
    // Unusual system palettes: preserve readable text rather than force low contrast.
    return status_contrast(Qt::black,background)>status_contrast(Qt::white,background)?QColor(Qt::black):QColor(Qt::white);
}
inline StatusTone status_tone(const QWidget* widget) {return static_cast<StatusTone>(widget->property("ksStatusTone").toInt());}
class StatusPalette final : public QObject {
public:
    explicit StatusPalette(QWidget* widget):QObject(widget),widget_(widget) {widget_->installEventFilter(this);}
    void refresh() {
        if(updating_)return;
        updating_=true;
        const auto theme=QApplication::palette(widget_);
        auto pal=theme; pal.setResolveMask(0);
        const auto role=qobject_cast<QPlainTextEdit*>(widget_)?QPalette::Text:QPalette::WindowText;
        const auto background=role==QPalette::Text?QPalette::Base:QPalette::Window;
        if(status_tone(widget_)!=StatusTone::neutral) for(auto group:{QPalette::Active,QPalette::Inactive,QPalette::Disabled})
            pal.setColor(group,role,status_color(status_tone(widget_),theme.color(group,background),theme.color(group,role)));
        widget_->setPalette(pal);
        updating_=false;
    }
protected:
    bool eventFilter(QObject*,QEvent* event) override {
        if(event->type()==QEvent::ApplicationPaletteChange||event->type()==QEvent::PaletteChange||event->type()==QEvent::StyleChange)refresh();
        return false;
    }
private:
    QWidget* widget_; bool updating_{};
};
inline void mark_status(QWidget* widget,StatusTone tone) {
    widget->setProperty("ksStatusTone",static_cast<int>(tone));
    // No Q_OBJECT required; keep the one palette observer owned by its widget.
    auto* observer=static_cast<StatusPalette*>(widget->property("ksStatusObserver").value<QObject*>());
    if(!observer){observer=new StatusPalette(widget);widget->setProperty("ksStatusObserver",QVariant::fromValue(static_cast<QObject*>(observer)));}
    observer->refresh();
}
inline void status_message(QLabel* label,StatusTone tone,const QString& text) {
    label->setTextFormat(Qt::PlainText); label->setText(text); mark_status(label,tone);
}
inline void status_message(QPlainTextEdit* label,StatusTone tone,const QString& text) {
    label->setPlainText(text); mark_status(label,tone);
}
inline void status_box(QWidget* parent,StatusTone tone,const QString& title,const QString& text) {
    QMessageBox box(tone==StatusTone::error?QMessageBox::Critical:tone==StatusTone::warning?QMessageBox::Warning:QMessageBox::Information,title,text,QMessageBox::Ok,parent);
    box.setTextFormat(Qt::PlainText); box.setText(text);
    for(auto* label:box.findChildren<QLabel*>())if(!label->text().isEmpty())mark_status(label,tone);
    box.exec();
}
inline StatusTone strongest_status(StatusTone a,StatusTone b) {return static_cast<int>(a)>static_cast<int>(b)?a:b;}
}
