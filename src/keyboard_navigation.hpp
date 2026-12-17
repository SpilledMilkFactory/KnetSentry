// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <QAbstractItemView>
#include <QAbstractButton>
#include <QAbstractSpinBox>
#include <QComboBox>
#include <QLabel>
#include <QPlainTextEdit>
#include <QVariant>
#include <QDialog>
#include <QKeySequence>
#include <QLineEdit>
#include <QScreen>
#include <QScrollArea>
#include <QShortcut>
#include <QVBoxLayout>
#include <QApplication>
#include <functional>
namespace ks {
inline QShortcut* keyboard_shortcut(QWidget* owner,const QKeySequence& sequence,
                                    Qt::ShortcutContext context,const std::function<void()>& action) {
    auto* shortcut=new QShortcut(sequence,owner);
    shortcut->setObjectName(QStringLiteral("keyboard:")+sequence.toString(QKeySequence::PortableText));
    shortcut->setContext(context); shortcut->setAutoRepeat(false);
    QObject::connect(shortcut,&QShortcut::activated,owner,action);
    return shortcut;
}
inline void keyboard_context_menu(QAbstractItemView* view,const std::function<void(const QPoint&)>& open,bool enter=false) {
    const auto invoke=[view,open] {
        const auto index=view->currentIndex();
        if(!index.isValid())return;
        view->scrollTo(index);
        const auto rect=view->visualRect(index).intersected(view->viewport()->rect());
        if(!rect.isEmpty())open(rect.center());
    };
    keyboard_shortcut(view,QKeySequence(QStringLiteral("Shift+F10")),Qt::WidgetWithChildrenShortcut,invoke);
    keyboard_shortcut(view,QKeySequence(Qt::Key_Menu),Qt::WidgetWithChildrenShortcut,invoke);
    if(enter){
        keyboard_shortcut(view,QKeySequence(Qt::Key_Return),Qt::WidgetWithChildrenShortcut,invoke);
        keyboard_shortcut(view,QKeySequence(Qt::Key_Enter),Qt::WidgetWithChildrenShortcut,invoke);
    }
}
inline bool enlarged_ui() { return qApp->property("ksStartupScale").toInt()>100; }
inline QWidget* scrollable_page(QWidget* page,QWidget* parent) {
    if(!enlarged_ui())return page;
    auto* scroll=new QScrollArea(parent);
    scroll->setWidgetResizable(true); scroll->setWidget(page);
    scroll->setFocusPolicy(Qt::StrongFocus);
    return scroll;
}
inline void name_input_fields(QWidget* root) {
    // Native styles may omit buttons from Tab traversal (notably macOS).
    for(auto* widget:root->findChildren<QWidget*>()) {
        if(qobject_cast<QAbstractButton*>(widget)||qobject_cast<QComboBox*>(widget)||qobject_cast<QAbstractSpinBox*>(widget)||
           qobject_cast<QAbstractItemView*>(widget)||qobject_cast<QPlainTextEdit*>(widget))widget->setFocusPolicy(Qt::StrongFocus);
        if(auto* label=qobject_cast<QLabel*>(widget);label&&label->textInteractionFlags().testFlag(Qt::TextSelectableByMouse))
            label->setTextInteractionFlags(label->textInteractionFlags()|Qt::TextSelectableByKeyboard);
    }
    for(auto* edit:root->findChildren<QLineEdit*>())
        if(edit->accessibleName().isEmpty()&&!edit->placeholderText().isEmpty())edit->setAccessibleName(edit->placeholderText());
}
// Transfer custom dialog layouts into a scrollable viewport at enlarged scale.
// Native file/confirmation dialogs remain under Qt/platform control.
inline void prepare_accessible_dialog(QDialog* dialog,bool always_scroll=false) {
    name_input_fields(dialog);
    if((!always_scroll&&!enlarged_ui())||!dialog->layout())return;
    auto* content=new QWidget;
    content->setLayout(dialog->layout());
    auto* layout=new QVBoxLayout(dialog);layout->setContentsMargins(0,0,0,0);
    auto* viewport=new QScrollArea(dialog);viewport->setWidgetResizable(true);viewport->setWidget(content);viewport->setFocusPolicy(Qt::StrongFocus);
    layout->addWidget(viewport);
    if(auto* screen=dialog->screen()) {
        const auto size=screen->availableGeometry().size();
        dialog->resize(qMin(dialog->width(),qMax(240,size.width()-32)),qMin(dialog->height(),qMax(200,size.height()-64)));
    }
}
}
