// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "status_message.hpp"
#include <QTimer>
#include <QTextDocument>
#include <exception>
#include <chrono>
#include <functional>
#include <future>
#include <utility>

namespace ks {
// One bounded database read at a time; coalesce rapid selection changes to the
// latest identity. Workers own their inputs and never access GUI objects.
class SourceDetailLoader {
public:
    struct Result { QString text, error; };
    using Work = std::function<Result()>;
    SourceDetailLoader() {
        poll_.setInterval(25);
        QObject::connect(&poll_, &QTimer::timeout, &poll_, [this]{ complete(); });
    }
    ~SourceDetailLoader() { poll_.stop(); if (job_.valid()) job_.wait(); }
    void bind(QPlainTextEdit* view) { view_=view; placeholder_=view->placeholderText(); }
    void invalidate() {
        ++generation_; key_.clear(); pending_={};
        if (view_ && !view_->document()->isEmpty()) view_->clear();
        if (view_) view_->setPlaceholderText(placeholder_);
        if (view_ && status_tone(view_)!=StatusTone::neutral) mark_status(view_,StatusTone::neutral);
    }
    void request(const QString& key, Work work) {
        if (key.isEmpty()) { invalidate(); return; }
        if (key==key_) return;
        invalidate(); key_=key; pending_=std::move(work);
        view_->setPlaceholderText(QString{});
        if (!job_.valid()) launch();
    }
    bool pending() const { return job_.valid() || static_cast<bool>(pending_); }
private:
    void display(const Result& result) {
        const auto tone=result.error.isEmpty()?StatusTone::neutral:StatusTone::error;
        if (status_tone(view_)!=tone) mark_status(view_,tone);
        view_->setPlainText(result.error.isEmpty()?result.text:result.error);
    }
    void launch() {
        if (!pending_) { poll_.stop(); return; }
        running_generation_=generation_;
        auto work=std::exchange(pending_,Work{});
        try { job_=std::async(std::launch::async,std::move(work)); poll_.start(); }
        catch (const std::exception& e) { display({{},QString::fromUtf8(e.what())}); poll_.stop(); }
    }
    void complete() {
        if (!job_.valid() || job_.wait_for(std::chrono::seconds(0))!=std::future_status::ready) return;
        Result result;
        try { result=job_.get(); }
        catch (const std::exception& e) { result.error=QString::fromUtf8(e.what()); }
        if (running_generation_==generation_) display(result);
        launch();
    }
    QPlainTextEdit* view_{};
    QTimer poll_;
    std::future<Result> job_;
    Work pending_;
    QString key_, placeholder_;
    quint64 generation_{}, running_generation_{};
};
}
