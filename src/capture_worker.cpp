// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "capture.hpp"
#include <atomic>
#include <chrono>
#include <future>
#include <thread>

namespace ks {
struct CaptureWorker::State {
    struct Frame { QByteArray data; quint32 wire, sec, usec; };
    CaptureQueue<Frame> queue{max_queue_items, max_queue_bytes};
    std::mutex mutex;
    Traffic traffic;
    CaptureStats stats;
    std::uint64_t elapsed{}, generation{};
    QString error;
    bool failed{};
    std::atomic<bool> stop_requested{false};
    std::thread thread;
    std::shared_ptr<LiveTrafficIndex> live_index;
    std::shared_ptr<FlowTracker> flows;
    std::shared_ptr<PassiveMetadata> metadata;
    std::shared_ptr<ContinuousDetection> detection;
    ~State() { stop_requested.store(true); if (thread.joinable()) thread.join(); if (live_index) live_index->end_session(); if (flows) flows->end_session(); if (metadata) metadata->end_session(); if (detection) detection->end_session(); }
};
CaptureWorker::CaptureWorker() = default;
CaptureWorker::~CaptureWorker() {
    // Never invoke consumer callbacks from destruction. Window explicitly drains first.
    state_.reset();
}
bool CaptureWorker::active() const { return static_cast<bool>(state_); }
bool CaptureWorker::start(const Lan& lan, bool promiscuous, QString& error, bool full_packets,
                          const std::optional<MonitorInterface>& source, const std::optional<InlineBridge>& bridge,
                          const std::vector<MonitorPrefix>& extra, bool recording, std::shared_ptr<LiveTrafficIndex> live_index, std::shared_ptr<FlowTracker> flows, std::shared_ptr<PassiveMetadata> metadata, std::shared_ptr<ContinuousDetection> detection) {
    if (active()) { error=QStringLiteral("Stop the current capture before starting another"); return false; }
    if (recording && !recorded) { error=QStringLiteral("Recording consumer is unavailable"); return false; }
    try {
        state_ = std::make_unique<State>();
        auto* state = state_.get();
        state->live_index = std::move(live_index);
        state->flows = std::move(flows);
        state->metadata = std::move(metadata);
        state->detection = std::move(detection);
        std::promise<QString> ready;
        auto result = ready.get_future();
        state->thread = std::thread([state, lan, promiscuous, full_packets, source, bridge, extra, recording,
                                      ready = std::move(ready)]() mutable {
            bool started = false;
            try {
                Capture capture;
                capture.live_index = state->live_index;
                capture.flows = state->flows;
                capture.metadata = state->metadata;
                capture.detection = state->detection;
                QString failure;
                if (recording) capture.recorded = [state](const QByteArray& data, quint32 wire, quint32 sec, quint32 usec) {
                    state->queue.push({data, wire, sec, usec}, static_cast<std::size_t>(data.size()));
                };
                if (!capture.start(lan, promiscuous, failure, full_packets, source, bridge, extra)) {
                    ready.set_value(failure.isEmpty() ? QStringLiteral("Capture setup failed") : failure); return;
                }
                const auto publish = [&] {
                    auto traffic = capture.traffic();
                    std::lock_guard lock(state->mutex);
                    state->traffic = std::move(traffic); state->stats = capture.stats(); state->elapsed = capture.elapsed_ms(); ++state->generation;
                };
                if (state->live_index) state->live_index->begin_session();
                if (state->flows) state->flows->begin_session();
                if (state->detection) state->detection->begin_session(lan.scope,lan.ipv6_scopes,extra);
                if (state->metadata) { state->metadata->set_detection(state->detection); state->metadata->begin_session(); }
                publish(); ready.set_value(QString{}); started = true;
                std::uint64_t published = 0;
                while (!state->stop_requested.load()) {
                    if (!capture.poll(failure)) {
                        publish();
                        std::lock_guard lock(state->mutex);
                        state->failed = true; state->error = failure.isEmpty() ? QStringLiteral("Capture polling failed") : failure;
                        break;
                    }
                    const auto now = capture.elapsed_ms();
                    if (now - published >= 100) { publish(); published = now; }
                    std::this_thread::sleep_for(std::chrono::milliseconds(capture.stats().batch_limited ? 1 : 20));
                }
                publish();
            } catch (...) {
                const auto failure = QStringLiteral("Capture worker failed; final observation totals may be incomplete");
                if (!started) ready.set_value(failure);
                else { std::lock_guard lock(state->mutex); state->failed = true; state->error = failure; }
            }
            if (started && state->live_index) state->live_index->end_session();
            if (started && state->flows) state->flows->end_session();
            if (started && state->metadata) state->metadata->end_session();
            if (started && state->detection) state->detection->end_session();
        });
        error = result.get();
        if (!error.isEmpty()) { stop(); return false; }
        refresh_snapshot(); return true;
    } catch (...) {
        stop(); error = QStringLiteral("Unable to start capture worker"); return false;
    }
}
void CaptureWorker::refresh_snapshot() {
    if (!state_) return;
    {
        std::lock_guard lock(state_->mutex);
        if (generation_ != state_->generation) {
            traffic_ = state_->traffic; stats_ = state_->stats; elapsed_ms_ = state_->elapsed; generation_ = state_->generation;
        }
    }
    queue_stats_ = state_->queue.counters();
}
void CaptureWorker::drain(bool all) {
    if (!state_) return;
    QElapsedTimer timer; timer.start();
    for (unsigned i = 0; all || (i < 128u && timer.elapsed() < 8); ++i) {
        auto frame = state_->queue.pop();
        if (!frame) break;
        if (recorded) recorded(frame->data, frame->wire, frame->sec, frame->usec);
    }
}
bool CaptureWorker::poll(QString& error) {
    if (!state_) return false;
    drain(false); refresh_snapshot();
    std::lock_guard lock(state_->mutex);
    if (state_->failed) { error = state_->error; return false; }
    return true;
}
bool CaptureWorker::quiesce(QString& error) {
    if (!state_) return true;
    state_->stop_requested.store(true);
    if (state_->thread.joinable()) state_->thread.join();
    if (state_->live_index) state_->live_index->end_session();
    if (state_->flows) state_->flows->end_session();
    if (state_->metadata) state_->metadata->end_session();
    if (state_->detection) state_->detection->end_session();
    drain(true); refresh_snapshot();
    std::lock_guard lock(state_->mutex);
    if (state_->failed) { error = state_->error; return false; }
    return true;
}
void CaptureWorker::stop() {
    QString ignored; quiesce(ignored); state_.reset();
    traffic_ = {}; stats_ = {}; queue_stats_ = {}; elapsed_ms_ = generation_ = 0;
}
}
