// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/storage/live_evidence_worker.hpp>
#include <stdexcept>
#include <utility>

namespace knetsentry::storage::live {
EvidenceWorker::EvidenceWorker(std::string directory, core::live_lan::Binding binding,
    bool approved, bool test_overlay, std::size_t limit, std::size_t segments) {
    if (!approved || !core::live_lan::valid(binding)) { throw std::runtime_error("evidence worker refused"); }
    thread_ = std::thread([this, directory = std::move(directory), binding = std::move(binding), test_overlay, limit, segments] {
        try { run(directory, binding, test_overlay, limit, segments); }
        catch (...) {
            const std::lock_guard lock(mutex_);
            if (state_ == State::Opening || state_ == State::Ready) { terminate_locked(State::Failed); }
        }
        const std::lock_guard lock(mutex_);
        finished_ = true;
    });
}
EvidenceWorker::~EvidenceWorker() {
    stop();
    if (thread_.joinable()) { thread_.join(); }
}
void EvidenceWorker::terminate_locked(State state) {
    state_ = state;
    requests_.clear();
    results_.clear();
    pending_ = 0;
    wake_.notify_one();
}
void EvidenceWorker::expire_locked() {
    if ((state_ == State::Opening || (state_ == State::Ready && pending_ != 0U)) &&
        Clock::now() - since_ >= deadline) { terminate_locked(State::Failed); }
}
void EvidenceWorker::stop() {
    const std::lock_guard lock(mutex_);
    terminate_locked(State::Stopped);
}
bool EvidenceWorker::submit(Request request) {
    const std::lock_guard lock(mutex_);
    expire_locked();
    if (state_ != State::Ready) { return false; }
    if (pending_ == capacity) { terminate_locked(State::Failed); return false; }
    try { requests_.push_back(std::move(request)); }
    catch (...) { terminate_locked(State::Failed); return false; }
    if (pending_ == 0U) { since_ = Clock::now(); }
    ++pending_;
    wake_.notify_one();
    return true;
}
bool EvidenceWorker::submit_snapshot(const core::live_lan::Snapshot& sample) {
    // Transfer counts, never cached peer addresses, across the thread boundary.
    return submit(Kernel{sample.counters, sample.neighbors.size(), sample.local_tcp_connections});
}
bool EvidenceWorker::submit_passive(const PassiveBatch& batch) { return submit(batch); }
bool EvidenceWorker::submit_review(const ReviewCommand& command) { return submit(command); }
EvidenceWorker::Update EvidenceWorker::poll() {
    const std::lock_guard lock(mutex_);
    expire_locked();
    std::optional<EvidenceRecord> record;
    std::optional<ReviewRecord> review;
    if (!results_.empty()) {
        if (const auto* evidence = std::get_if<EvidenceRecord>(&results_.front())) { record = *evidence; }
        else { review = std::get<ReviewRecord>(results_.front()); }
        results_.pop_front();
        --pending_;
    }
    return {state_, prior_, pending_, record, finished_, review};
}
void EvidenceWorker::run(const std::string& directory, const core::live_lan::Binding& binding,
    bool test_overlay, std::size_t limit, std::size_t segments) {
    {
        const std::lock_guard lock(mutex_);
        expire_locked();
        if (state_ != State::Opening) { return; }
    }
    EvidenceStore store(directory, binding, true, test_overlay, limit, segments);
    if (!store.review_history(true)) {
        const std::lock_guard lock(mutex_);
        if (state_ == State::Opening) { terminate_locked(State::ReviewFailed); }
        return;
    }
    {
        const std::lock_guard lock(mutex_);
        expire_locked();
        if (state_ != State::Opening) { return; }
        prior_ = store.records();
        state_ = State::Ready;
    }
    for (;;) {
        Request request;
        {
            std::unique_lock lock(mutex_);
            wake_.wait(lock, [this] { return state_ != State::Ready || !requests_.empty(); });
            expire_locked();
            if (state_ != State::Ready) { return; }
            request = requests_.front();
            requests_.pop_front();
        }
        // Once dequeued, an operation may complete despite concurrent Stop.
        // Never publish its completion after withdrawal; no further queued work starts.
        if (const auto* command = std::get_if<ReviewCommand>(&request)) {
            const auto review = store.record_review(*command, true);
            const std::lock_guard lock(mutex_);
            expire_locked();
            if (state_ != State::Ready) { return; }
            if (!review) { terminate_locked(State::ReviewFailed); return; }
            results_.push_back(*review);
            continue;
        }
        const auto* kernel = std::get_if<Kernel>(&request);
        const auto outcome = kernel != nullptr
            ? store.append_kernel(kernel->counters, kernel->neighbors, kernel->tcp)
            : store.append_passive(std::get<PassiveBatch>(request));
        const auto record = outcome == Outcome::Stored ? store.read(store.records()) : std::nullopt;
        const std::lock_guard lock(mutex_);
        expire_locked();
        if (state_ != State::Ready) { return; }
        if (!record) { terminate_locked(outcome == Outcome::Full ? State::Full : State::Failed); return; }
        results_.push_back(*record);
    }
}
} // namespace knetsentry::storage::live
