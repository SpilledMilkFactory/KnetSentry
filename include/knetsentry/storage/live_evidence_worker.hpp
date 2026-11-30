// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/storage/live_evidence.hpp>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>
#include <variant>

namespace knetsentry::storage::live {
// Single session, single store owner. The caller serializes submission/poll/stop.
// No filesystem operation is performed under the mailbox lock.
class EvidenceWorker final {
public:
    static constexpr std::size_t capacity = 16;
    static constexpr auto deadline = std::chrono::seconds(6);
    enum class State { Opening, Ready, Full, Failed, Stopped, ReviewFailed };
    struct Update {
        State state;
        std::size_t prior_records;
        std::size_t pending;
        std::optional<EvidenceRecord> record;
        bool finished;
        std::optional<ReviewRecord> review;
    };
    EvidenceWorker(std::string directory, core::live_lan::Binding binding,
        bool approved, bool test_overlay = false, std::size_t limit = EvidenceStore::max_records,
        std::size_t segments = 1);
    ~EvidenceWorker();
    EvidenceWorker(const EvidenceWorker&) = delete;
    EvidenceWorker& operator=(const EvidenceWorker&) = delete;
    [[nodiscard]] bool submit_snapshot(const core::live_lan::Snapshot& sample);
    [[nodiscard]] bool submit_passive(const PassiveBatch& batch);
    [[nodiscard]] bool submit_review(const ReviewCommand& command);
    [[nodiscard]] Update poll();
    void stop();
private:
    struct Kernel { core::live_lan::Counters counters; std::size_t neighbors, tcp; };
    using Request = std::variant<Kernel, PassiveBatch, ReviewCommand>;
    using Clock = std::chrono::steady_clock;
    bool submit(Request request);
    void terminate_locked(State state);
    void expire_locked();
    void run(const std::string& directory, const core::live_lan::Binding& binding,
        bool test_overlay, std::size_t limit, std::size_t segments);
    std::mutex mutex_;
    std::condition_variable wake_;
    State state_{State::Opening};
    std::size_t prior_{}, pending_{};
    Clock::time_point since_{Clock::now()};
    std::deque<Request> requests_;
    std::deque<std::variant<EvidenceRecord, ReviewRecord>> results_;
    bool finished_{};
    std::thread thread_;
};
} // namespace knetsentry::storage::live
