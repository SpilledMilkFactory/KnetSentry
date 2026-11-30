// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include <knetsentry/storage/live_evidence.hpp>

namespace knetsentry::detection::live {
// Session-only review findings. A threshold is not an intrusion verdict.
struct Finding {
    bool observed{}, active{};
    unsigned int streak{};
    std::uint64_t first_sequence{}, last_sequence{};
};

class SessionDetector final {
public:
    SessionDetector(const core::live_lan::Binding& binding, std::size_t prior_records, bool passive_requested);
    // The trusted session owner supplies only readbacks of newly durable records.
    // Reject discontinuity, mixed scope/session and malformed typed evidence.
    [[nodiscard]] bool consume(const storage::live::EvidenceRecord& record) noexcept;
    void withdraw_passive() noexcept;
    void reset_connections() noexcept { connections_ = {}; }
    [[nodiscard]] bool valid() const noexcept { return valid_; }
    [[nodiscard]] const Finding& connections() const noexcept { return connections_; }
    [[nodiscard]] const Finding& sampling_limit() const noexcept { return sampling_limit_; }
    [[nodiscard]] bool passive_available() const noexcept { return passive_available_; }
private:
    unsigned int index_{};
    std::uint32_t address_{}, mask_{};
    std::uint64_t next_{};
    std::array<std::uint64_t, 2> session_{};
    bool valid_{}, passive_available_{};
    Finding connections_, sampling_limit_;
    void invalidate() noexcept;
};
} // namespace knetsentry::detection::live
