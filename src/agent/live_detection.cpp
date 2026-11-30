// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/detection/live_detection.hpp>
#include <algorithm>

namespace knetsentry::detection::live {
namespace {
// Three consecutive observations of this kind are required for onset/clear.
// A value between the two thresholds resets the streak without clearing an alert.
void evaluate(Finding& finding, bool high, bool low, std::uint64_t sequence) noexcept {
    finding.observed = true;
    finding.last_sequence = sequence;
    if (finding.active) {
        finding.streak = low ? finding.streak + 1U : 0U;
        if (finding.streak == 3U) {
            finding.active = false;
            finding.streak = 0;
            finding.first_sequence = 0;
        }
    } else if (high) {
        if (finding.streak == 0U) { finding.first_sequence = sequence; }
        ++finding.streak;
        if (finding.streak == 3U) { finding.active = true; finding.streak = 0; }
    } else {
        finding.streak = 0;
        finding.first_sequence = 0;
    }
}
} // namespace
SessionDetector::SessionDetector(const core::live_lan::Binding& binding, std::size_t prior_records, bool passive_requested)
    : index_(binding.index), address_(binding.address), mask_(binding.mask),
      next_(prior_records <= storage::live::EvidenceStore::max_total_records ? prior_records + 1U : 0U),
      valid_(core::live_lan::valid(binding) && next_ != 0U), passive_available_(valid_ && passive_requested) {}

void SessionDetector::invalidate() noexcept {
    valid_ = false;
    connections_ = {};
    withdraw_passive();
}
void SessionDetector::withdraw_passive() noexcept {
    passive_available_ = false;
    sampling_limit_ = {};
}
bool SessionDetector::consume(const storage::live::EvidenceRecord& record) noexcept {
    using storage::live::Kind;
    const auto& values = record.values;
    if (!valid_ || record.sequence != next_ || next_ > storage::live::EvidenceStore::max_total_records ||
        record.received_ms == 0 || (record.session[0] == 0 && record.session[1] == 0) ||
        record.interface_index != index_ || record.local_address != address_ || record.mask != mask_ ||
        ((session_[0] != 0 || session_[1] != 0) && session_ != record.session)) {
        invalidate();
        return false;
    }
    if (record.kind == Kind::KernelSnapshot && values[2] <= 128U && values[3] <= 4096U && values[4] == 0U) {
        evaluate(connections_, values[3] >= 32U, values[3] <= 24U, record.sequence);
    } else if (record.kind == Kind::PassiveBatch && passive_available_ &&
               std::all_of(values.begin(), values.end(), [](auto value) { return value <= 256U; }) &&
               values[0] + values[1] + values[2] <= values[4] && values[3] <= values[0] + values[1] + values[2]) {
        evaluate(sampling_limit_, values[4] == 256U, values[4] <= 128U, record.sequence);
    } else {
        invalidate();
        return false;
    }
    session_ = record.session;
    ++next_;
    return true;
}
} // namespace knetsentry::detection::live
