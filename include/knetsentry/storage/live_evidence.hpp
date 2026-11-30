// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/core/live_lan.hpp>
#include <array>
#include <memory>
#include <optional>
#include <vector>

namespace knetsentry::storage::live {
// A separate typed evidence stream; never masquerades as journal/OCSF data.
enum class Outcome { Stored, Invalid, Full, Unavailable };
struct PassiveBatch {
    unsigned int tcp{}, udp{}, icmp{}, outside{}, examined{};
};
enum class Kind : std::uint64_t { KernelSnapshot = 1, PassiveBatch = 2 };
struct EvidenceRecord {
    std::array<std::uint64_t, 2> session{};
    std::uint64_t sequence{}, received_ms{};
    Kind kind{Kind::KernelSnapshot};
    unsigned int interface_index{};
    std::uint32_t local_address{}, mask{};
    // Kernel: RX bytes, TX bytes, cached neighbor count, scoped TCP count, 0.
    // Passive: TCP, UDP, ICMP, outside-prefix, examined.
    std::array<std::uint64_t, 5> values{};
};
// Independent local review ledger; identities are stream-local, never manager EventIds.
enum class ReviewAction : std::uint64_t { Activate = 1, Acknowledge = 2, Recover = 3 };
struct ReviewCommand {
    ReviewAction action{};
    Kind kind{};
    std::uint64_t activation{}, last{}, expected_revision{};
};
struct ReviewRecord {
    ReviewAction action{};
    Kind kind{};
    std::uint64_t activation{}, revision{}, first{}, last{}, time_ms{};
    std::array<std::uint64_t, 2> session{};
    bool operator==(const ReviewRecord&) const = default;
};
class EvidenceStore final {
public:
    static constexpr std::size_t max_records = 8192; // per segment
    static constexpr std::size_t max_segments = 16;
    static constexpr std::size_t max_total_records = max_records * max_segments;
    static constexpr std::size_t record_bytes = 144;
    static constexpr std::size_t max_review_transitions = 512;
    static constexpr std::size_t max_review_span = 256;
    // Trusted desktop session owner; explicit approval and dedicated 0700 local
    // directory. No automatic directory creation, fallback, deletion or repair.
    // The segment limit must remain stable for an existing segmented stream.
    EvidenceStore(const std::string& directory, const core::live_lan::Binding& binding,
        bool approved, bool test_overlay = false, std::size_t limit = max_records,
        std::size_t segments = 1);
    ~EvidenceStore();
    EvidenceStore(const EvidenceStore&) = delete;
    EvidenceStore& operator=(const EvidenceStore&) = delete;
    [[nodiscard]] Outcome append_snapshot(const core::live_lan::Snapshot& sample);
    [[nodiscard]] Outcome append_kernel(const core::live_lan::Counters& counters,
        std::size_t neighbors, std::size_t tcp);
    [[nodiscard]] Outcome append_passive(const PassiveBatch& batch);
    // Bounded typed read by one-based sequence after the full open-time chain check.
    [[nodiscard]] std::optional<EvidenceRecord> read(std::size_t sequence) const;
    [[nodiscard]] std::size_t records() const noexcept;
    // Trusted serialized owner supplies explicit authority. Historical open reviews
    // are unresolved history, not a claim of current source activity.
    [[nodiscard]] std::optional<std::vector<ReviewRecord>> review_history(bool approved);
    [[nodiscard]] std::optional<ReviewRecord> record_review(const ReviewCommand& command, bool approved);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace knetsentry::storage::live
