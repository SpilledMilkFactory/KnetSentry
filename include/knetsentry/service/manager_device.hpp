// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <memory>
#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

namespace knetsentry::service {
class AuditLog;
// Single serialized, explicitly authorized unauthenticated device receiver.
class ManagerDevice final {
public:
    ManagerDevice();
    ~ManagerDevice();
    ManagerDevice(const ManagerDevice&) = delete;
    ManagerDevice& operator=(const ManagerDevice&) = delete;
    [[nodiscard]] bool start(std::string_view profile, std::string_view evidence, AuditLog& audit) noexcept;
    [[nodiscard]] bool step() noexcept;
    // Exact record from the pinned private ledger; fields are numeric and
    // unauthenticated. No file paths or raw message bodies cross IPC.
    [[nodiscard]] std::optional<std::array<std::uint64_t, 12>> observation(std::uint64_t sequence) const noexcept;
    [[nodiscard]] std::optional<std::uint64_t> receipt_age_ms() const noexcept;
    [[nodiscard]] std::size_t record_count() const noexcept;
    void stop() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    bool attempted_{};
};
} // namespace knetsentry::service
