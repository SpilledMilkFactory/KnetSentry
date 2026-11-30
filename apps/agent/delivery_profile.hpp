// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/agent/authorized_transport.hpp>
#include <memory>
#include <string_view>

namespace knetsentry::agent {
// Startup-only local authority. One serialized connection at a time; no policy
// refresh or implicit reauthorization. The caller owns the journal lifetime.
class DeliveryProfile final {
public:
    DeliveryProfile();
    ~DeliveryProfile();
    DeliveryProfile(const DeliveryProfile&) = delete;
    DeliveryProfile& operator=(const DeliveryProfile&) = delete;
    [[nodiscard]] bool start(std::string_view path, std::string_view state,
        std::string_view unit, std::string_view binding, std::string_view privacy, JournalMode mode) noexcept;
    [[nodiscard]] bool step(JournalCollector& queue) noexcept;
    void stop() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    bool attempted_{};
};
} // namespace knetsentry::agent
