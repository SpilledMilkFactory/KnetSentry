// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <memory>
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
    void stop() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    bool attempted_{};
};
} // namespace knetsentry::service
