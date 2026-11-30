// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include <knetsentry/agent/syslog_ingestion.hpp>
#include <knetsentry/core/live_lan.hpp>

#include <chrono>
#include <string>

namespace knetsentry::agent::syslog {

// Single-use, serialized owner. A trusted administrative caller must supply
// current consent and generation on every turn. No executable activation.
class DeviceIngress final {
public:
    static constexpr auto receive_interval = std::chrono::milliseconds(20);
    static constexpr auto sender_interval = std::chrono::seconds(1);
    struct Counts final {
        std::uint64_t accepted{}, rate_dropped{}, rejected{};
    };
    DeviceIngress() = default;
    ~DeviceIngress();
    DeviceIngress(const DeviceIngress&) = delete;
    DeviceIngress& operator=(const DeviceIngress&) = delete;
    [[nodiscard]] bool start(const core::live_lan::Binding& binding, std::uint16_t port,
        std::span<const std::uint32_t> senders, std::uint64_t generation,
        bool approved, bool plaintext) noexcept;
    [[nodiscard]] Result step(std::uint64_t generation, bool approved, bool plaintext) noexcept;
    [[nodiscard]] bool active() const noexcept { return fd_ >= 0; }
    [[nodiscard]] Counts counts() const noexcept { return counts_; }
    void stop() noexcept;
private:
    using Clock = std::chrono::steady_clock;
    [[nodiscard]] bool current() const;
    int fd_{-1};
    bool used_{};
    core::live_lan::Binding binding_;
    std::uint16_t port_{};
    std::uint64_t generation_{};
    std::string local_;
    std::array<std::string, max_senders> names_{};
    std::array<std::string_view, max_senders> views_{};
    std::array<Address, max_senders> addresses_{};
    std::array<Clock::time_point, max_senders> next_sender_{};
    std::size_t count_{};
    Clock::time_point next_receive_{};
    Counts counts_{};
};

} // namespace knetsentry::agent::syslog
