// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include <knetsentry/agent/delivery.hpp>
#include <knetsentry/core/live_lan.hpp>
#include <knetsentry/core/network_authorization.hpp>
#include <knetsentry/core/tcp_ciphertext.hpp>
#include <chrono>
#include <memory>

namespace knetsentry::agent {
// Single-use, owner-thread-only outbound connection. The administrative gate
// and queue must outlive this object. No automatic retry, listener or policy
// activation; a trusted owner supplies current permission and pin each turn.
class AuthorizedAgentTransport final {
public:
    AuthorizedAgentTransport(core::NetworkAuthorization& gate, JournalCollector& queue,
        enrollment::EndpointId endpoint, identity::Fingerprint manager,
        core::live_lan::Binding local, tls::TcpEndpoint remote, std::uint64_t generation);
    ~AuthorizedAgentTransport();
    AuthorizedAgentTransport(const AuthorizedAgentTransport&) = delete;
    AuthorizedAgentTransport& operator=(const AuthorizedAgentTransport&) = delete;
    [[nodiscard]] bool start(const tls::Credentials& credentials,
        std::optional<identity::Fingerprint> current_manager) noexcept;
    [[nodiscard]] DeliveryState step(std::optional<identity::Fingerprint> current_manager) noexcept;
    void stop() noexcept;
private:
    [[nodiscard]] bool authorized(std::optional<identity::Fingerprint> pin) noexcept;
    [[nodiscard]] DeliveryState fail() noexcept;
    core::NetworkAuthorization& gate_;
    JournalCollector& queue_;
    const enrollment::EndpointId endpoint_;
    const identity::Fingerprint manager_;
    const core::live_lan::Binding local_;
    const tls::TcpEndpoint remote_;
    const std::uint64_t generation_;
    const std::string identity_binding_, destination_;
    std::chrono::steady_clock::time_point started_at_{};
    int connecting_{-1};
    std::unique_ptr<tls::Session> session_;
    std::unique_ptr<tls::TcpCiphertext> transport_;
    std::unique_ptr<DeliverySender> sender_;
    DeliveryState state_{DeliveryState::Pending};
    bool attempted_{};
};
} // namespace knetsentry::agent
