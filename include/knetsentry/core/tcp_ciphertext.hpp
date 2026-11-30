// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include <knetsentry/core/tls_transport.hpp>
#include <array>
#include <chrono>
#include <cstdint>

namespace knetsentry::tls {
// Numeric IPv4 socket tuple in host byte order; not an authorization token.
struct TcpEndpoint final {
    std::uint32_t address{};
    std::uint16_t port{};
    bool operator==(const TcpEndpoint&) const = default;
};

// Single owner of an already connected TCP descriptor. The trusted owner
// must authorize socket creation and revalidate network policy before every
// step and application admission. Session must outlive this driver. No listener,
// dialer, DNS, automatic reconnect or plaintext protocol is provided here.
class TcpCiphertext final {
public:
    static constexpr std::size_t byte_budget = 512 * 1024;
    static constexpr auto lifetime = std::chrono::seconds(20);
    TcpCiphertext(int fd, Session& session, TcpEndpoint local, TcpEndpoint peer,
                  bool authorized) noexcept;
    ~TcpCiphertext();
    TcpCiphertext(const TcpCiphertext&) = delete;
    TcpCiphertext& operator=(const TcpCiphertext&) = delete;
    // At most one send and one receive per call. False is terminal.
    [[nodiscard]] bool step(bool authorized) noexcept;
    [[nodiscard]] bool active() const noexcept { return fd_ >= 0; }
    void stop() noexcept;
private:
    [[nodiscard]] bool fail() noexcept;
    int fd_;
    Session& session_;
    std::chrono::steady_clock::time_point deadline_;
    std::array<unsigned char, max_ciphertext_chunk> input_{}, output_{};
    std::size_t in_begin_{}, in_end_{}, out_begin_{}, out_end_{}, received_{}, sent_{};
};
} // namespace knetsentry::tls
