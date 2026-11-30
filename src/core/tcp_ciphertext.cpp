// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/core/tcp_ciphertext.hpp>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace knetsentry::tls {
namespace {
bool matches(int fd, bool peer, TcpEndpoint expected) noexcept {
    sockaddr_in address{};
    socklen_t size = sizeof(address);
    auto* raw = reinterpret_cast<sockaddr*>(&address);
    const int result = peer ? ::getpeername(fd, raw, &size) : ::getsockname(fd, raw, &size);
    return result == 0 && size == sizeof(address) && address.sin_family == AF_INET &&
        expected.address != 0 && expected.port != 0 &&
        ntohl(address.sin_addr.s_addr) == expected.address && ntohs(address.sin_port) == expected.port;
}
bool tcp_socket(int fd) noexcept {
    int type{}, protocol{};
    socklen_t size = sizeof(type);
    if (::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) != 0 ||
        size != sizeof(type) || type != SOCK_STREAM) { return false; }
    size = sizeof(protocol);
    return ::getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &size) == 0 &&
        size == sizeof(protocol) && protocol == IPPROTO_TCP;
}
bool transient() noexcept { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
} // namespace
TcpCiphertext::TcpCiphertext(int fd, Session& session, TcpEndpoint local, TcpEndpoint peer,
    bool authorized) noexcept : fd_(fd), session_(session), deadline_(std::chrono::steady_clock::now() + lifetime) {
    if (!authorized || fd_ < 0 || session_.protocol() != Protocol::Telemetry ||
        session_.state() != State::Handshake || !tcp_socket(fd_) ||
        !matches(fd_, false, local) || !matches(fd_, true, peer) ||
        ::fcntl(fd_, F_SETFD, FD_CLOEXEC) != 0) { stop(); }
}
TcpCiphertext::~TcpCiphertext() { stop(); }
void TcpCiphertext::stop() noexcept {
    session_.abort();
    if (fd_ >= 0) { ::close(fd_); fd_ = -1; }
}
bool TcpCiphertext::fail() noexcept { stop(); return false; }
bool TcpCiphertext::step(bool authorized) noexcept {
    if (fd_ < 0 || !authorized || std::chrono::steady_clock::now() >= deadline_) { return fail(); }
    const auto state = session_.state();
    if (state != State::Handshake && state != State::Trusted) { return fail(); }
    if (state == State::Handshake) {
        const auto result = session_.handshake();
        if (result != Status::Ok && result != Status::WouldBlock) { return fail(); }
    }
    // Retain every drained byte until the kernel accepts it. Never drain a
    // second chunk while a partial send is outstanding.
    if (out_begin_ == out_end_) {
        out_begin_ = out_end_ = 0;
        const auto result = session_.drain(output_);
        if (result.status == Status::Ok) {
            if (result.bytes == 0 || result.bytes > output_.size() || result.bytes > byte_budget - sent_) { return fail(); }
            out_end_ = result.bytes;
        } else if (result.status != Status::WouldBlock) { return fail(); }
    }
    if (out_begin_ != out_end_) {
        const auto bytes = std::span(output_).subspan(out_begin_, out_end_ - out_begin_);
        const auto count = ::send(fd_, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (count > 0) {
            const auto size = static_cast<std::size_t>(count);
            if (size > bytes.size()) { return fail(); }
            sent_ += size; out_begin_ += size;
        } else if (count == 0 || !transient()) { return fail(); }
    }
    // Do not read more ciphertext until the TLS BIO accepts the saved chunk.
    if (in_begin_ == in_end_) {
        in_begin_ = in_end_ = 0;
        const auto count = ::recv(fd_, input_.data(), input_.size(), MSG_DONTWAIT);
        if (count > 0) {
            const auto size = static_cast<std::size_t>(count);
            if (size > input_.size() || size > byte_budget - received_) { return fail(); }
            received_ += size; in_end_ = size;
        } else if (count == 0 || !transient()) { return fail(); }
    }
    if (in_begin_ != in_end_) {
        const auto bytes = std::span(input_).subspan(in_begin_, in_end_ - in_begin_);
        const auto result = session_.ingest(bytes);
        if (result.status == Status::Ok) {
            if (result.bytes == 0 || result.bytes > bytes.size()) { return fail(); }
            in_begin_ += result.bytes;
        } else if (result.status != Status::WouldBlock) { return fail(); }
    }
    return true;
}
} // namespace knetsentry::tls
