// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/agent/authorized_transport.hpp>
#include <algorithm>
#include <cerrno>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

namespace knetsentry::agent {
namespace {
sockaddr_in address(tls::TcpEndpoint endpoint) noexcept {
    sockaddr_in value{};
    value.sin_family = AF_INET;
    value.sin_addr.s_addr = htonl(endpoint.address);
    value.sin_port = htons(endpoint.port);
    return value;
}
} // namespace
AuthorizedAgentTransport::AuthorizedAgentTransport(core::NetworkAuthorization& gate, JournalCollector& queue,
    enrollment::EndpointId endpoint, identity::Fingerprint manager, core::live_lan::Binding local,
    tls::TcpEndpoint remote, std::uint64_t generation)
    : gate_(gate), queue_(queue), endpoint_(endpoint), manager_(manager), local_(std::move(local)),
      remote_(remote), generation_(generation), identity_binding_(delivery_binding(endpoint_, manager_)),
      destination_(core::live_lan::address_text(remote_.address)) {}
AuthorizedAgentTransport::~AuthorizedAgentTransport() { stop(); }
void AuthorizedAgentTransport::stop() noexcept {
    attempted_ = true;
    sender_.reset();
    transport_.reset();
    session_.reset();
    if (connecting_ >= 0) { ::close(connecting_); connecting_ = -1; }
    if (state_ == DeliveryState::Pending) { state_ = DeliveryState::Failed; }
}
DeliveryState AuthorizedAgentTransport::fail() noexcept { stop(); return state_; }
bool AuthorizedAgentTransport::authorized(std::optional<identity::Fingerprint> pin) noexcept {
    try {
        if (!pin || *pin != manager_ || !valid_delivery_binding(identity_binding_) || generation_ == 0 ||
            !core::live_lan::valid(local_) || remote_.port < 1024 || destination_.empty() ||
            remote_.address == local_.address || (remote_.address & local_.mask) != (local_.address & local_.mask) ||
            remote_.address == (local_.address & local_.mask) || remote_.address == (local_.address | ~local_.mask)) {
            return false;
        }
        // Derive both policy identity labels from the immutable queue binding.
        const std::string_view labels(identity_binding_);
        const core::NetworkProposal proposal{core::NetworkComponent::Agent, core::NetworkPurpose::AgentTransport,
            core::NetworkProtocol::Tcp, {labels.substr(0, 32), labels.substr(32), destination_, local_.index, remote_.port}, {}};
        if (!gate_.evaluate(proposal, generation_).candidate_in_scope()) { return false; }
        const auto candidates = core::live_lan::candidates();
        return std::ranges::count(candidates, local_) == 1 && gate_.check_changes() == core::AuthorizationState::Ready;
    } catch (...) { return false; }
}
bool AuthorizedAgentTransport::start(const tls::Credentials& credentials,
    std::optional<identity::Fingerprint> current_manager) noexcept {
    if (attempted_) { return false; }
    attempted_ = true;
    started_at_ = std::chrono::steady_clock::now();
    if (credentials.role != identity::Role::Agent || credentials.protocol != tls::Protocol::Telemetry ||
        credentials.peer_pin != manager_ || queue_.binding_ != identity_binding_ || queue_.sending_ ||
        queue_.front().empty() || !authorized(current_manager)) {
        static_cast<void>(fail()); return false;
    }
    session_ = tls::Session::create(credentials);
    if (!session_ || !authorized(current_manager)) { static_cast<void>(fail()); return false; }
    connecting_ = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    // Bind to the exact approved interface AND source address. No wildcard,
    // fallback or privilege elevation if the kernel refuses interface binding.
    if (connecting_ < 0 || ::setsockopt(connecting_, SOL_SOCKET, SO_BINDTODEVICE,
            local_.interface.c_str(), static_cast<socklen_t>(local_.interface.size() + 1)) != 0) {
        static_cast<void>(fail()); return false;
    }
    char bound[IFNAMSIZ]{};
    socklen_t size = sizeof(bound);
    const auto source = address({local_.address, 0});
    const auto destination = address(remote_);
    if (::getsockopt(connecting_, SOL_SOCKET, SO_BINDTODEVICE, bound, &size) != 0 ||
        size != local_.interface.size() + 1 || bound[sizeof(bound) - 1] != '\0' || local_.interface != bound ||
        ::bind(connecting_, reinterpret_cast<const sockaddr*>(&source), sizeof(source)) != 0 || !authorized(current_manager)) {
        static_cast<void>(fail()); return false;
    }
    if (::connect(connecting_, reinterpret_cast<const sockaddr*>(&destination), sizeof(destination)) != 0 && errno != EINPROGRESS) {
        static_cast<void>(fail()); return false;
    }
    return true;
}
DeliveryState AuthorizedAgentTransport::step(std::optional<identity::Fingerprint> current_manager) noexcept {
    if (state_ != DeliveryState::Pending) { return state_; }
    try {
        const auto elapsed = std::chrono::steady_clock::now() - started_at_;
        if (!attempted_ || !session_ || elapsed >= tls::TcpCiphertext::lifetime || !authorized(current_manager)) { return fail(); }
        if (connecting_ >= 0) {
            pollfd descriptor{connecting_, POLLOUT, 0};
            const int ready = ::poll(&descriptor, 1, 0);
            if (ready == 0 || (ready < 0 && errno == EINTR)) { return state_; }
            int error{}; socklen_t size = sizeof(error);
            sockaddr_in actual{}; socklen_t actual_size = sizeof(actual);
            if (ready != 1 || (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 ||
                (descriptor.revents & POLLOUT) == 0 ||
                ::getsockopt(connecting_, SOL_SOCKET, SO_ERROR, &error, &size) != 0 || size != sizeof(error) || error != 0 ||
                ::getsockname(connecting_, reinterpret_cast<sockaddr*>(&actual), &actual_size) != 0 ||
                actual_size != sizeof(actual) || actual.sin_family != AF_INET ||
                ntohl(actual.sin_addr.s_addr) != local_.address || actual.sin_port == 0 || !authorized(current_manager)) { return fail(); }
            // Allocation precedes transfer; if it throws, connecting_ still owns the fd.
            transport_ = std::make_unique<tls::TcpCiphertext>(connecting_, *session_,
                tls::TcpEndpoint{local_.address, ntohs(actual.sin_port)}, remote_, true);
            connecting_ = -1;
        }
        if (!transport_ || !transport_->step(authorized(current_manager))) { return fail(); }
        if (session_->state() != tls::State::Trusted) { return state_; }
        if (!authorized(current_manager)) { return fail(); }
        if (!sender_) { sender_ = std::make_unique<DeliverySender>(queue_, *session_, endpoint_, manager_); }
        const auto now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count());
        state_ = sender_->step(current_manager, authorized(current_manager), now);
        if (state_ != DeliveryState::Pending) { stop(); }
        return state_;
    } catch (...) { return fail(); }
}
} // namespace knetsentry::agent
