// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/agent/device_ingress.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <limits>
#include <net/if.h>
#include <sys/socket.h>
#include <unistd.h>

namespace knetsentry::agent::syslog {
namespace {
void increment(std::uint64_t& value) noexcept {
    if (value < std::numeric_limits<std::uint64_t>::max()) ++value;
}
Address octets(std::uint32_t value) noexcept {
    return {static_cast<std::uint8_t>(value >> 24U), static_cast<std::uint8_t>(value >> 16U),
        static_cast<std::uint8_t>(value >> 8U), static_cast<std::uint8_t>(value)};
}
} // namespace

DeviceIngress::~DeviceIngress() { stop(); }
void DeviceIngress::stop() noexcept {
    used_ = true;
    if (fd_ >= 0) { ::close(fd_); fd_ = -1; }
}
bool DeviceIngress::current() const {
    const auto bindings = core::live_lan::candidates();
    return std::ranges::count_if(bindings, [this](const auto& item) {
        return item.address == binding_.address;
    }) == 1 && std::ranges::find(bindings, binding_) != bindings.end();
}
bool DeviceIngress::start(const core::live_lan::Binding& binding, std::uint16_t port,
    std::span<const std::uint32_t> senders, std::uint64_t generation,
    bool approved, bool plaintext) noexcept {
    if (used_) return false;
    used_ = true;
    if (!approved || !plaintext || generation == 0U || port < 1024U || senders.empty() ||
        senders.size() > max_senders || !core::live_lan::valid(binding)) return false;
    try {
        binding_ = binding;
        port_ = port;
        generation_ = generation;
        local_ = core::live_lan::address_text(binding.address);
        const auto network = binding.address & binding.mask;
        for (const auto sender : senders) {
            const auto address = octets(sender);
            if ((sender & binding.mask) != network || sender == network ||
                sender == (network | ~binding.mask) || sender == binding.address ||
                std::ranges::find(std::span(addresses_).first(count_), address) !=
                    std::span(addresses_).first(count_).end()) return false;
            addresses_[count_] = address;
            names_[count_] = core::live_lan::address_text(sender);
            views_[count_] = names_[count_];
            ++count_;
        }
        if (!current()) return false;
        fd_ = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
        if (fd_ < 0) return false;
        const int enabled = 1;
        const int requested = 16 * 1024;
        int actual = 0;
        socklen_t size = sizeof(actual);
        std::array<char, IFNAMSIZ> device{};
        socklen_t device_size = sizeof(device);
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(binding.address);
        local.sin_port = htons(port);
        if (::setsockopt(fd_, SOL_SOCKET, SO_BINDTODEVICE, binding.interface.c_str(),
                static_cast<socklen_t>(binding.interface.size() + 1U)) != 0 ||
            ::getsockopt(fd_, SOL_SOCKET, SO_BINDTODEVICE, device.data(), &device_size) != 0 ||
            device_size != binding.interface.size() + 1U || device[binding.interface.size()] != '\0' ||
            std::string_view(device.data(), binding.interface.size()) != binding.interface ||
            ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &requested, sizeof(requested)) != 0 ||
            ::getsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &actual, &size) != 0 ||
            size != sizeof(actual) || actual <= 0 || actual > 64 * 1024 ||
            ::setsockopt(fd_, IPPROTO_IP, IP_PKTINFO, &enabled, sizeof(enabled)) != 0 ||
            !current() || ::bind(fd_, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0 ||
            !current()) { stop(); return false; }
        return true;
    } catch (...) { stop(); return false; }
}
Result DeviceIngress::step(std::uint64_t generation, bool approved, bool plaintext) noexcept {
    if (!active() || !approved || !plaintext || generation != generation_) {
        stop(); return {Status::Denied, {}};
    }
    try {
        const auto now = Clock::now();
        if (now < next_receive_) return {Status::Paced, {}};
        if (!current()) { stop(); return {Status::ScopeMismatch, {}}; }
        const Policy policy{generation_, true, true, false, local_, port_, binding_.interface,
            binding_.index, std::span(views_).first(count_)};
        auto result = receive(fd_, policy, generation_);
        next_receive_ = Clock::now() + receive_interval;
        if (result.status == Status::NoData) return result;
        if (result.status != Status::Accepted || !result.event) {
            increment(counts_.rejected);
            if (result.status != Status::SenderDenied && result.status != Status::Malformed &&
                result.status != Status::Oversized) stop();
            return {result.status == Status::Accepted ? Status::Unavailable : result.status, {}};
        }
        if (!current()) { stop(); return {Status::ScopeMismatch, {}}; }
        const auto list = std::span(addresses_).first(count_);
        const auto found = std::ranges::find(list, result.event->sender);
        if (found == list.end() || result.event->text_size != 0U ||
            result.event->trust != Trust::UnauthenticatedUdp) {
            stop(); return {Status::Unavailable, {}};
        }
        const auto index = static_cast<std::size_t>(found - list.begin());
        const auto admitted_at = Clock::now();
        if (admitted_at < next_sender_[index]) {
            increment(counts_.rate_dropped); return {Status::RateLimited, {}};
        }
        next_sender_[index] = admitted_at + sender_interval;
        increment(counts_.accepted);
        return result;
    } catch (...) { stop(); return {Status::Unavailable, {}}; }
}
} // namespace knetsentry::agent::syslog
