// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/agent/live_packet.hpp"
#include "knetsentry/agent/passive_sensor.hpp"
#include "knetsentry/core/linux_topology.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <csignal>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

namespace lan = knetsentry::core::live_lan;
namespace passive = knetsentry::agent::passive;
namespace packet = knetsentry::agent::live_packet;
namespace {
template<class T> bool number(std::string_view text, T& result) {
    const auto converted = std::from_chars(text.data(), text.data() + text.size(), result);
    return converted.ec == std::errc{} && converted.ptr == text.data() + text.size();
}
class PacketSource final : public passive::Source {
public:
    PacketSource(int fd, passive::Binding identity) : identity_(identity), fd_(fd) {}
    passive::Binding binding() const noexcept override { return identity_; }
    unsigned link_kind() const noexcept { return link_kind_; }
    passive::ReadStatus read(passive::Header& header) noexcept override {
        sockaddr_ll address{};
        socklen_t address_length = sizeof(address);
        header = {};
        const auto size = ::recvfrom(fd_, header.bytes.data(), 24, MSG_DONTWAIT,
            reinterpret_cast<sockaddr*>(&address), &address_length);
        if (size < 0) {
            return errno == EAGAIN || errno == EWOULDBLOCK ? passive::ReadStatus::NoData : passive::ReadStatus::Unavailable;
        }
        if ((size != 20 && size != 24) || address_length < offsetof(sockaddr_ll, sll_addr) ||
            address.sll_family != AF_PACKET || address.sll_protocol != htons(ETH_P_IP) ||
            address.sll_ifindex <= 0 || static_cast<unsigned>(address.sll_ifindex) != identity_.interface_index ||
            (address.sll_pkttype != PACKET_HOST && address.sll_pkttype != PACKET_OUTGOING &&
             address.sll_pkttype != PACKET_OTHERHOST)) {
            return passive::ReadStatus::Invalid;
        }
        timespec now{};
        if (::clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0) { return passive::ReadStatus::Unavailable; }
        link_kind_ = address.sll_pkttype;
        header.binding = identity_;
        header.size = static_cast<std::size_t>(size);
        header.ip_packet_size = static_cast<std::uint32_t>(header.bytes[2]) * 256U + header.bytes[3];
        header.observed_unix_ms = static_cast<std::uint64_t>(now.tv_sec) * 1000U + static_cast<std::uint64_t>(now.tv_nsec) / 1000000U;
        return passive::ReadStatus::Ready;
    }
private:
    passive::Binding identity_;
    int fd_;
    unsigned link_kind_{};
};

bool only_raw_capability() noexcept {
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct data[2]{};
    constexpr unsigned raw = 1U << CAP_NET_RAW;
    return ::syscall(SYS_capget, &header, data) == 0 &&
        data[0].effective == raw && data[0].permitted == raw &&
        (data[0].inheritable & ~raw) == 0 && data[1].effective == 0 &&
        data[1].permitted == 0 && data[1].inheritable == 0;
}
bool drop_capabilities() noexcept {
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct data[2]{};
    return ::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) == 0 &&
        ::syscall(SYS_capset, &header, data) == 0 &&
        ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0;
}

std::uint32_t numeric(const passive::Endpoint& endpoint) noexcept {
    std::uint32_t address{};
    for (std::size_t i = 0; i < 4; ++i) { address = (address << 8U) | endpoint.address[i]; }
    return address;
}
bool publish(const passive::Event& event, unsigned link_kind) noexcept {
    packet::LanLine line{};
    const auto length = packet::format_lan_packet(line, {event.observed_unix_ms,
        event.binding.interface_index, numeric(event.source), numeric(event.destination),
        static_cast<std::uint64_t>(event.protocol), event.source.port.value_or(0),
        event.destination.port.value_or(0), event.ip_packet_size, link_kind,
        static_cast<std::uint64_t>(event.scope)});
    return length != 0 && ::write(STDOUT_FILENO, line.data(), length) == static_cast<ssize_t>(length);
}
bool publish_turn(unsigned examined, unsigned accepted) noexcept {
    packet::LanLine line{};
    const auto length = packet::format_lan_turn(line, examined, accepted);
    return length != 0 && ::write(STDOUT_FILENO, line.data(), length) == static_cast<ssize_t>(length);
}
} // namespace

int main(int argc, char** argv) {
    // No root execution; administrator may provision CAP_NET_RAW only on a
    // reviewed, root-owned, group-restricted installed executable.
    if (argc != 7 || std::string_view(argv[1]) != "--approved-lan-session" ||
        ::getuid() == 0 || ::geteuid() != ::getuid() || ::getegid() != ::getgid() || !only_raw_capability()) { return 2; }
    int parent{};
    lan::Binding selected{argv[3], 0, 0, 0};
    if (!number(argv[2], parent) || parent <= 1 || parent != ::getppid() ||
        !number(argv[4], selected.index) || !number(argv[5], selected.address) ||
        !number(argv[6], selected.mask) || !lan::valid(selected) ||
        selected.index > static_cast<unsigned>(INT32_MAX)) { return 2; }
    struct stat output{};
    if (::fstat(STDOUT_FILENO, &output) != 0 || !S_ISFIFO(output.st_mode) ||
        ::fcntl(STDOUT_FILENO, F_SETFL, O_NONBLOCK) != 0 ||
        ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        ::prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 || ::getppid() != parent) { return 2; }
    if (::syscall(SYS_close_range, 3U, ~0U, 0U) != 0) { return 2; }
    const auto bindings = lan::candidates();
    if (std::ranges::count(bindings, selected) != 1) { return 2; }
    const auto prefix = lan::address_text(selected.address & selected.mask) + "/" + std::to_string(lan::prefix_length(selected.mask));
    // Protocol zero prevents acquisition before the filter is attached/locked.
    const int fd = ::socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) { return 3; }
    std::uint64_t cookie{};
    socklen_t cookie_size = sizeof(cookie);
    if (::getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &cookie, &cookie_size) != 0 || cookie_size != sizeof(cookie) || cookie == 0 ||
        !packet::lock_segment_filter(fd, selected, true)) { return 3; }
    const int buffer_size = 65536;
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer_size, sizeof(buffer_size)) != 0) { return 3; }
    // Socket-local membership, automatically withdrawn when the descriptor
    // closes. Do not change global interface flags or configure a mirror.
    packet_mreq membership{};
    membership.mr_ifindex = static_cast<int>(selected.index);
    membership.mr_type = PACKET_MR_PROMISC;
    if (::setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &membership, sizeof(membership)) != 0) { return 3; }
    // Membership itself can emit a link notification. Establish the watched
    // epoch after that deliberate change, then revalidate before acquisition.
    knetsentry::core::LinuxTopology topology;
    const auto current_bindings = lan::candidates();
    if (std::ranges::count(current_bindings, selected) != 1 ||
        topology.check_changes() != knetsentry::core::TopologyState::Current) { return 3; }
    sockaddr_ll attachment{};
    attachment.sll_family = AF_PACKET;
    attachment.sll_protocol = htons(ETH_P_ALL);
    attachment.sll_ifindex = static_cast<int>(selected.index);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&attachment), sizeof(attachment)) != 0 ||
        topology.check_changes() != knetsentry::core::TopologyState::Current ||
        !drop_capabilities() || !packet::confine(fd)) { return 3; }
    const passive::Binding identity{1, static_cast<std::uint64_t>(parent), cookie, selected.index};
    const passive::Policy policy{identity, true, true, true, prefix};
    PacketSource source(fd, identity);
    // Bounded observation turns, not lossless capture or a traffic rate.
    for (;;) {
        if (::getppid() != parent || topology.check_changes() != knetsentry::core::TopologyState::Current) { ::_exit(4); }
        unsigned examined{}, accepted{};
        for (; examined < 256; ++examined) {
            const auto result = passive::collect(source, policy, identity.generation);
            if (result.status == passive::Status::NoData) { break; }
            if (result.status == passive::Status::Unavailable || result.status == passive::Status::SourceMismatch) { ::_exit(4); }
            if (!result.event) { continue; }
            if (!passive::valid_event(*result.event, policy) || result.event->family != passive::Family::IPv4 ||
                topology.check_changes() != knetsentry::core::TopologyState::Current ||
                !publish(*result.event, source.link_kind())) { ::_exit(4); }
            ++accepted;
        }
        if (topology.check_changes() != knetsentry::core::TopologyState::Current ||
            !publish_turn(examined, accepted) || ::poll(nullptr, 0, 100) != 0) { ::_exit(4); }
    }
}
