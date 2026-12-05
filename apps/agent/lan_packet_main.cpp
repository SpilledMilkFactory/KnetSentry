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
#include <cstring>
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
    PacketSource(int fd, passive::Binding identity, std::optional<lan::IPv6Prefix> prefix) : identity_(identity), fd_(fd), prefix_(prefix) {}
    passive::Binding binding() const noexcept override { return identity_; }
    unsigned link_kind() const noexcept { return link_kind_; }
    bool unsupported() const noexcept { return unsupported_; }
    std::optional<packet::VlanTag> vlan() const noexcept { return vlan_; }
    std::string_view arp_line() const noexcept { return {arp_.data(), arp_size_}; }
    std::string_view ipv6_line() const noexcept { return {ipv6_.data(), ipv6_size_}; }
    passive::ReadStatus read(passive::Header& header) noexcept override {
        sockaddr_ll address{};
        header = {};
        unsupported_ = false; arp_size_ = 0; ipv6_size_ = 0; vlan_.reset();
        std::array<std::uint8_t, 68> bytes{};
        alignas(cmsghdr) std::array<unsigned char, CMSG_SPACE(sizeof(tpacket_auxdata))> control{};
        iovec io{bytes.data(), bytes.size()};
        msghdr message{};
        message.msg_name = &address; message.msg_namelen = sizeof(address);
        message.msg_iov = &io; message.msg_iovlen = 1;
        message.msg_control = control.data(); message.msg_controllen = control.size();
        const auto received = ::recvmsg(fd_, &message, MSG_DONTWAIT);
        if (received < 0) {
            return errno == EAGAIN || errno == EWOULDBLOCK ? passive::ReadStatus::NoData : passive::ReadStatus::Unavailable;
        }
        if (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC) || received == 0 ||
            static_cast<std::size_t>(received) > bytes.size()) return passive::ReadStatus::Invalid;
        const auto* cmsg = CMSG_FIRSTHDR(&message);
        if (!cmsg || cmsg->cmsg_level != SOL_PACKET || cmsg->cmsg_type != PACKET_AUXDATA ||
            cmsg->cmsg_len != CMSG_LEN(sizeof(tpacket_auxdata))) return passive::ReadStatus::Invalid;
        tpacket_auxdata aux{};
        std::memcpy(&aux, CMSG_DATA(cmsg), sizeof(aux));
        if (aux.tp_status & TP_STATUS_VLAN_VALID) {
            if (!(aux.tp_status & TP_STATUS_VLAN_TPID_VALID)) return passive::ReadStatus::Invalid;
            vlan_ = packet::VlanTag{aux.tp_vlan_tpid, aux.tp_vlan_tci};
        }
        auto protocol = ntohs(address.sll_protocol);
        std::size_t vlan_offset{};
        if (protocol == ETH_P_8021Q || protocol == ETH_P_8021AD) {
            if (vlan_ || received < 5) return passive::ReadStatus::Invalid;
            vlan_ = packet::VlanTag{protocol, static_cast<std::uint16_t>(static_cast<unsigned>(bytes[0]) * 256U + bytes[1])};
            protocol = static_cast<std::uint16_t>(static_cast<unsigned>(bytes[2]) * 256U + bytes[3]);
            vlan_offset = 4;
        }
        if (vlan_ && !packet::valid_vlan(*vlan_)) return passive::ReadStatus::Invalid;
        const auto size = received - static_cast<ssize_t>(vlan_offset);
        if (size <= 0 || size > 64) return passive::ReadStatus::Invalid;
        std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(vlan_offset), std::min(static_cast<std::size_t>(size), header.bytes.size()), header.bytes.begin());
        const bool arp = protocol == ETH_P_ARP;
        const bool ipv6 = protocol == ETH_P_IPV6;
        if ((arp ? size != 28 : ipv6 ? (!prefix_ || (size != 1 && size != 40 && size != 44 && size != 64)) : (size != 1 && size != 20 && size != 24)) || message.msg_namelen < offsetof(sockaddr_ll, sll_addr) ||
            address.sll_family != AF_PACKET || (!arp && !ipv6 && protocol != ETH_P_IP) ||
            address.sll_ifindex <= 0 || static_cast<unsigned>(address.sll_ifindex) != identity_.interface_index ||
            (address.sll_pkttype != PACKET_HOST && address.sll_pkttype != PACKET_OUTGOING &&
             address.sll_pkttype != PACKET_OTHERHOST && (!arp || address.sll_pkttype != PACKET_BROADCAST) &&
             (!ipv6 || size != 64 || address.sll_pkttype != PACKET_MULTICAST))) {
            return passive::ReadStatus::Invalid;
        }
        if (size == 1) {
            if (ipv6 ? (header.bytes[0] >> 4U) != 6U : header.bytes[0] != 0x45) return passive::ReadStatus::Invalid;
            unsupported_ = true;
            header.binding = identity_;
            header.size = 1;
            return passive::ReadStatus::Ready;
        }
        timespec now{};
        if (::clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec <= 0) { return passive::ReadStatus::Unavailable; }
        link_kind_ = address.sll_pkttype;
        if (ipv6) {
            const auto word = [&](std::size_t offset, std::size_t length) {
                std::uint32_t value{};
                for (std::size_t i = 0; i < length; ++i) value = (value << 8U) | bytes.at(vlan_offset + offset + i);
                return value;
            };
            if (size == 64) {
                if ((header.bytes[0] >> 4U) != 6U || word(6, 2) != 0x3aff || word(41, 1) != 0 || word(4, 2) < 24) return passive::ReadStatus::Invalid;
                const auto timestamp = static_cast<std::uint64_t>(now.tv_sec) * 1000U + static_cast<std::uint64_t>(now.tv_nsec) / 1000000U;
                ipv6_size_ = packet::format_lan_ndp(ipv6_, {timestamp, identity_.interface_index,
                    word(8, 4), word(12, 4), word(16, 4), word(20, 4), word(24, 4), word(28, 4), word(32, 4), word(36, 4),
                    word(48, 4), word(52, 4), word(56, 4), word(60, 4), word(40, 1), 40U + word(4, 2), link_kind_});
                if (vlan_) ipv6_size_ = packet::append_vlan(ipv6_, ipv6_size_, *vlan_);
                if (!ipv6_size_) return passive::ReadStatus::Invalid;
                header = {}; header.binding = identity_; return passive::ReadStatus::Ready;
            }
            const auto next_header = header.bytes[6];
            const bool ports = next_header == 6 || next_header == 17;
            if ((header.bytes[0] >> 4U) != 6U || (!ports && next_header != 58) || (ports ? size != 44 : size != 40))
                return passive::ReadStatus::Invalid;
            lan::IPv6Address src{}, dst{};
            for (std::size_t i = 0; i < 4; ++i) { src.at(i) = word(8 + i * 4, 4); dst.at(i) = word(24 + i * 4, 4); }
            const bool local_src = lan::ipv6_contains(*prefix_, src), local_dst = lan::ipv6_contains(*prefix_, dst);
            const auto scope = local_src && local_dst ? 0U : (local_src ? 1U : 2U);
            const auto timestamp = static_cast<std::uint64_t>(now.tv_sec) * 1000U + static_cast<std::uint64_t>(now.tv_nsec) / 1000000U;
            ipv6_size_ = packet::format_lan_ipv6(ipv6_, {timestamp, identity_.interface_index, src[0], src[1], src[2], src[3],
                dst[0], dst[1], dst[2], dst[3], next_header, ports ? word(40, 2) : 0U, ports ? word(42, 2) : 0U,
                40U + word(4, 2), link_kind_, scope});
            if (vlan_) ipv6_size_ = packet::append_vlan(ipv6_, ipv6_size_, *vlan_);
            if (!ipv6_size_) return passive::ReadStatus::Invalid;
            header = {}; header.binding = identity_;
            return passive::ReadStatus::Ready;
        }
        if (arp) {
            const auto word = [&](std::size_t offset, std::size_t length) {
                std::uint64_t value{};
                for (std::size_t i = 0; i < length; ++i) value = (value << 8U) | header.bytes.at(offset + i);
                return value;
            };
            if (word(0, 4) != 0x00010800 || word(4, 2) != 0x0604) return passive::ReadStatus::Invalid;
            const auto timestamp = static_cast<std::uint64_t>(now.tv_sec) * 1000U + static_cast<std::uint64_t>(now.tv_nsec) / 1000000U;
            arp_size_ = packet::format_lan_arp(arp_, {timestamp, identity_.interface_index, word(14, 4),
                word(24, 4), word(8, 6), word(18, 6), word(6, 2), link_kind_});
            if (vlan_) arp_size_ = packet::append_vlan(arp_, arp_size_, *vlan_);
            if (!arp_size_) return passive::ReadStatus::Invalid;
            // collect() will return Unsupported for the deliberately non-IP
            // header; the caller validates the distinct typed ARP observation.
            header = {}; header.binding = identity_;
            return passive::ReadStatus::Ready;
        }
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
    bool unsupported_{};
    packet::LanLine arp_{};
    std::size_t arp_size_{}, ipv6_size_{};
    packet::LanLine ipv6_{};
    std::optional<lan::IPv6Prefix> prefix_;
    std::optional<packet::VlanTag> vlan_;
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
bool publish(const passive::Event& event, unsigned link_kind, std::optional<packet::VlanTag> vlan) noexcept {
    packet::LanLine line{};
    auto length = packet::format_lan_packet(line, {event.observed_unix_ms,
        event.binding.interface_index, numeric(event.source), numeric(event.destination),
        static_cast<std::uint64_t>(event.protocol), event.source.port.value_or(0),
        event.destination.port.value_or(0), event.ip_packet_size, link_kind,
        static_cast<std::uint64_t>(event.scope)});
    if (vlan) length = packet::append_vlan(line, length, *vlan);
    return length != 0 && ::write(STDOUT_FILENO, line.data(), length) == static_cast<ssize_t>(length);
}
bool publish_turn(int fd, unsigned examined, unsigned accepted, unsigned unsupported) noexcept {
    tpacket_stats stats{};
    socklen_t size = sizeof(stats);
    if (::getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &stats, &size) != 0 || size != sizeof(stats)) return false;
    packet::LanLine line{};
    const auto length = packet::format_lan_accounting(line, {examined, accepted, unsupported,
        examined - accepted - unsupported, stats.tp_packets, stats.tp_drops});
    return length != 0 && ::write(STDOUT_FILENO, line.data(), length) == static_cast<ssize_t>(length);
}
} // namespace

int main(int argc, char** argv) {
    // No root execution; administrator may provision CAP_NET_RAW only on a
    // reviewed, root-owned, group-restricted installed executable.
    const bool coordinated = (argc == 8 || argc == 9) && std::string_view(argv[7]) == "--coordinated";
    if (argc != 7 && !coordinated) return 2;
    const bool addressless = std::string_view(argv[1]) == "--approved-lan-mirror-session";
    if ((!addressless && std::string_view(argv[1]) != "--approved-lan-session") ||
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
    const std::string_view ipv6_prefix = argc == 9 ? argv[8] : "";
    const auto approved_ipv6 = lan::parse_ipv6_prefix(ipv6_prefix);
    if ((argc == 9 && !approved_ipv6) || !lan::ipv6_observation_current(selected, addressless, ipv6_prefix)) { return 2; }
    const auto prefix = lan::address_text(selected.address & selected.mask) + "/" + std::to_string(lan::prefix_length(selected.mask));
    // Protocol zero prevents acquisition before the filter is attached/locked.
    const int fd = ::socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) { return 3; }
    std::uint64_t cookie{};
    socklen_t cookie_size = sizeof(cookie);
    if (::getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &cookie, &cookie_size) != 0 || cookie_size != sizeof(cookie) || cookie == 0 ||
        !packet::lock_segment_filter(fd, selected, true, true, ipv6_prefix)) { return 3; }
    const int auxdata = 1;
    if (::setsockopt(fd, SOL_PACKET, PACKET_AUXDATA, &auxdata, sizeof(auxdata)) != 0) return 3;
    const int buffer_size = 65536;
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer_size, sizeof(buffer_size)) != 0) { return 3; }
    // Socket-local membership, automatically withdrawn when the descriptor
    // closes. Do not change global interface flags or configure a mirror.
    packet_mreq membership{};
    membership.mr_ifindex = static_cast<int>(selected.index);
    membership.mr_type = PACKET_MR_PROMISC;
    if (::setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &membership, sizeof(membership)) != 0) { return 3; }
    // A coordinated group completes every membership setup before anyone
    // establishes a watched epoch. No capability or capture is needed for
    // the barrier; the packet socket still has protocol zero.
    if (!drop_capabilities()) return 3;
    if (coordinated) {
        char go{};
        pollfd ready{STDIN_FILENO, POLLIN, 0};
        if (::send(STDIN_FILENO, "R", 1, MSG_NOSIGNAL) != 1 ||
            ::poll(&ready, 1, 6000) != 1 || (ready.revents & POLLIN) == 0 ||
            ::recv(STDIN_FILENO, &go, 1, MSG_DONTWAIT) != 1 || go != 'G' ||
            ::close(STDIN_FILENO) != 0 || ::getppid() != parent) return 3;
    }
    // Membership itself can emit a link notification. Establish the watched
    // epoch after that deliberate change, then revalidate before acquisition.
    knetsentry::core::LinuxTopology topology;
    if (!lan::ipv6_observation_current(selected, addressless, ipv6_prefix) ||
        topology.check_changes() != knetsentry::core::TopologyState::Current) { return 3; }
    sockaddr_ll attachment{};
    attachment.sll_family = AF_PACKET;
    attachment.sll_protocol = htons(ETH_P_ALL);
    attachment.sll_ifindex = static_cast<int>(selected.index);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&attachment), sizeof(attachment)) != 0 ||
        topology.check_changes() != knetsentry::core::TopologyState::Current ||
        !packet::confine(fd, true)) { return 3; }
    const passive::Binding identity{1, static_cast<std::uint64_t>(parent), cookie, selected.index};
    const passive::Policy policy{identity, true, true, true, prefix};
    PacketSource source(fd, identity, approved_ipv6);
    // Bounded observation turns, not lossless capture or a traffic rate.
    for (;;) {
        if (::getppid() != parent || topology.check_changes() != knetsentry::core::TopologyState::Current) { ::_exit(4); }
        unsigned examined{}, accepted{}, unsupported{};
        for (; examined < 256; ++examined) {
            const auto result = passive::collect(source, policy, identity.generation);
            if (result.status == passive::Status::NoData) { break; }
            if (result.status == passive::Status::Unavailable || result.status == passive::Status::SourceMismatch) { ::_exit(4); }
            if (!source.ipv6_line().empty()) {
                const auto line = source.ipv6_line();
                if (!packet::parse_lan_observation(line, selected, ipv6_prefix)) continue;
                if (topology.check_changes() != knetsentry::core::TopologyState::Current ||
                    ::write(STDOUT_FILENO, line.data(), line.size()) != static_cast<ssize_t>(line.size())) ::_exit(4);
                ++accepted;
                continue;
            }
            if (!source.arp_line().empty()) {
                const auto line = source.arp_line();
                if (!packet::parse_lan_observation(line, selected)) continue;
                if (topology.check_changes() != knetsentry::core::TopologyState::Current ||
                    ::write(STDOUT_FILENO, line.data(), line.size()) != static_cast<ssize_t>(line.size())) ::_exit(4);
                ++accepted;
                continue;
            }
            if (!result.event) {
                if (source.unsupported() || result.status == passive::Status::Unsupported) ++unsupported;
                continue;
            }
            if (!passive::valid_event(*result.event, policy) || result.event->family != passive::Family::IPv4 ||
                topology.check_changes() != knetsentry::core::TopologyState::Current ||
                !publish(*result.event, source.link_kind(), source.vlan())) { ::_exit(4); }
            ++accepted;
        }
        if (topology.check_changes() != knetsentry::core::TopologyState::Current ||
            !publish_turn(fd, examined, accepted, unsupported) || ::poll(nullptr, 0, 100) != 0) { ::_exit(4); }
    }
}
