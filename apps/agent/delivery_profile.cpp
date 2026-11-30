// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "delivery_profile.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <fcntl.h>
#include <iostream>
#include <net/if.h>
#include <linux/magic.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <utility>

namespace knetsentry::agent {
namespace {
using Clock = std::chrono::steady_clock;
struct Fd final {
    int value{-1};
    ~Fd() { if (value >= 0) ::close(value); }
    Fd() = default;
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};
bool private_directory(int fd, struct stat& st) noexcept {
    struct statfs fs{};
    if (fd < 0 || ::fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() ||
        (st.st_mode & 07777U) != 0700U || ::fstatfs(fd, &fs) != 0) return false;
    switch (fs.f_type) {
    case EXT4_SUPER_MAGIC: case XFS_SUPER_MAGIC: case BTRFS_SUPER_MAGIC:
    case TMPFS_MAGIC: case OVERLAYFS_SUPER_MAGIC: return true;
    default: return false;
    }
}
bool open_directory(Fd& fd, std::string_view path) {
    if (path.size() > 1024 || !valid_journal_directory(path)) return false;
    fd.value = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd.value < 0) return false;
    path.remove_prefix(1);
    while (!path.empty()) {
        const auto slash = path.find('/');
        const std::string part(path.substr(0, slash));
        const int next = ::openat(fd.value, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) return false;
        ::close(fd.value);
        fd.value = next;
        if (slash == path.npos) break;
        path.remove_prefix(slash + 1);
    }
    struct stat st{};
    return private_directory(fd.value, st);
}
bool current_directory(int fd, const std::string& path) {
    Fd current;
    struct stat held{}, named{};
    return private_directory(fd, held) && open_directory(current, path) && private_directory(current.value, named) &&
        held.st_dev == named.st_dev && held.st_ino == named.st_ino;
}
std::vector<unsigned char> read_file(int dir, const char* name, std::size_t limit) {
    Fd fd;
    fd.value = ::openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    struct stat st{};
    if (fd.value < 0 || ::fstat(fd.value, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != ::geteuid() || (st.st_mode & 07777U) != 0600U || st.st_nlink != 1 ||
        st.st_size <= 0 || static_cast<std::uint64_t>(st.st_size) > limit) return {};
    std::vector<unsigned char> data(static_cast<std::size_t>(st.st_size));
    std::size_t used{};
    while (used < data.size()) {
        const auto n = ::read(fd.value, data.data() + used, data.size() - used);
        if (n <= 0) return {};
        used += static_cast<std::size_t>(n);
    }
    unsigned char extra{};
    struct stat named{};
    if (::read(fd.value, &extra, 1) != 0 || ::fstatat(dir, name, &named, AT_SYMLINK_NOFOLLOW) != 0 ||
        named.st_dev != st.st_dev || named.st_ino != st.st_ino || named.st_size != st.st_size ||
        named.st_mode != st.st_mode || named.st_uid != st.st_uid || named.st_nlink != 1 ||
        named.st_ctim.tv_sec != st.st_ctim.tv_sec || named.st_ctim.tv_nsec != st.st_ctim.tv_nsec) return {};
    return data;
}
std::uint32_t numeric(const std::string& value) noexcept {
    in_addr address{};
    return ::inet_pton(AF_INET, value.c_str(), &address) == 1 ? ntohl(address.s_addr) : 0U;
}
template<class Bytes>
bool decode_hex(std::string_view text, Bytes& id) noexcept {
    if (text.size() != id.size() * 2U) return false;
    constexpr std::string_view digits = "0123456789abcdef";
    for (std::size_t i = 0; i < id.size(); ++i) {
        const auto a = digits.find(text[i * 2]); const auto b = digits.find(text[i * 2 + 1]);
        if (a == digits.npos || b == digits.npos) return false;
        id[i] = static_cast<unsigned char>(a * 16U + b);
    }
    return std::ranges::any_of(id, [](auto byte) { return byte != 0; });
}
bool same_object(const struct stat& a, const struct stat& b) noexcept {
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
bool same_key(const struct stat& a, const struct stat& b) noexcept {
    return same_object(a, b) && a.st_mode == b.st_mode && a.st_uid == b.st_uid &&
        b.st_nlink == 1 && a.st_size == b.st_size && a.st_ctim.tv_sec == b.st_ctim.tv_sec &&
        a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}
} // namespace
struct DeliveryProfile::Impl final {
    Fd profile, state;
    std::string profile_path, state_path, labels, destination;
    std::vector<unsigned char> policy, certificate, root;
    core::live_lan::Binding local;
    tls::TcpEndpoint remote{};
    enrollment::EndpointId endpoint{};
    identity::Fingerprint pin{};
    identity::Key key;
    struct stat key_info{};
    core::NetworkAuthorization gate;
    std::unique_ptr<AuthorizedAgentTransport> transport;
    Clock::time_point next_attempt{};
    static constexpr std::uint64_t generation = 1;
    bool failure_reported{};

    tls::Credentials credentials() const noexcept {
        return {identity::Role::Agent, key.get(), certificate, root, pin, tls::Protocol::Telemetry};
    }
    bool current() {
        struct stat named{};
        if (!current_directory(profile.value, profile_path) || !current_directory(state.value, state_path) ||
            read_file(profile.value, "delivery.conf", 512) != policy ||
            ::fstatat(profile.value, "agent.key", &named, AT_SYMLINK_NOFOLLOW) != 0 || !same_key(key_info, named) ||
            read_file(profile.value, "agent.der", identity::max_certificate_bytes) != certificate ||
            read_file(profile.value, "root.der", identity::max_certificate_bytes) != root) return false;
        const auto candidates = core::live_lan::candidates();
        if (std::ranges::count(candidates, local) != 1 ||
            std::ranges::count_if(candidates, [this](const auto& b) { return b.address == local.address; }) != 1) return false;
        const std::string_view ids(labels);
        const core::NetworkProposal proposal{core::NetworkComponent::Agent, core::NetworkPurpose::AgentTransport,
            core::NetworkProtocol::Tcp, {ids.substr(0, 32), ids.substr(32), destination, local.index, remote.port}, {}};
        return gate.evaluate(proposal, generation).candidate_in_scope() && gate.check_changes() == core::AuthorizationState::Ready;
    }
    bool start(std::string_view path, std::string_view spool, std::string_view unit,
        std::string_view binding, std::string_view privacy, JournalMode mode) {
        profile_path = path; state_path = spool; labels = binding;
        if (!valid_delivery_binding(labels) || !open_directory(profile, profile_path) || !open_directory(state, state_path)) return false;
        struct stat a{}, b{};
        if (::fstat(profile.value, &a) != 0 || ::fstat(state.value, &b) != 0 || same_object(a, b)) return false;
        policy = read_file(profile.value, "delivery.conf", 512);
        if (policy.empty() || !std::ranges::all_of(policy, [](unsigned char c) { return c == '\n' || (c >= 32U && c <= 126U); })) return false;
        std::istringstream input(std::string(policy.begin(), policy.end()));
        std::string version, source, mask, port, peer, approved, approved_unit, approved_privacy, extra;
        if (!(input >> version >> local.interface >> source >> mask >> port >> peer >> approved >> approved_unit >> approved_privacy) ||
            (input >> extra) || (mode == JournalMode::Metadata ? version != "KSA1" :
                mode != JournalMode::Authentication || version != "KSA2" || !valid_auth_unit(unit)) || approved != labels || approved_unit != unit || approved_privacy != privacy ||
            !valid_journal_unit(unit) || !decode_hex(std::string_view(labels).substr(0, 32), endpoint) ||
            !decode_hex(std::string_view(labels).substr(32), pin)) return false;
        unsigned int parsed{};
        const auto result = std::from_chars(port.data(), port.data() + port.size(), parsed);
        if (result.ec != std::errc{} || result.ptr != port.data() + port.size() || parsed < 1024U || parsed > 65535U) return false;
        local.index = ::if_nametoindex(local.interface.c_str());
        local.address = numeric(source); local.mask = numeric(mask);
        remote = {numeric(peer), static_cast<std::uint16_t>(parsed)};
        const auto network = local.address & local.mask;
        if (!core::live_lan::valid(local) || remote.address == local.address || (remote.address & local.mask) != network ||
            remote.address == network || remote.address == (network | ~local.mask)) return false;
        destination = core::live_lan::address_text(remote.address);
        if (::fstatat(profile.value, "agent.key", &key_info, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(key_info.st_mode) || key_info.st_uid != ::geteuid() ||
            (key_info.st_mode & 07777U) != 0600U || key_info.st_nlink != 1) return false;
        auto loaded = identity::load_key(profile.value, identity::Role::Agent);
        if (loaded.error != identity::Error::None || !loaded.key) return false;
        key = std::move(loaded.key);
        certificate = read_file(profile.value, "agent.der", identity::max_certificate_bytes);
        root = read_file(profile.value, "root.der", identity::max_certificate_bytes);
        const std::string_view ids(labels);
        const std::array approvals{core::EndpointApproval{ids.substr(0, 32), ids.substr(32), destination, local.index, remote.port}};
        const std::array bindings{core::InterfaceBinding{local.index, local.interface}};
        return tls::Session::create(credentials()) &&
            gate.activate(core::ConfigurationEvidence::Validated, 1, generation, approvals, {}, bindings) == core::AuthorizationState::Ready && current();
    }
    bool step(JournalCollector& queue) {
        if (!queue.owns_state_directory(state.value) || !current()) return false;
        if (transport) {
            const auto result = transport->step(pin);
            if (result == DeliveryState::Pending) return true;
            transport.reset();
            next_attempt = Clock::now() + std::chrono::seconds(5);
            if (result == DeliveryState::Complete) {
                std::cout << "knetsentry-agent: authenticated durable acknowledgement; record dequeued\n" << std::flush;
                failure_reported = false;
            } else if (!failure_reported) {
                std::cout << "knetsentry-agent: delivery failed; acknowledgement not confirmed\n" << std::flush;
                failure_reported = true;
            }
            return queue.owns_state_directory(state.value) && current() && static_cast<bool>(std::cout);
        }
        if (queue.count() == 0 || Clock::now() < next_attempt) return true;
        transport = std::make_unique<AuthorizedAgentTransport>(gate, queue, endpoint, pin, local, remote, generation);
        if (!transport->start(credentials(), pin)) {
            transport.reset();
            next_attempt = Clock::now() + std::chrono::seconds(5);
            if (!failure_reported) {
                std::cout << "knetsentry-agent: delivery failed; acknowledgement not confirmed\n" << std::flush;
                failure_reported = true;
            }
        }
        return queue.owns_state_directory(state.value) && current() && static_cast<bool>(std::cout);
    }
};
DeliveryProfile::DeliveryProfile() = default;
DeliveryProfile::~DeliveryProfile() { stop(); }
bool DeliveryProfile::start(std::string_view path, std::string_view state, std::string_view unit,
    std::string_view binding, std::string_view privacy, JournalMode mode) noexcept {
    if (attempted_) return false;
    attempted_ = true;
    try {
        auto candidate = std::make_unique<Impl>();
        if (::geteuid() == 0 || !candidate->start(path, state, unit, binding, privacy, mode)) return false;
        impl_ = std::move(candidate);
        return true;
    } catch (...) { return false; }
}
bool DeliveryProfile::step(JournalCollector& queue) noexcept {
    try { if (impl_ && impl_->step(queue)) return true; } catch (...) {}
    stop();
    return false;
}
void DeliveryProfile::stop() noexcept {
    attempted_ = true;
    if (impl_) impl_->gate.disable();
    impl_.reset();
}
} // namespace knetsentry::agent
