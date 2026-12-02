// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/service/manager_ingress.hpp>
#include <knetsentry/storage/sqlite_receipt_sink.hpp>
#include <knetsentry/storage/split_receipt_sink.hpp>
#include <type_traits>
#include <variant>
#include <knetsentry/core/live_lan.hpp>
#include <knetsentry/core/tcp_ciphertext.hpp>
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <fcntl.h>
#include <net/if.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace knetsentry::service {
namespace {
using Clock = std::chrono::steady_clock;
struct Fd final {
    int value{-1};
    ~Fd() { if (value >= 0) ::close(value); }
    Fd() = default;
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};
bool private_directory(const struct stat& st) noexcept {
    return S_ISDIR(st.st_mode) && st.st_uid == ::geteuid() && (st.st_mode & 07777U) == 0700U;
}
bool current_directory(int fd, const std::string& path) noexcept {
    struct stat held{}, named{};
    return fd >= 0 && ::fstat(fd, &held) == 0 && ::lstat(path.c_str(), &named) == 0 &&
        private_directory(held) && private_directory(named) && held.st_dev == named.st_dev && held.st_ino == named.st_ino;
}
bool open_directory(Fd& fd, const std::string& path) noexcept {
    if (path.size() < 2 || path.size() > 1024 || path.front() != '/' || path.back() == '/' ||
        path.find("/../") != std::string::npos || path.ends_with("/..") ||
        path.find("/./") != std::string::npos || path.ends_with("/.") || path.find("//") != std::string::npos) return false;
    fd.value = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return current_directory(fd.value, path);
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
        named.st_mode != st.st_mode || named.st_uid != st.st_uid || named.st_nlink != 1) return {};
    return data;
}
std::uint32_t numeric(const std::string& value) noexcept {
    in_addr address{};
    return ::inet_pton(AF_INET, value.c_str(), &address) == 1 ? ntohl(address.s_addr) : 0U;
}
bool endpoint_id(std::string_view text, enrollment::EndpointId& id) noexcept {
    if (text.size() != id.size() * 2U) return false;
    constexpr std::string_view digits = "0123456789abcdef";
    for (std::size_t i = 0; i < id.size(); ++i) {
        const auto a = digits.find(text[i * 2]); const auto b = digits.find(text[i * 2 + 1]);
        if (a == digits.npos || b == digits.npos) return false;
        id[i] = static_cast<unsigned char>(a * 16U + b);
    }
    return std::ranges::any_of(id, [](auto byte) { return byte != 0; });
}
bool bound_device(int fd, const std::string& expected) noexcept {
    std::array<char, IFNAMSIZ> device{};
    socklen_t size = sizeof(device);
    return expected.size() < device.size() &&
        ::getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, device.data(), &size) == 0 &&
        size == expected.size() + 1U && device[expected.size()] == '\0' &&
        std::string_view(device.data(), expected.size()) == expected;
}
class AuditedSink final : public agent::ReceiptSink {
public:
    template<class Store>
    AuditedSink(Store& store, enrollment::EndpointId id,
        identity::Fingerprint manager, std::string_view unit, agent::JournalMode mode, AuditLog& audit)
        : sink_(std::in_place_type<std::conditional_t<std::is_same_v<Store, storage::SqliteEventStore>,
            storage::SqliteReceiptSink, storage::SplitReceiptSink>>, store, id, manager, mode, unit), audit_(audit) {
        if constexpr (std::is_same_v<Store, storage::SplitStoreOwner>) {
            volume_ = dynamic_cast<storage::VolumeEventStore*>(&store);
        }
    }
    bool commit(const enrollment::EndpointId& endpoint, std::string_view binding, std::string_view row) noexcept override try {
        if (!audit_.persistent() || !audit_.record(AuditEvent::IngressReceiptAuthorized)) return false;
        const auto before = volume_ ? std::optional{volume_->active()} : std::nullopt;
        const bool accepted = std::visit([&](auto& sink) { return sink.commit(endpoint, binding, row); }, sink_);
        if (before && volume_->active() != *before && !audit_.record(AuditEvent::StorageRotated)) return false;
        if (!accepted || !audit_.record(AuditEvent::IngressReceiptCommitted)) return false;
        last_ = Clock::now();
        return true;
    } catch (...) { return false; }
    std::optional<std::uint64_t> age() const noexcept {
        if (!last_) return std::nullopt;
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - *last_).count());
    }
private:
    std::optional<Clock::time_point> last_;
    std::variant<storage::SqliteReceiptSink, storage::SplitReceiptSink> sink_;
    AuditLog& audit_;
    storage::VolumeEventStore* volume_{};
};
} // namespace
std::optional<IngressPolicy> parse_ingress_policy(std::string_view text) {
    if (text.empty() || text.size() > 2048 || !std::ranges::all_of(text, [](unsigned char c) {
        return c == '\n' || (c >= 32U && c <= 126U);
    })) return std::nullopt;
    std::istringstream input{std::string(text)};
    IngressPolicy result;
    std::string version, local, mask, port_text, extra;
    if (!(input >> version >> result.binding.interface >> local >> mask >> port_text) ||
        (version != "KSI1" && version != "KSI2" && version != "KSI3")) return std::nullopt;
    const bool multi = version == "KSI3";
    if (!multi && text.size() > 512) return std::nullopt;
    unsigned int parsed{};
    const auto port_result = std::from_chars(port_text.data(), port_text.data() + port_text.size(), parsed);
    if (port_result.ec != std::errc{} || port_result.ptr != port_text.data() + port_text.size() ||
        parsed < 1024U || parsed > 65535U) return std::nullopt;
    result.port = static_cast<std::uint16_t>(parsed);
    result.binding.address = numeric(local); result.binding.mask = numeric(mask);
    // Validate the shape without consulting host interfaces in the pure parser.
    result.binding.index = 1;
    if (!core::live_lan::valid(result.binding)) return std::nullopt;
    result.binding.index = 0;
    std::size_t count = 1;
    if (multi) {
        std::string count_text;
        if (!(input >> count_text) || count_text.size() != 1 || count_text.front() < '2' || count_text.front() > '9') return std::nullopt;
        count = static_cast<std::size_t>(count_text.front() - '0');
        if (count > ingress_peer_limit) return std::nullopt;
    }
    const auto network = result.binding.address & result.binding.mask;
    for (std::size_t n = 0; n < count; ++n) {
        IngressPeerPolicy p;
        std::string peer_text, id, mode_text;
        if (!(input >> peer_text >> id) || (multi && !(input >> mode_text)) || !(input >> p.unit)) return std::nullopt;
        if (!multi) mode_text = version == "KSI2" ? "authentication" : "metadata";
        if (mode_text != "authentication" && mode_text != "metadata") return std::nullopt;
        p.mode = mode_text == "authentication" ? agent::JournalMode::Authentication : agent::JournalMode::Metadata;
        if (!agent::valid_journal_unit(p.unit) || (p.mode == agent::JournalMode::Authentication && !agent::valid_auth_unit(p.unit)) ||
            !endpoint_id(id, p.endpoint)) return std::nullopt;
        const auto peer = numeric(peer_text);
        if (peer == result.binding.address || (peer & result.binding.mask) != network ||
            peer == network || peer == (network | ~result.binding.mask)) return std::nullopt;
        p.address = peer;
        if (std::ranges::any_of(result.peers, [&](const auto& old) { return old.address == p.address || old.endpoint == p.endpoint; })) return std::nullopt;
        result.peers.push_back(std::move(p));
    }
    if (input >> extra) return std::nullopt;
    return result;
}
struct ManagerIngress::Impl final {
    static constexpr std::size_t profile_cap = 2048;
    struct Peer final {
        IngressPeerPolicy policy;
        identity::Fingerprint pin{};
        std::unique_ptr<AuditedSink> sink;
        std::unique_ptr<agent::IngestionPipeline> pipeline;
        std::unique_ptr<tls::Session> session;
        std::unique_ptr<tls::TcpCiphertext> transport;
        std::unique_ptr<agent::DeliveryReceiver> receiver;
        void reset_connection() noexcept { receiver.reset(); transport.reset(); session.reset(); }
    };
    Fd profile, registry, listener;
    std::string profile_path, registry_path;
    std::vector<unsigned char> policy, certificate, root;
    core::live_lan::Binding binding;
    identity::Fingerprint manager{};
    identity::Key key;
    struct stat key_info{};
    std::uint16_t port{};
    AuditLog& audit;
    std::vector<Peer> peers;
    Clock::time_point next_accept{};
    std::size_t first_peer{};
    explicit Impl(AuditLog& log) : audit(log) {}
    bool current() const {
        if (!audit.persistent() || !current_directory(profile.value, profile_path) ||
            !current_directory(registry.value, registry_path) || read_file(profile.value, "ingress.conf", profile_cap) != policy) return false;
        struct stat current_key{};
        if (::fstatat(profile.value, "manager.key", &current_key, AT_SYMLINK_NOFOLLOW) != 0 ||
            current_key.st_dev != key_info.st_dev || current_key.st_ino != key_info.st_ino ||
            current_key.st_mode != key_info.st_mode || current_key.st_uid != key_info.st_uid ||
            current_key.st_nlink != 1 || current_key.st_size != key_info.st_size ||
            current_key.st_ctim.tv_sec != key_info.st_ctim.tv_sec || current_key.st_ctim.tv_nsec != key_info.st_ctim.tv_nsec ||
            read_file(profile.value, "manager.der", identity::max_certificate_bytes) != certificate ||
            read_file(profile.value, "root.der", identity::max_certificate_bytes) != root) return false;
        for (const auto& p : peers) {
            const auto lookup = enrollment::lookup(registry.value, p.policy.endpoint);
            if (lookup.status != enrollment::Status::Ok || lookup.pin != p.pin) return false;
        }
        const auto bindings = core::live_lan::candidates();
        return std::ranges::count(bindings, binding) == 1 &&
            std::ranges::count_if(bindings, [this](const auto& b) { return b.address == binding.address; }) == 1;
    }
    tls::Credentials credentials(const Peer& p) const noexcept {
        return {identity::Role::Manager, key.get(), certificate, root, p.pin, tls::Protocol::Telemetry};
    }
    template<class Store>
    bool start(std::string_view path, std::string_view registry_dir, Store& store) {
        profile_path = path; registry_path = registry_dir;
        if (!audit.persistent() || !open_directory(profile, profile_path) || !open_directory(registry, registry_path)) return false;
        struct stat a{}, b{};
        if (::fstat(profile.value, &a) != 0 || ::fstat(registry.value, &b) != 0 ||
            (a.st_dev == b.st_dev && a.st_ino == b.st_ino)) return false;
        policy = read_file(profile.value, "ingress.conf", profile_cap);
        const auto parsed = parse_ingress_policy(std::string(policy.begin(), policy.end()));
        if (!parsed) return false;
        binding = parsed->binding; port = parsed->port;
        binding.index = ::if_nametoindex(binding.interface.c_str());
        if (!core::live_lan::valid(binding)) return false;
        if (::fstatat(profile.value, "manager.key", &key_info, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(key_info.st_mode) || key_info.st_uid != ::geteuid() ||
            (key_info.st_mode & 07777U) != 0600U || key_info.st_nlink != 1) return false;
        auto loaded = identity::load_key(profile.value, identity::Role::Manager);
        if (loaded.error != identity::Error::None || !loaded.key) return false;
        key = std::move(loaded.key);
        const auto fingerprint = identity::fingerprint(key.get());
        if (!fingerprint) return false;
        manager = *fingerprint;
        certificate = read_file(profile.value, "manager.der", identity::max_certificate_bytes);
        root = read_file(profile.value, "root.der", identity::max_certificate_bytes);
        for (const auto& configured : parsed->peers) {
            const auto lookup = enrollment::lookup(registry.value, configured.endpoint);
            if (lookup.status != enrollment::Status::Ok || !lookup.pin) return false;
            const auto approved_pin = *lookup.pin;
            if (std::ranges::any_of(peers, [&](const auto& p) { return p.pin == approved_pin; })) return false;
            Peer p;
            p.policy = configured; p.pin = approved_pin;
            if (!tls::Session::create(credentials(p))) return false;
            p.sink = std::make_unique<AuditedSink>(store, configured.endpoint, manager, configured.unit, configured.mode, audit);
            p.pipeline = std::make_unique<agent::IngestionPipeline>(configured.endpoint, manager, configured.mode, configured.unit, *p.sink);
            peers.push_back(std::move(p));
        }
        if (!current() || !audit.record(AuditEvent::IngressAuthorized) || !current()) return false;
        listener.value = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
        sockaddr_in address{}; address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(binding.address); address.sin_port = htons(port);
        const int requested = 16 * 1024;
        return listener.value >= 0 &&
            ::setsockopt(listener.value, SOL_SOCKET, SO_RCVBUF, &requested, sizeof(requested)) == 0 &&
            ::setsockopt(listener.value, SOL_SOCKET, SO_SNDBUF, &requested, sizeof(requested)) == 0 &&
            ::setsockopt(listener.value, SOL_SOCKET, SO_BINDTODEVICE,
            binding.interface.c_str(), static_cast<socklen_t>(binding.interface.size() + 1U)) == 0 &&
            bound_device(listener.value, binding.interface) && current() &&
            ::bind(listener.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
            ::listen(listener.value, static_cast<int>(peers.size())) == 0 && current();
    }
    bool accept_one() {
        if (Clock::now() < next_accept || std::ranges::all_of(peers, [](const auto& p) { return p.transport != nullptr; })) return true;
        next_accept = Clock::now() + std::chrono::seconds(1);
        sockaddr_in address{}; socklen_t length = sizeof(address);
        Fd accepted;
        accepted.value = ::accept4(listener.value, reinterpret_cast<sockaddr*>(&address), &length, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (accepted.value < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
        if (length != sizeof(address) || address.sin_family != AF_INET || !bound_device(accepted.value, binding.interface)) return true;
        const auto it = std::ranges::find_if(peers, [&](const auto& p) { return p.policy.address == ntohl(address.sin_addr.s_addr); });
        if (it == peers.end() || it->transport) return true;
        if (!current()) return false;
        auto& p = *it;
        p.session = tls::Session::create(credentials(p));
        if (!p.session) return false;
        // Transfer only after allocation; the connected driver owns the descriptor.
        p.transport = std::make_unique<tls::TcpCiphertext>(accepted.value, *p.session,
            tls::TcpEndpoint{binding.address, port}, tls::TcpEndpoint{p.policy.address, ntohs(address.sin_port)}, true);
        accepted.value = -1;
        if (!p.transport->active()) p.reset_connection();
        return true;
    }
    bool step() {
        if (!current() || !accept_one() || peers.empty()) return false;
        // One nonblocking turn per peer, rotated first position; storage is
        // still serialized, with independent bounded TLS/session state.
        for (std::size_t n = 0; n < peers.size(); ++n) {
            auto& p = peers[(first_peer + n) % peers.size()];
            if (!p.transport) continue;
            if (!current()) return false;
            if (!p.transport->step(true)) { p.reset_connection(); if (!audit.ok()) return false; continue; }
            if (!current()) return false;
            if (!p.session || !p.pipeline) return false;
            if (p.session->state() == tls::State::Trusted) {
                if (!p.receiver) p.receiver = std::make_unique<agent::DeliveryReceiver>(*p.session, registry.value, *p.pipeline);
                const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
                if (now < 0) return false;
                if (p.receiver->step(true, static_cast<std::uint64_t>(now)) == agent::DeliveryState::Failed) p.reset_connection();
            }
            if (!audit.ok()) return false;
        }
        first_peer = (first_peer + 1) % peers.size();
        return audit.ok();
    }
    std::optional<std::uint64_t> receipt_age() const noexcept {
        std::optional<std::uint64_t> youngest;
        for (const auto& p : peers) {
            if (!p.sink) continue;
            const auto age = p.sink->age();
            if (age && (!youngest || *age < *youngest)) youngest = age;
        }
        return youngest;
    }
};
ManagerIngress::ManagerIngress() = default;
ManagerIngress::~ManagerIngress() = default;
bool ManagerIngress::start(std::string_view profile, std::string_view registry, storage::SqliteEventStore& store, AuditLog& audit) noexcept {
    if (attempted_) return false;
    attempted_ = true;
    if (::geteuid() == 0) return false;
    try {
        impl_ = std::make_unique<Impl>(audit);
        if (impl_->start(profile, registry, store)) return true;
    } catch (...) {}
    stop(); return false;
}
bool ManagerIngress::start(std::string_view profile, std::string_view registry, storage::SplitStoreOwner& store, AuditLog& audit) noexcept {
    if (attempted_) return false;
    attempted_ = true;
    if (::geteuid() == 0) return false;
    try {
        impl_ = std::make_unique<Impl>(audit);
        if (impl_->start(profile, registry, store)) return true;
    } catch (...) {}
    stop(); return false;
}
bool ManagerIngress::step() noexcept {
    try { if (impl_ && impl_->step()) return true; } catch (...) {}
    stop(); return false;
}
std::optional<std::uint64_t> ManagerIngress::receipt_age_ms() const noexcept {
    return impl_ ? impl_->receipt_age() : std::nullopt;
}
void ManagerIngress::stop() noexcept { attempted_ = true; impl_.reset(); }
} // namespace knetsentry::service
