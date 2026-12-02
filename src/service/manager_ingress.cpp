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
struct ManagerIngress::Impl final {
    Fd profile, registry, listener;
    std::string profile_path, registry_path, unit;
    std::vector<unsigned char> policy, certificate, root;
    core::live_lan::Binding binding;
    enrollment::EndpointId endpoint{};
    identity::Fingerprint pin{}, manager{};
    identity::Key key;
    struct stat key_info{};
    std::uint32_t peer{};
    std::uint16_t port{};
    AuditLog& audit;
    std::unique_ptr<AuditedSink> sink;
    std::unique_ptr<agent::IngestionPipeline> pipeline;
    std::unique_ptr<tls::Session> session;
    std::unique_ptr<tls::TcpCiphertext> transport;
    std::unique_ptr<agent::DeliveryReceiver> receiver;
    Clock::time_point next_accept{};
    explicit Impl(AuditLog& log) : audit(log) {}
    void reset_connection() noexcept { receiver.reset(); transport.reset(); session.reset(); }
    bool current() const {
        if (!audit.persistent() || !current_directory(profile.value, profile_path) ||
            !current_directory(registry.value, registry_path) || read_file(profile.value, "ingress.conf", 512) != policy) return false;
        struct stat current_key{};
        if (::fstatat(profile.value, "manager.key", &current_key, AT_SYMLINK_NOFOLLOW) != 0 ||
            current_key.st_dev != key_info.st_dev || current_key.st_ino != key_info.st_ino ||
            current_key.st_mode != key_info.st_mode || current_key.st_uid != key_info.st_uid ||
            current_key.st_nlink != 1 || current_key.st_size != key_info.st_size ||
            current_key.st_ctim.tv_sec != key_info.st_ctim.tv_sec || current_key.st_ctim.tv_nsec != key_info.st_ctim.tv_nsec ||
            read_file(profile.value, "manager.der", identity::max_certificate_bytes) != certificate ||
            read_file(profile.value, "root.der", identity::max_certificate_bytes) != root) return false;
        const auto lookup = enrollment::lookup(registry.value, endpoint);
        if (lookup.status != enrollment::Status::Ok || lookup.pin != pin) return false;
        const auto bindings = core::live_lan::candidates();
        return std::ranges::count(bindings, binding) == 1 &&
            std::ranges::count_if(bindings, [this](const auto& b) { return b.address == binding.address; }) == 1;
    }
    tls::Credentials credentials() const noexcept {
        return {identity::Role::Manager, key.get(), certificate, root, pin, tls::Protocol::Telemetry};
    }
    template<class Store>
    bool start(std::string_view path, std::string_view registry_dir, Store& store) {
        profile_path = path; registry_path = registry_dir;
        if (!audit.persistent() || !open_directory(profile, profile_path) || !open_directory(registry, registry_path)) return false;
        struct stat a{}, b{};
        if (::fstat(profile.value, &a) != 0 || ::fstat(registry.value, &b) != 0 ||
            (a.st_dev == b.st_dev && a.st_ino == b.st_ino)) return false;
        policy = read_file(profile.value, "ingress.conf", 512);
        if (policy.empty() || !std::ranges::all_of(policy, [](unsigned char c) { return c == '\n' || (c >= 32U && c <= 126U); })) return false;
        std::istringstream input(std::string(policy.begin(), policy.end()));
        std::string version, local, mask, peer_text, port_text, id, extra;
        if (!(input >> version >> binding.interface >> local >> mask >> port_text >> peer_text >> id >> unit) ||
            (input >> extra) || (version != "KSI1" && version != "KSI2") || !agent::valid_journal_unit(unit) || !endpoint_id(id, endpoint)) return false;
        const auto mode = version == "KSI2" ? agent::JournalMode::Authentication : agent::JournalMode::Metadata;
        if (mode == agent::JournalMode::Authentication && !agent::valid_auth_unit(unit)) return false;
        unsigned int parsed{};
        const auto result = std::from_chars(port_text.data(), port_text.data() + port_text.size(), parsed);
        if (result.ec != std::errc{} || result.ptr != port_text.data() + port_text.size() || parsed < 1024U || parsed > 65535U) return false;
        port = static_cast<std::uint16_t>(parsed);
        binding.index = ::if_nametoindex(binding.interface.c_str());
        binding.address = numeric(local); binding.mask = numeric(mask); peer = numeric(peer_text);
        const auto network = binding.address & binding.mask;
        if (!core::live_lan::valid(binding) || peer == binding.address || (peer & binding.mask) != network ||
            peer == network || peer == (network | ~binding.mask)) return false;
        const auto lookup = enrollment::lookup(registry.value, endpoint);
        if (lookup.status != enrollment::Status::Ok || !lookup.pin) return false;
        pin = *lookup.pin;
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
        if (!tls::Session::create(credentials()) || !current()) return false;
        sink = std::make_unique<AuditedSink>(store, endpoint, manager, unit, mode, audit);
        pipeline = std::make_unique<agent::IngestionPipeline>(endpoint, manager, mode, unit, *sink);
        if (!audit.record(AuditEvent::IngressAuthorized) || !current()) return false;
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
            ::listen(listener.value, 1) == 0 && current();
    }
    bool step() {
        if (!current()) return false;
        if (!transport) {
            if (Clock::now() < next_accept) return true;
            next_accept = Clock::now() + std::chrono::seconds(1);
            sockaddr_in address{}; socklen_t length = sizeof(address);
            Fd accepted;
            accepted.value = ::accept4(listener.value, reinterpret_cast<sockaddr*>(&address), &length, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (accepted.value < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
            if (length != sizeof(address) || address.sin_family != AF_INET || ntohl(address.sin_addr.s_addr) != peer ||
                !bound_device(accepted.value, binding.interface)) return true;
            if (!current()) return false;
            session = tls::Session::create(credentials());
            if (!session) return false;
            // Transfer only after allocation; the connected driver owns the descriptor.
            transport = std::make_unique<tls::TcpCiphertext>(accepted.value, *session,
                tls::TcpEndpoint{binding.address, port}, tls::TcpEndpoint{peer, ntohs(address.sin_port)}, true);
            accepted.value = -1;
            if (!transport->active()) reset_connection();
            return true;
        }
        if (!transport->step(true)) { reset_connection(); return audit.ok(); }
        if (!current()) return false;
        if (session->state() == tls::State::Trusted) {
            if (!receiver) receiver = std::make_unique<agent::DeliveryReceiver>(*session, registry.value, *pipeline);
            const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
            if (now < 0) return false;
            // Complete receivers remain alive while the driver drains ACK ciphertext;
            // current authority is checked on every subsequent turn until EOF/deadline.
            if (receiver->step(true, static_cast<std::uint64_t>(now)) == agent::DeliveryState::Failed) reset_connection();
        }
        return audit.ok();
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
    return impl_ && impl_->sink ? impl_->sink->age() : std::nullopt;
}
void ManagerIngress::stop() noexcept { attempted_ = true; impl_.reset(); }
} // namespace knetsentry::service
