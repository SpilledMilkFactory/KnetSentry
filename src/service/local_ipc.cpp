// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/service/local_ipc.hpp"
#include "knetsentry/service/agent_roster.hpp"
#include "knetsentry/service/ipc_response_limits.hpp"
#include <knetsentry/service/manager_ingress.hpp>
#include <knetsentry/service/manager_network.hpp>
#include <knetsentry/service/manager_device.hpp>

#include <array>
#include <cerrno>
#include <chrono>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/signalfd.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace knetsentry::service {
namespace {
constexpr std::uint32_t max_frame_size = 64;
constexpr int client_deadline_ms = 250;
constexpr int index_interval_ms = 1000;
constexpr auto detection_interval = std::chrono::seconds(5);
constexpr std::string_view prefix = "KSIPC/1 STATUS ";
constexpr std::string_view health_prefix = "KSIPC/1 HEALTH ";
constexpr std::string_view agents_prefix = "KSIPC/1 AGENTS ";

[[nodiscard]] bool valid_directory(std::string_view path) noexcept {
    if (path.size() < 2 || path.size() > 1024 ||
        path.front() != '/' || path.back() == '/' ||
        path.find('\0') != std::string_view::npos) { return false; }
    auto begin = std::size_t{1};
    while (begin < path.size()) {
        const auto end = path.find('/', begin);
        const auto part = path.substr(begin, end == std::string_view::npos ? end : end - begin);
        if (part.empty() || part == "." || part == "..") { return false; }
        for (const auto c : part) {
            if (static_cast<unsigned char>(c) < 0x21U ||
                static_cast<unsigned char>(c) > 0x7eU) { return false; }
        }
        if (end == std::string_view::npos) { break; }
        begin = end + 1;
    }
    return true;
}

// Pin each component without following symlinks; only the final directory
// must be private. This is a sampled check, not atomic with backend writes.
[[nodiscard]] int detection_directory(std::string_view path) noexcept {
    if (!valid_directory(path)) { return -1; }
    int fd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) { return -1; }
    path.remove_prefix(1);
    while (!path.empty()) {
        const auto slash = path.find('/');
        const auto part = path.substr(0, slash);
        if (part.size() > 255) { ::close(fd); return -1; }
        std::array<char, 256> name{};
        std::memcpy(name.data(), part.data(), part.size());
        const int next = ::openat(fd, name.data(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        ::close(fd);
        if (next < 0) { return -1; }
        fd = next;
        if (slash == path.npos) { break; }
        path.remove_prefix(slash + 1);
    }
    struct stat info{};
    if (::fstat(fd, &info) != 0 || !S_ISDIR(info.st_mode) || info.st_uid != ::geteuid() ||
        (info.st_mode & 07777U) != 0700U) { ::close(fd); return -1; }
    return fd;
}

[[nodiscard]] bool read_exact(int fd, char* out, std::size_t size) noexcept {
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::milliseconds(client_deadline_ms);
    std::size_t used = 0;
    while (used < size) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - Clock::now()).count();
        if (left <= 0) { return false; }
        struct pollfd pfd { fd, POLLIN, 0 };
        const auto n = ::poll(&pfd, 1, static_cast<int>(left));
        if (n <= 0 || (pfd.revents & (POLLERR | POLLNVAL)) != 0) { return false; }
        const auto r = ::recv(fd, out + used, size - used, MSG_DONTWAIT);
        if (r == 0) { return false; }
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue; }
            return false;
        }
        used += static_cast<std::size_t>(r);
    }
    return true;
}

[[nodiscard]] bool write_exact(int fd, const char* data, std::size_t size) noexcept {
    using Clock = std::chrono::steady_clock;
    const auto deadline = Clock::now() + std::chrono::milliseconds(client_deadline_ms);
    std::size_t used = 0;
    while (used < size) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - Clock::now()).count();
        if (left <= 0) { return false; }
        struct pollfd pfd { fd, POLLOUT, 0 };
        if (::poll(&pfd, 1, static_cast<int>(left)) <= 0 ||
            (pfd.revents & (POLLERR | POLLNVAL)) != 0) { return false; }
        const auto n = ::send(fd, data + used, size - used, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue; }
            return false;
        }
        if (n == 0) { return false; }
        used += static_cast<std::size_t>(n);
    }
    return true;
}

[[nodiscard]] bool send_frame(int fd, std::string_view payload, std::size_t limit) noexcept {
    if (payload.empty() || payload.size() > limit || limit > max_ipc_response_size) { return false; }
    const auto len = static_cast<std::uint32_t>(payload.size());
    const std::array<char, 4> header{
        static_cast<char>((len >> 24U) & 0xffU),
        static_cast<char>((len >> 16U) & 0xffU),
        static_cast<char>((len >> 8U) & 0xffU),
        static_cast<char>(len & 0xffU)};
    return write_exact(fd, header.data(), header.size()) &&
           write_exact(fd, payload.data(), payload.size());
}

[[nodiscard]] bool hex_id(std::string_view id) noexcept {
    if (id.size() != 16) { return false; }
    for (const char c : id) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { return false; }
    }
    return true;
}
} // namespace

bool authorize_local_peer(uid_t peer_uid, gid_t peer_gid,
    uid_t service_uid, gid_t service_gid, IpcAction action) noexcept {
    return peer_uid == service_uid && peer_gid == service_gid &&
        (action == IpcAction::Status || action == IpcAction::Health || action == IpcAction::Agents || action == IpcAction::Events || action == IpcAction::Alerts || action == IpcAction::AlertAcknowledge || action == IpcAction::Storage || action == IpcAction::NetworkAccounting);
}

LocalIpcServer::~LocalIpcServer() noexcept { close_all(); }

void LocalIpcServer::close_all() noexcept {
    for (auto& fd : detection_fds_) { if (fd >= 0) { ::close(fd); fd = -1; } }
    if (enrollment_fd_ >= 0) { static_cast<void>(::close(enrollment_fd_)); enrollment_fd_ = -1; }
    if (signal_fd_ >= 0) { static_cast<void>(::close(signal_fd_)); signal_fd_ = -1; }
    if (listen_fd_ >= 0) { static_cast<void>(::close(listen_fd_)); listen_fd_ = -1; }
    // Never unlink a different filesystem object (e.g. one replaced by a peer).
    // An unexpected surviving socket is intentionally left for an operator.
    if (!socket_path_.empty() && directory_fd_ >= 0) {
        struct stat path_info{};
        if (::fstatat(directory_fd_, "manager.sock", &path_info, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISSOCK(path_info.st_mode) && path_info.st_dev == socket_device_ &&
            path_info.st_ino == socket_inode_) {
            static_cast<void>(::unlinkat(directory_fd_, "manager.sock", 0));
        }
    }
    socket_path_.clear();
    if (directory_fd_ >= 0) { static_cast<void>(::close(directory_fd_)); directory_fd_ = -1; }
}

bool LocalIpcServer::open(std::string_view directory, const sigset_t& blocked_signals) noexcept {
    if (listen_fd_ >= 0 || signal_fd_ >= 0 || directory_fd_ >= 0 || !valid_directory(directory)) {
        return false;
    }
    // Explicit opt-in path, with an existing private directory (0700).
    // Never create or delete a directory, and never remove an existing socket.
    const std::string full = std::string(directory) + "/manager.sock";
    if (full.size() >= sizeof(sockaddr_un::sun_path)) { return false; }
    const std::string name(directory);
    const int dir_fd = ::open(name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) { return false; }
    directory_fd_ = dir_fd;
    struct stat st{};
    if (::fstat(directory_fd_, &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != ::geteuid() || (st.st_mode & 0777U) != 0700U) {
        close_all();
        return false;
    }
    // A preexisting entry is an error, including an orphan from a crash.
    struct stat existing{};
    if (::fstatat(directory_fd_, "manager.sock", &existing, AT_SYMLINK_NOFOLLOW) == 0 ||
        errno != ENOENT) {
        close_all();
        return false;
    }
    // Signal readiness is mandatory before publishing manager_ready. If this
    // kernel object cannot be obtained, startup fails before binding.
    signal_fd_ = ::signalfd(-1, &blocked_signals, SFD_CLOEXEC | SFD_NONBLOCK);
    if (signal_fd_ < 0) { close_all(); return false; }
    const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listener < 0) { close_all(); return false; }
    listen_fd_ = listener;
    struct sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, full.c_str(), full.size() + 1);
    // Parent directory denies everyone except the service user. umask adds
    // defense-in-depth against group/world-readable socket creation.
    const mode_t old_umask = ::umask(0177);
    const int bound = ::bind(listen_fd_, reinterpret_cast<const sockaddr*>(&address),
        static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + full.size() + 1));
    ::umask(old_umask);
    if (bound != 0) { close_all(); return false; }
    socket_path_ = full;
    struct stat created{};
    if (::fstatat(directory_fd_, "manager.sock", &created, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISSOCK(created.st_mode)) { close_all(); return false; }
    socket_device_ = created.st_dev;
    socket_inode_ = created.st_ino;
    if ((created.st_mode & 0777U) != 0600U ||
        ::listen(listen_fd_, 8) != 0) { close_all(); return false; }
    return true;
}

bool LocalIpcServer::set_enrollment_directory(std::string_view directory) noexcept {
    if (enrollment_fd_ >= 0 || !valid_directory(directory)) { return false; }
    const std::string name(directory);
    const int fd = ::open(name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { return false; }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() ||
        (st.st_mode & 07777U) != 0700U) { static_cast<void>(::close(fd)); return false; }
    enrollment_fd_ = fd;
    return true;
}

bool LocalIpcServer::prepare_event_session() noexcept {
    std::array<unsigned char, 16> bytes{};
    if (::getrandom(bytes.data(), bytes.size(), GRND_NONBLOCK) != static_cast<ssize_t>(bytes.size())) { return false; }
    constexpr std::string_view digits = "0123456789abcdef";
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        event_session_[2 * i] = digits[bytes[i] >> 4U];
        event_session_[2 * i + 1] = digits[bytes[i] & 15U];
    }
    return true;
}

bool LocalIpcServer::set_event_store(const storage::EventStore& store) noexcept {
    if (listen_fd_ >= 0 || event_store_ || split_events_ || split_index_ || !prepare_event_session()) return false;
    event_store_ = &store;
    return true;
}

bool LocalIpcServer::set_split_event_store(const storage::SplitStoreOwner& store) noexcept {
    if (listen_fd_ >= 0 || event_store_ || split_events_ || split_index_ || index_store_ || operational_ ||
        alert_policy_ || device_ || !prepare_event_session()) return false;
    split_events_ = &store;
    return true;
}

bool LocalIpcServer::enable_operational() noexcept {
    if (listen_fd_ >= 0 || operational_ || event_store_ || split_events_ || index_store_ || split_index_ || alert_policy_) return false;
    operational_ = true;
    return true;
}

bool LocalIpcServer::enable_pending_index(storage::EventStore& store) noexcept {
    if (listen_fd_ >= 0 || index_store_ || split_index_ || event_store_ != &store || (!operational_ && alert_policy_) ||
        store.durability() != storage::Durability::Durable) { return false; }
    index_store_ = &store;
    return true;
}

bool LocalIpcServer::enable_split_index(storage::SplitStoreOwner& store) noexcept {
    if (listen_fd_ >= 0 || split_index_ || index_store_ || event_store_ || split_events_ != &store || operational_ || alert_policy_) return false;
    split_index_ = &store;
    return true;
}

bool LocalIpcServer::enable_volume_control(storage::VolumeEventStore& store, storage::OperationalRetentionPolicy retention) noexcept {
    if (listen_fd_ >= 0 || volume_store_ || split_index_ != &store || split_events_ != &store ||
        !storage::valid_retention_policy(retention)) return false;
    try {
        if (const auto intent = store.handoff()) pending_rotation_ = PendingRotation{intent->raw, intent->index, std::nullopt};
        volume_store_ = &store;
        retention_policy_ = retention; retention_status_ = retention.enabled() ? 1U : 0U;
        split_degraded_ = store.capacity().status != storage::StoreStatus::Ok;
        return true;
    } catch (...) { return false; }
}

bool LocalIpcServer::process_split(AuditLog& audit) noexcept {
    using namespace storage;
    if (!split_index_ || !audit.persistent()) return false;
    try {
        const auto degraded = [&](bool value) {
            if (value) catalog_.invalidate();
            split_degraded_ = value;
            if (value == split_degraded_audited_) return true;
            if (!audit.record(value ? AuditEvent::StorageUnavailable : AuditEvent::StorageRecovered)) return false;
            split_degraded_audited_ = value;
            return true;
        };
        StoreStatus recovery = StoreStatus::Ok;
        EventId next_pending{};
        ReadResult<SplitCapacity> capacity;
        if (volume_store_) {
            const auto before = volume_store_->active();
            capacity = volume_store_->maintain_capacity(recovery, next_pending);
            // The manifest owner must remain authoritative. Poisoned control
            // state is fatal, unlike temporarily absent evidence media.
            if (volume_store_->active() != before && !audit.record(AuditEvent::StorageRotated)) return false;
            if (recovery != StoreStatus::Ok && recovery != StoreStatus::Unavailable &&
                recovery != StoreStatus::Capacity && recovery != StoreStatus::IndexPending &&
                recovery != StoreStatus::IoError) return false;
        } else {
            capacity = split_index_->capacity();
        }
        if (capacity.status != StoreStatus::Ok || !capacity.value) {
            if (volume_store_ && (capacity.status == StoreStatus::Unavailable ||
                (capacity.status == StoreStatus::IoError && recovery != StoreStatus::Ok))) return degraded(true);
            return false;
        }
        if (volume_store_ && !degraded(recovery != StoreStatus::Ok)) return false;
        const auto& state = *capacity.value;
        const bool pressure = state.admission_full || state.usage.record_warning || state.usage.wire_warning ||
            !state.raw_reserve_available || !state.index_reserve_available;
        if (pressure != split_pressure_) {
            if (!audit.record(pressure ? AuditEvent::StoragePressure : AuditEvent::StoragePressureCleared)) return false;
            split_pressure_ = pressure;
        }
        // A queued manual handoff is executed by the same serialized owner
        // after the projection backlog drains. Resolve the preserved role now,
        // not from the original client snapshot or a previous overflow.
        if (pending_rotation_ && state.usage.pending == 0) {
            const auto request = *pending_rotation_;
            const auto current = volume_store_->active();
            const auto status = volume_store_->rotate_slots(request.raw.value_or(current.raw_slot),
                request.index.value_or(current.index_slot));
            // A poisoned manifest throws; never report committed status on uncertainty.
            static_cast<void>(volume_store_->active());
            if (status == StoreStatus::Unavailable || status == StoreStatus::IndexPending) return degraded(true);
            rotation_refused_ = status != StoreStatus::Ok && status != StoreStatus::ExactRetry;
            if (status == StoreStatus::Ok && !audit.record(AuditEvent::StorageRotated, request.actor)) return false;
            const auto cleared = volume_store_->set_handoff(std::nullopt);
            if (cleared != StoreStatus::Ok && cleared != StoreStatus::ExactRetry) return false;
            pending_rotation_.reset();
            return true;
        }
        // Retention shares the manager's serialized owner. No catch-up bursts,
        // no stale decisions, no deletion in an unavailable recovery cycle.
        if (volume_store_ && retention_policy_.enabled() && recovery == StoreStatus::Ok &&
            !pending_rotation_ && std::chrono::steady_clock::now() >= next_retention_) {
            const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            bool authorized = false, audit_failed = false;
            const auto result = volume_store_->maintain_retention(retention_cursor_,
                now > 0 ? static_cast<std::uint64_t>(now) : 0U, retention_policy_, [&] {
                    authorized = audit.record(AuditEvent::RetentionAuthorized);
                    audit_failed = !authorized;
                    return authorized;
                });
            next_retention_ = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            if (audit_failed) return false;
            if (result.status != StoreStatus::Ok) {
                catalog_.invalidate();
                if ((authorized || retention_status_ != 5U) && !audit.record(AuditEvent::RetentionRefused)) return false;
                retention_status_ = 5U;
                static_cast<void>(volume_store_->active());
            } else if (result.reclaimed != 0) {
                catalog_.invalidate(); // Never publish evidence removed by retention.
                retention_status_ = 3U;
                if (!audit.record(AuditEvent::RetentionReclaimed)) return false;
                return true;
            } else if (result.rotated) {
                retention_status_ = 4U;
                if (!audit.record(AuditEvent::RetentionSealed) || !audit.record(AuditEvent::StorageRotated)) return false;
                return true;
            } else retention_status_ = 2U;
        }
        // A single-pair store retains its backlog when reserve is unavailable.
        // The volume owner may rebuild on a different device; throttle capacity retries.
        if (state.usage.pending == 0 || (!state.index_reserve_available && !volume_store_)) return true;
        if (split_retry_ && std::chrono::steady_clock::now() < *split_retry_) return true;
        if (next_pending == 0) {
            const auto page = split_index_->pending(0, std::nullopt, 1);
            if (volume_store_ && page.status == StoreStatus::Unavailable) return degraded(true);
            if (page.status != StoreStatus::Ok || page.ids.size() != 1 || page.ids.front() == 0) return false;
            next_pending = page.ids.front();
        }
        if (!audit.record(AuditEvent::PendingIndexAuthorized)) return false;
        const auto before = volume_store_ ? std::optional{volume_store_->active()} : std::nullopt;
        auto result = split_index_->index(next_pending);
        if (result.status == StoreStatus::IoError && result.durability == Durability::None) {
            // Revalidate both stores and complete any canonical linked replacement.
            // Only the original global event ID may be retried after uncertainty.
            const auto recovered = split_index_->capacity();
            if (volume_store_ && recovered.status == StoreStatus::Unavailable) return degraded(true);
            if (recovered.status != StoreStatus::Ok) return false;
            result = split_index_->index(next_pending);
        }
        if (before && volume_store_->active() != *before && !audit.record(AuditEvent::StorageRotated)) return false;
        if (volume_store_ && (result.status == StoreStatus::Capacity || result.status == StoreStatus::Unavailable) &&
            result.durability == Durability::None) {
            split_retry_ = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            return result.status == StoreStatus::Unavailable ? degraded(true) : true;
        }
        split_retry_.reset();
        if ((result.status != StoreStatus::Ok && result.status != StoreStatus::ExactRetry) ||
            result.durability != Durability::Durable || !audit.record(AuditEvent::PendingIndexed)) return false;
        return true;
    } catch (...) { return false; }
}

bool LocalIpcServer::index_pending(AuditLog& audit) noexcept {
    using namespace storage;
    if (!index_store_ || !audit.persistent()) { return false; }
    try {
        const auto page = index_store_->pending(0, std::nullopt, 1);
        if (page.status != StoreStatus::Ok || page.ids.size() > 1U) { return false; }
        if (page.ids.empty()) { return !page.more; }
        if (page.ids.front() == 0 || !audit.record(AuditEvent::PendingIndexAuthorized)) { return false; }
        const auto result = index_store_->index(page.ids.front());
        if (result.status != StoreStatus::Ok || result.durability != Durability::Durable) { return false; }
        if (!audit.record(AuditEvent::PendingIndexed)) return false;
        indexed_ = std::chrono::steady_clock::now();
        return true;
    } catch (...) { return false; }
}

bool LocalIpcServer::set_alert_scope(detection::SchedulePolicy policy, std::string_view directory, bool writable) {
    if (alert_policy_ || (!operational_ && index_store_) || !event_store_ || !valid_directory(directory) ||
        detection::read_alerts(policy,directory,true,false).result != detection::AlertResult::Ok) { return false; }
    alert_directory_ = directory; alert_policy_ = std::move(policy); alert_writable_ = writable;
    return true;
}

bool LocalIpcServer::enable_stored_detection(std::string_view schedule, std::string_view events, std::string_view audit) {
    if (listen_fd_ >= 0 || (!operational_ && index_store_) || !alert_policy_ || !event_store_ || !detection_identity_.empty() ||
        event_store_->durability() != storage::Durability::Durable) { return false; }
    const auto identity = detection::schedule_policy_identity(*alert_policy_);
    if (!identity) { return false; }
    detection_paths_ = {std::string(schedule), alert_directory_, std::string(events), std::string(audit)};
    for (std::size_t i = 0; i < detection_paths_.size(); ++i) {
        detection_fds_[i] = detection_directory(detection_paths_[i]);
        struct stat current{};
        if (detection_fds_[i] < 0 || ::fstat(detection_fds_[i], &current) != 0) { return false; }
        for (std::size_t j = 0; j < i; ++j) {
            struct stat prior{};
            if (::fstat(detection_fds_[j], &prior) != 0 ||
                (current.st_dev == prior.st_dev && current.st_ino == prior.st_ino)) { return false; }
        }
    }
    detection_identity_ = *identity;
    return detection_current();
}

bool LocalIpcServer::detection_current() const noexcept {
    try {
        if (detection_identity_.empty()) { return false; }
        for (std::size_t i = 0; i < detection_paths_.size(); ++i) {
            const int current = detection_directory(detection_paths_[i]);
            if (current < 0) { return false; }
            struct stat observed{}, held{};
            const bool same = ::fstat(current, &observed) == 0 && ::fstat(detection_fds_[i], &held) == 0 &&
                observed.st_dev == held.st_dev && observed.st_ino == held.st_ino;
            ::close(current);
            if (!same) { return false; }
        }
        const auto policy = load_alert_profile(alert_directory_);
        return policy && detection::schedule_policy_identity(*policy) == detection_identity_;
    } catch (...) { return false; }
}

bool LocalIpcServer::detect_stored(AuditLog& audit) noexcept {
    using namespace detection;
    try {
        if (!alert_policy_ || !event_store_ || !audit.persistent() || !detection_current()) { return false; }
        const auto pending = event_store_->pending(0, std::nullopt, 1);
        if (pending.status != storage::StoreStatus::Ok) return false;
        // Index publication may be in progress in the composed lifecycle. Do not
        // move the detection checkpoint across unindexed evidence or claim completion.
        detection_backlog_ = pending.more || !pending.ids.empty();
        if (detection_backlog_) return operational_;
        const auto clock = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        if (clock <= 0 || !audit.record(AuditEvent::DetectionAuthorized)) { return false; }
        const auto now = static_cast<std::uint64_t>(clock);
        const auto report = run_schedule(*alert_policy_, detection_paths_[0], *event_store_, now,
            true, EvidenceTrust::VerifiedStored, Coverage::Partial);
        if (report.status != ScheduleStatus::Evaluated && report.status != ScheduleStatus::Replay) { return false; }
        if (!report.findings.empty()) {
            if (!detection_current()) { return false; }
            const auto result = consume_alerts(*alert_policy_, alert_directory_, detection_paths_[0],
                *event_store_, report.generation, now, true, EvidenceTrust::VerifiedStored);
            if (result != AlertResult::Ok && result != AlertResult::ExactRetry) { return false; }
            if (!audit.record(AuditEvent::DetectionPublished) || !detection_current() ||
                !acknowledge_schedule(*alert_policy_, detection_paths_[0], report.generation)) { return false; }
            published_ = std::chrono::steady_clock::now();
        }
        if (!audit.record(AuditEvent::DetectionCompleted)) return false;
        detected_ = std::chrono::steady_clock::now();
        return true;
    } catch (...) { return false; }
}

void LocalIpcServer::handle_client(int client, const Lifecycle& lifecycle,
    HealthTracker& health, AuditLog& audit) noexcept {
    // Authenticate before reading untrusted bytes; operation authorization
    // follows strict framing. General administrative actions remain denied.
    struct ucred peer{};
    socklen_t length = sizeof(peer);
    const bool identified = ::getsockopt(client, SOL_SOCKET, SO_PEERCRED, &peer, &length) == 0 &&
        length == sizeof(peer) && peer.pid > 0;
    const auto actor = identified ? std::optional<AuditActor>{{peer.pid, peer.uid, peer.gid}} : std::nullopt;
    if (!identified || !authorize_local_peer(peer.uid, peer.gid, ::geteuid(), ::getegid(),
                              IpcAction::Status)) {
        health.record(HealthError::Rejected);
        static_cast<void>(audit.record(AuditEvent::AuthenticationFailed, actor));
        return;
    }
    const auto report = [&](HealthError error, AuditEvent event) {
        health.record(error);
        static_cast<void>(audit.record(event, actor));
    };

    std::array<char, 4> header{};
    if (!read_exact(client, header.data(), header.size())) {
        report(HealthError::Transport, AuditEvent::TransportFailed);
        return;
    }
    const auto size = (static_cast<std::uint32_t>(static_cast<unsigned char>(header[0])) << 24U) |
        (static_cast<std::uint32_t>(static_cast<unsigned char>(header[1])) << 16U) |
        (static_cast<std::uint32_t>(static_cast<unsigned char>(header[2])) << 8U) |
        static_cast<std::uint32_t>(static_cast<unsigned char>(header[3]));
    if (size == 0 || size > max_event_request) {
        report(HealthError::Rejected, AuditEvent::RequestRejected);
        return;
    }
    std::array<char, max_event_request> request{};
    if (size > max_frame_size) {
        // Extended frames are restricted to EVENTS and PROTECT, and only on an opted-in server.
        // Old lifecycle-only servers keep the original immediate 64-byte rejection.
        if (!event_store_ && !split_events_) { report(HealthError::Rejected, AuditEvent::RequestRejected); return; }
    }
    if (!read_exact(client, request.data(), size)) {
        report(HealthError::Transport, AuditEvent::TransportFailed);
        return;
    }
    const std::string_view payload(request.data(), size);
    constexpr std::string_view ops_prefix = "KSIPC/1 OPS ";
    constexpr std::string_view device_prefix = "KSIPC/1 DEVICE ";
    if (payload.starts_with(ops_prefix) || payload.starts_with(device_prefix)) {
        try {
            const bool ops = payload.starts_with(ops_prefix);
            const auto start = ops ? ops_prefix : device_prefix;
            const auto id = payload.substr(start.size(), 16);
            if (!operational_ || !audit.persistent() || !hex_id(id) || payload.back() != '\n' ||
                !detection_current() || (ops && payload.size() != start.size() + 17)) {
                report(HealthError::Rejected, AuditEvent::RequestRejected); return;
            }
            std::string response = std::string(start) + std::string(id);
            if (ops) {
                if (!audit.record(AuditEvent::OperationalAuthorized, actor)) return;
                const auto usage = event_store_->usage();
                if (usage.status != storage::StoreStatus::Ok || !usage.value) {
                    report(HealthError::Sampling, AuditEvent::SamplingFailed); return;
                }
                const auto age = [](const std::optional<std::chrono::steady_clock::time_point>& value) -> std::optional<std::uint64_t> {
                    if (!value) return std::nullopt;
                    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - *value).count());
                };
                const auto field = [&](std::optional<std::uint64_t> n) { response += ' '; response += n ? std::to_string(*n) : "NA"; };
                // Fixed fields: enabled flags, current-session ages, backlog, capacity.
                field(ingress_ ? 1U : 0U); field(device_ ? 1U : 0U);
                field(ingress_ ? ingress_->receipt_age_ms() : std::nullopt);
                field(device_ ? device_->receipt_age_ms() : std::nullopt);
                field(age(indexed_)); field(age(detected_)); field(age(published_));
                field(usage.value->pending); field(usage.value->records); field(event_store_->policy().record_limit);
                field(device_ ? std::optional<std::uint64_t>(device_->record_count()) : std::nullopt);
                field(detection_backlog_ ? 1U : 0U);
            } else {
                if (!device_ || payload.size() <= start.size() + 18 || payload[start.size() + 16] != ' ') {
                    report(HealthError::Rejected, AuditEvent::RequestRejected); return;
                }
                const auto text = payload.substr(start.size() + 17, payload.size() - start.size() - 18);
                std::uint64_t sequence{};
                const auto parsed = std::from_chars(text.data(), text.data() + text.size(), sequence);
                if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || sequence == 0 || sequence > 8192 ||
                    !audit.record(AuditEvent::DeviceQueryAuthorized, actor)) return;
                const auto record = device_->observation(sequence);
                response += record ? " UNAUTHENTICATED_UDP" : " UNAVAILABLE";
                if (record) for (std::size_t i = 1; i < record->size(); ++i) response += ' ' + std::to_string((*record)[i]);
            }
            response += '\n';
            if (!send_frame(client, response, 512)) report(HealthError::Transport, AuditEvent::TransportFailed);
        } catch (...) { report(HealthError::Sampling, AuditEvent::SamplingFailed); }
        return;
    }
    constexpr std::string_view alerts_prefix = "KSIPC/1 ALERTS ";
    if (payload.starts_with(alerts_prefix)) {
        const auto id = payload.substr(alerts_prefix.size(), 16);
        try {
            const auto q = decode_alert_request(payload,id);
            if (!q || !alert_policy_ || !event_store_ || !audit.persistent()) {
                report(HealthError::Rejected, AuditEvent::RequestRejected); return;
            }
            const bool mutation = q->operation == AlertQuery::Operation::Acknowledge;
            const auto action = mutation ? IpcAction::AlertAcknowledge : IpcAction::Alerts;
            if (!authorize_local_peer(peer.uid,peer.gid,::geteuid(),::getegid(),action) || (mutation && !alert_writable_)) {
                report(HealthError::Rejected, AuditEvent::RequestRejected); return;
            }
            if (!audit.record(mutation ? AuditEvent::AlertAcknowledgeAuthorized : AuditEvent::AlertsAuthorized,actor)) { return; }
            const auto clock = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            if (clock <= 0) { report(HealthError::Sampling, AuditEvent::SamplingFailed); return; }
            const auto response = query_alerts(*alert_policy_,alert_directory_,*event_store_,
                std::string_view(event_session_.data(),event_session_.size()),*q,id,alert_writable_,"uid-" + std::to_string(peer.uid),static_cast<std::uint64_t>(clock));
            const auto decoded = decode_alert_page(response,id,*q);
            if (!decoded) { report(HealthError::Sampling, AuditEvent::SamplingFailed); return; }
            if (mutation && decoded->result == "OK" && !audit.record(AuditEvent::AlertAcknowledged,actor)) { return; }
            if (!send_frame(client,response,max_alert_response)) { report(HealthError::Transport, AuditEvent::TransportFailed); }
        } catch (...) { report(HealthError::Sampling, AuditEvent::SamplingFailed); }
        return;
    }
    constexpr std::string_view protection_prefix = "KSIPC/1 PROTECT ";
    if (payload.starts_with(protection_prefix)) {
        try {
            // Same-UID/GID operator only, never an agent or network request.
            // Read or compare-and-set one existing sealed generation. Bind
            // mutation to manifest identity as well as protection revision.
            auto body = payload.substr(protection_prefix.size());
            if (!volume_store_ || !audit.persistent() || !body.ends_with('\n') ||
                !authorize_local_peer(peer.uid, peer.gid, ::geteuid(), ::getegid(), IpcAction::Storage)) {
                report(HealthError::Rejected, AuditEvent::RequestRejected); return;
            }
            body.remove_suffix(1);
            std::array<std::string_view, 6> fields{};
            for (std::size_t n = 0; n < fields.size(); ++n) {
                const auto end = body.find(' ');
                if ((end == body.npos) != (n + 1 == fields.size())) {
                    report(HealthError::Rejected, AuditEvent::RequestRejected); return;
                }
                fields[n] = body.substr(0, end);
                if (end != body.npos) body.remove_prefix(end + 1);
            }
            const auto numeric = [](std::string_view text, auto& value) {
                if (text.empty() || (text.size() > 1 && text.front() == '0')) return false;
                const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
                return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size();
            };
            const auto hex = [](std::string_view text, std::size_t expected_length) {
                if (text.size() != expected_length) return false;
                for (const auto c : text) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
                return true;
            };
            const auto id = fields[0], manifest = fields[1], reference = fields[3];
            std::size_t ordinal{};
            std::uint64_t expected{};
            unsigned roles{};
            const bool read = manifest == "-" && fields[4] == "-" && fields[5] == "-";
            if (!hex_id(id) || !numeric(fields[2], ordinal) || (reference != "-" && !hex(reference, 64)) ||
                (!read && (!hex(manifest, 32) || !numeric(fields[4], expected) || !numeric(fields[5], roles) || roles > 3U))) {
                report(HealthError::Rejected, AuditEvent::RequestRejected); return;
            }
            const auto respond = [&](const std::string& tail) {
                return send_frame(client, std::string(protection_prefix) + std::string(id) + tail + '\n', 256);
            };
            const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            if (now <= 0) { static_cast<void>(respond(" REFUSED")); return; }
            const auto time = static_cast<std::uint64_t>(now);
            if (!read) {
                if (manifest != volume_store_->manifest_id() || !volume_store_->assess_retention_age(ordinal, time, {}).value) { static_cast<void>(respond(" REFUSED")); return; }
                if (!audit.record(AuditEvent::RetentionHoldAuthorized, actor)) return;
                const auto result = reference == "-" ? volume_store_->set_generation_holds(ordinal, expected, (roles & 1U) != 0, (roles & 2U) != 0) :
                    volume_store_->set_protected_reference(ordinal, expected, reference, roles);
                if (result != storage::StoreStatus::Ok) {
                    if (!audit.record(AuditEvent::RetentionRefused, actor)) return;
                    static_cast<void>(respond(" REFUSED")); return;
                }
                if (!audit.record(AuditEvent::RetentionHoldChanged, actor)) return;
            } else if (!audit.record(AuditEvent::StorageStatusAuthorized, actor)) return;
            const auto assessment = volume_store_->assess_retention_age(ordinal, time, {});
            if (!assessment.value) { static_cast<void>(respond(" REFUSED")); return; }
            const auto& a = *assessment.value;
            unsigned mask{};
            const auto revision = reference == "-" ? a.holds.revision : a.protection.revision;
            if (reference == "-") mask = (a.holds.raw ? 1U : 0U) | (a.holds.index ? 2U : 0U);
            else for (const auto& ref : a.protection.references) if (ref.id == reference) mask = ref.roles;
            const auto effective = (a.raw_protected ? 1U : 0U) | (a.index_protected ? 2U : 0U);
            if (!respond(" OK " + a.manifest + " " + std::to_string(ordinal) + " " + std::to_string(revision) +
                    " " + std::to_string(mask) + " " + std::to_string(effective) + " " + std::to_string(a.reclamation.expired)))
                report(HealthError::Transport, AuditEvent::TransportFailed);
        } catch (...) { report(HealthError::Sampling, AuditEvent::SamplingFailed); }
        return;
    }
    constexpr std::string_view journal_prefix = "KSIPC/1 VOLUMELOG ";
    if (payload.starts_with(journal_prefix)) {
        try {
            const auto id = payload.substr(journal_prefix.size(), 16);
            if (!volume_store_ || !audit.persistent() || size > max_frame_size || !hex_id(id) ||
                !payload.ends_with('\n') || payload.size() < journal_prefix.size() + 19 ||
                payload[journal_prefix.size() + 16] != ' ' ||
                !authorize_local_peer(peer.uid, peer.gid, ::geteuid(), ::getegid(), IpcAction::Storage)) {
                report(HealthError::Rejected, AuditEvent::RequestRejected); return;
            }
            const auto cursor = payload.substr(journal_prefix.size() + 17, payload.size() - journal_prefix.size() - 18);
            const auto count = volume_store_->transition_count();
            std::size_t after = count;
            if (cursor != "-") {
                const auto parsed = std::from_chars(cursor.data(), cursor.data() + cursor.size(), after);
                if (cursor.empty() || cursor.size() > 19 || (cursor.size() > 1 && cursor.front() == '0') ||
                    parsed.ec != std::errc{} || parsed.ptr != cursor.data() + cursor.size() || after > count) {
                    report(HealthError::Rejected, AuditEvent::RequestRejected); return;
                }
            }
            if (!audit.record(AuditEvent::StorageStatusAuthorized, actor)) return;
            const auto active = volume_store_->active();
            const auto page = volume_store_->transitions(after, 1);
            const auto code = split_degraded_ ? "DEGRADED" : pending_rotation_ ? "PENDING" : rotation_refused_ ? "REFUSED" : "OK";
            auto response = std::string(journal_prefix) + std::string(id) + " " + code + " " +
                std::to_string(active.raw_slot) + " " + std::to_string(active.index_slot) + " " +
                std::to_string(count) + " " + std::to_string(after + page.size());
            if (page.empty()) response += " - -";
            else response += " " + std::to_string(page.front().raw) + " " + std::to_string(page.front().index);
            if (retention_policy_.enabled()) response += " " + std::to_string(retention_status_);
            response += '\n';
            if (!send_frame(client, response, 128)) report(HealthError::Transport, AuditEvent::TransportFailed);
        } catch (...) { report(HealthError::Sampling, AuditEvent::SamplingFailed); }
        return;
    }
    constexpr std::string_view volume_prefix = "KSIPC/1 VOLUMES ";
    constexpr std::string_view rotate_prefix = "KSIPC/1 ROTATE ";
    if (payload.starts_with(volume_prefix) || payload.starts_with(rotate_prefix)) {
        try {
            const bool rotation = payload.starts_with(rotate_prefix);
            const auto start = rotation ? rotate_prefix : volume_prefix;
            const auto id = payload.substr(start.size(), 16);
            if (!volume_store_ || !audit.persistent() || size > max_frame_size || !hex_id(id) ||
                !payload.ends_with('\n') || payload.size() < start.size() + 17 ||
                !authorize_local_peer(peer.uid, peer.gid, ::geteuid(), ::getegid(), IpcAction::Storage)) {
                report(HealthError::Rejected, AuditEvent::RequestRejected); return;
            }
            auto args = payload.substr(start.size() + 16);
            args.remove_suffix(1);
            auto status = storage::StoreStatus::Ok;
            if (rotation) {
                if (!args.starts_with(' ')) { report(HealthError::Rejected, AuditEvent::RequestRejected); return; }
                args.remove_prefix(1);
                const auto separator = args.find(' ');
                const auto parse_slot = [](std::string_view v, std::size_t& slot) {
                    if (v.empty() || v.size() > 3 || (v.size() > 1 && v.front() == '0')) return false;
                    const auto parsed = std::from_chars(v.data(), v.data() + v.size(), slot);
                    return parsed.ec == std::errc{} && parsed.ptr == v.data() + v.size() && slot < 128;
                };
                if (separator == args.npos) { report(HealthError::Rejected, AuditEvent::RequestRejected); return; }
                const auto raw_arg = args.substr(0, separator), index_arg = args.substr(separator + 1);
                const auto current = volume_store_->active();
                auto raw = current.raw_slot, index = current.index_slot;
                if ((raw_arg == "-" && index_arg == "-") ||
                    (raw_arg != "-" && !parse_slot(raw_arg, raw)) ||
                    (index_arg != "-" && !parse_slot(index_arg, index))) {
                    report(HealthError::Rejected, AuditEvent::RequestRejected); return;
                }
                if (!audit.record(AuditEvent::StorageRotationAuthorized, actor)) return;
                const storage::VolumeHandoff intent{raw_arg == "-" ? std::nullopt : std::optional{raw},
                    index_arg == "-" ? std::nullopt : std::optional{index}};
                // Commit the intent before accepting or attempting any switch.
                status = volume_store_->set_handoff(intent);
                if (status == storage::StoreStatus::Ok || status == storage::StoreStatus::ExactRetry) {
                    pending_rotation_ = PendingRotation{intent.raw, intent.index, actor};
                    status = volume_store_->rotate_slots(raw, index);
                    if (status != storage::StoreStatus::IndexPending && status != storage::StoreStatus::Unavailable) {
                        if (status == storage::StoreStatus::Ok && !audit.record(AuditEvent::StorageRotated, actor)) return;
                        const auto cleared = volume_store_->set_handoff(std::nullopt);
                        if (cleared != storage::StoreStatus::Ok && cleared != storage::StoreStatus::ExactRetry) return;
                        pending_rotation_.reset();
                    }
                }
                if (status == storage::StoreStatus::Unavailable) split_degraded_ = true;
                rotation_refused_ = status != storage::StoreStatus::Ok && status != storage::StoreStatus::ExactRetry &&
                    status != storage::StoreStatus::IndexPending && status != storage::StoreStatus::Unavailable;
            } else {
                if (!args.empty()) { report(HealthError::Rejected, AuditEvent::RequestRejected); return; }
                if (!audit.record(AuditEvent::StorageStatusAuthorized, actor)) return;
                if (pending_rotation_) status = storage::StoreStatus::IndexPending;
                else if (rotation_refused_) status = storage::StoreStatus::Invalid;
            }
            const auto active = volume_store_->active();
            const auto code = split_degraded_ ? "DEGRADED" :
                status == storage::StoreStatus::Ok || status == storage::StoreStatus::ExactRetry ? "OK" :
                status == storage::StoreStatus::IndexPending ? "PENDING" : "REFUSED";
            const auto response = std::string(start) + std::string(id) + " " + code + " " +
                std::to_string(active.raw_slot) + " " + std::to_string(active.index_slot) + "\n";
            if (!send_frame(client, response, max_frame_size)) report(HealthError::Transport, AuditEvent::TransportFailed);
        } catch (...) { report(HealthError::Sampling, AuditEvent::SamplingFailed); }
        return;
    }
    constexpr std::string_view events_prefix = "KSIPC/1 EVENTS ";
    if (payload.starts_with(events_prefix)) {
        const auto id = payload.substr(events_prefix.size(), 16);
        try {
            const auto query = decode_event_request(payload, id);
            if (!query || (!event_store_ && !split_events_) || !audit.persistent() || !authorize_local_peer(peer.uid, peer.gid, ::geteuid(), ::getegid(), IpcAction::Events)) {
                report(HealthError::Rejected, AuditEvent::RequestRejected); return;
            }
            if (!audit.record(AuditEvent::EventsAuthorized, actor)) { return; }
            const std::string_view session(event_session_.data(), event_session_.size());
            std::string response;
            if (query->materialized_catalog) {
                const bool first_request = !catalog_requested_;
                catalog_requested_ = split_events_ != nullptr;
                if (first_request && catalog_requested_ && !network_) {
                    catalog_.step(*split_events_, std::chrono::steady_clock::now());
                    next_catalog_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
                }
                const auto wall = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
                response = query_catalog(catalog_, session, *query, id, std::chrono::steady_clock::now(),
                    wall > 0 ? static_cast<std::uint64_t>(wall) : 0U);
            } else response = split_events_ ? query_events(*split_events_, session, *query, id) :
                query_events(event_store_, session, *query, id);
            if (!send_frame(client, response, max_event_response)) { report(HealthError::Transport, AuditEvent::TransportFailed); }
        } catch (...) { report(HealthError::Sampling, AuditEvent::SamplingFailed); }
        return;
    }
    if (size > max_frame_size) { report(HealthError::Rejected, AuditEvent::RequestRejected); return; }
    constexpr std::string_view network_prefix = "KSIPC/1 NETWORK ";
    constexpr std::string_view discovery_prefix = "KSIPC/1 DISCOVERY ";
    constexpr std::string_view discovery_hosts_prefix = "KSIPC/1 DISCOVERY_HOSTS ";
    constexpr std::string_view rates_prefix = "KSIPC/1 NETWORK_RATES ";
    const bool rates = payload.starts_with(rates_prefix);
    const bool hosts = payload.starts_with(discovery_hosts_prefix);
    const bool discovery = hosts || payload.starts_with(discovery_prefix);
    if (payload.starts_with(network_prefix) || discovery || rates) {
        const auto selected = rates ? rates_prefix : hosts ? discovery_hosts_prefix : discovery ? discovery_prefix : network_prefix;
        const auto request_id = payload.substr(selected.size(), 16);
        if (payload.size() != selected.size() + 17 || payload.back() != '\n' || !hex_id(request_id) ||
            !network_ || !audit.persistent() ||
            !authorize_local_peer(peer.uid, peer.gid, ::geteuid(), ::getegid(), IpcAction::NetworkAccounting)) {
            report(HealthError::Rejected, AuditEvent::RequestRejected); return;
        }
        if (!audit.record(discovery ? AuditEvent::DiscoveryAccountingAuthorized : AuditEvent::NetworkAccountingAuthorized, actor)) return;
        try {
            if (!send_frame(client, rates ? network_->rates(request_id) : hosts ? network_->discovery_hosts(request_id) : discovery ? network_->discovery_accounting(request_id) : network_->accounting(request_id), 256))
                report(HealthError::Transport, AuditEvent::TransportFailed);
        } catch (...) { report(HealthError::Sampling, AuditEvent::SamplingFailed); }
        return;
    }
    const bool is_health = payload.starts_with(health_prefix);
    const bool is_agents = payload.starts_with(agents_prefix);
    const auto operation_prefix = is_health ? health_prefix : (is_agents ? agents_prefix : prefix);
    const auto action = is_health ? IpcAction::Health : (is_agents ? IpcAction::Agents : IpcAction::Status);
    constexpr std::string_view admin_prefix = "KSIPC/1 ADMIN ";
    if (payload.size() == admin_prefix.size() + 17 && payload.starts_with(admin_prefix) &&
        payload.back() == '\n' && hex_id(payload.substr(admin_prefix.size(), 16))) {
        report(HealthError::Rejected, AuditEvent::AdministrativeDenied);
        return;
    }
    if (payload.size() != operation_prefix.size() + 17 ||
        !payload.starts_with(operation_prefix) || payload.back() != '\n') {
        report(HealthError::Rejected, AuditEvent::RequestRejected);
        return;
    }
    const auto request_id = payload.substr(operation_prefix.size(), 16);
    if (!hex_id(request_id) ||
        !authorize_local_peer(peer.uid, peer.gid, ::geteuid(), ::getegid(), action)) {
        report(HealthError::Rejected, AuditEvent::RequestRejected);
        return;
    }
    // Commit the authorization decision before exposing any response.
    if (!audit.record(is_health ? AuditEvent::HealthAuthorized :
                      (is_agents ? AuditEvent::AgentsAuthorized : AuditEvent::StatusAuthorized), actor)) {
        return;
    }
    if (is_agents) {
        std::array<char, max_roster_response_size> response{};
        const auto roster = enrollment_fd_ >= 0 ? enrollment::inspect(enrollment_fd_) : enrollment::Roster{};
        const auto count = encode_roster(roster, request_id, response);
        if (count == 0) { report(HealthError::Sampling, AuditEvent::SamplingFailed); return; }
        if (!send_frame(client, std::string_view(response.data(), count), max_roster_response_size)) {
            report(HealthError::Transport, AuditEvent::TransportFailed);
        }
        return;
    }
    if (is_health) {
        std::array<char, max_health_response_size> response{};
        const auto snapshot = health.sample(lifecycle.state());
        if ((!snapshot.usage.cpu_ms || !snapshot.usage.peak_rss_kib) &&
            !audit.record(AuditEvent::SamplingFailed, actor)) { return; }
        const auto count = encode_health(snapshot, request_id, response);
        if (count == 0) { report(HealthError::Sampling, AuditEvent::SamplingFailed); return; }
        if (!send_frame(client, std::string_view(response.data(), count), max_health_response_size)) {
            report(HealthError::Transport, AuditEvent::TransportFailed);
        }
        return;
    }
    // Preserve the M2.3 response and its original 64-byte bound.
    std::array<char, max_frame_size> response{};
    constexpr std::string_view start = "KSIPC/1 OK ";
    constexpr std::string_view end = " LIFECYCLE_ONLY\n";
    std::memcpy(response.data(), start.data(), start.size());
    std::memcpy(response.data() + start.size(), request_id.data(), request_id.size());
    std::memcpy(response.data() + start.size() + request_id.size(), end.data(), end.size());
    if (!send_frame(client, std::string_view(response.data(),
        start.size() + request_id.size() + end.size()), max_frame_size)) {
        report(HealthError::Transport, AuditEvent::TransportFailed);
    }
}

bool LocalIpcServer::set_ingress(ManagerIngress& ingress) noexcept {
    if ((!operational_ && device_) || ingress_ || (!index_store_ && !split_index_) || listen_fd_ < 0 || enrollment_fd_ < 0) { return false; }
    ingress_ = &ingress;
    return true;
}

bool LocalIpcServer::set_device(ManagerDevice& device) noexcept {
    if (device_ || split_events_ || split_index_ || (!operational_ && (ingress_ || event_store_ || enrollment_fd_ >= 0)) || listen_fd_ < 0) return false;
    device_ = &device;
    return true;
}

bool LocalIpcServer::set_network(ManagerNetwork& network) noexcept {
    if (network_ || !split_index_ || listen_fd_ < 0) return false;
    network_ = &network;
    return true;
}
bool LocalIpcServer::serve(const Lifecycle& lifecycle, HealthTracker& health, AuditLog& audit) noexcept {
    if (listen_fd_ < 0 || signal_fd_ < 0 || ((index_store_ || split_events_ || split_index_ || ingress_ || device_ || !detection_identity_.empty()) && !audit.persistent())) { return false; }
    using Clock = std::chrono::steady_clock;
    const auto interval = std::chrono::milliseconds(index_interval_ms);
    auto next_index = Clock::now() + interval;
    auto next_detection = Clock::now();
    bool stopped = false;
    for (;;) {
        std::array<struct pollfd, 2> ready{{
            {signal_fd_, POLLIN, 0}, {listen_fd_, POLLIN, 0}
        }};
        const int rc = ::poll(ready.data(), ready.size(), (ingress_ || device_ || network_ || catalog_requested_) ? 20 : ((index_store_ || split_index_ || !detection_identity_.empty()) ? index_interval_ms : -1));
        if (rc < 0 && errno == EINTR) { continue; }
        if (rc < 0 || (ready[0].revents & (POLLERR | POLLNVAL | POLLHUP)) != 0 ||
            (ready[1].revents & (POLLERR | POLLNVAL | POLLHUP)) != 0) { break; }
        // Always prioritize shutdown over accepting a pending client.
        if ((ready[0].revents & POLLIN) != 0) {
            struct signalfd_siginfo info{};
            if (::read(signal_fd_, &info, sizeof(info)) == sizeof(info) &&
                (info.ssi_signo == static_cast<std::uint32_t>(SIGTERM) ||
                 info.ssi_signo == static_cast<std::uint32_t>(SIGINT))) {
                stopped = true;
            }
            break;
        }
        if (!detection_identity_.empty()) {
            if (!detection_current()) { break; }
            if (Clock::now() >= next_detection) {
                if (!detect_stored(audit)) { break; }
                next_detection = Clock::now() + detection_interval;
                continue;
            }
        }
        if (split_index_ && Clock::now() >= next_index) {
            if (!process_split(audit)) { break; }
            next_index = Clock::now() + interval;
            continue;
        }
        if (index_store_ && Clock::now() >= next_index) {
            if (!index_pending(audit)) { break; }
            // No catch-up bursts after slow storage or IPC work.
            next_index = Clock::now() + interval;
            // Recheck shutdown before accepting another client after storage work.
            continue;
        }
        if (ingress_ && !ingress_->step()) { break; }
        if (device_ && !device_->step()) { break; }
        if (network_) {
            const bool was_active = network_->active();
            const bool discovery_was_active = network_->discovery_active();
            if (!network_->step()) { break; }
            if ((was_active && !network_->active()) || (discovery_was_active && network_->discovery_withdrawn())) health.record(HealthError::Sampling);
        }
        if (split_events_ && (network_ || catalog_requested_) && Clock::now() >= next_catalog_) {
            // Catalog is advisory and bounded. Failure must not take down capture.
            try { catalog_.step(*split_events_, Clock::now()); }
            catch (...) { catalog_.invalidate(); }
            next_catalog_ = Clock::now() + std::chrono::milliseconds(500);
        }
        if ((ready[1].revents & POLLIN) != 0) {
            const int client = ::accept4(listen_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (client >= 0) {
                handle_client(client, lifecycle, health, audit);
                static_cast<void>(::close(client));
                if (!audit.ok()) { break; }
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                break;
            }
        }
    }
    return stopped;
}
} // namespace knetsentry::service
