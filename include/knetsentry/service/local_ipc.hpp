// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include "knetsentry/service/health.hpp"
#include "knetsentry/service/audit.hpp"
#include "knetsentry/service/event_query.hpp"
#include "knetsentry/service/alert_query.hpp"
#include <knetsentry/storage/split_event_store.hpp>

#include <csignal>
#include <string>
#include <string_view>
#include <sys/types.h>

namespace knetsentry::service {
class ManagerIngress;
class ManagerDevice;
class ManagerNetwork;

// Authorization is separate from SO_PEERCRED channel authentication. The
// Role matrix: same-UID/GID only; alert acknowledgement also needs explicit server opt-in and persistent audit.
enum class IpcAction : unsigned char { Status, Administrative, Health, Agents, Events, Alerts, AlertAcknowledge, Storage, NetworkAccounting };
[[nodiscard]] bool authorize_local_peer(uid_t peer_uid, gid_t peer_gid,
    uid_t service_uid, gid_t service_gid, IpcAction action) noexcept;

// M2.3 / I-01: Linux-only, explicit opt-in; only scoped alert acknowledgement can mutate state.
// The complete socket directory must already exist and belong to the daemon
// user with mode 0700. No privileges, network sockets, or manager lifecycle mutations.
class LocalIpcServer final {
public:
    LocalIpcServer() = default;
    ~LocalIpcServer() noexcept;
    LocalIpcServer(const LocalIpcServer&) = delete;
    LocalIpcServer& operator=(const LocalIpcServer&) = delete;
    LocalIpcServer(LocalIpcServer&&) = delete;
    LocalIpcServer& operator=(LocalIpcServer&&) = delete;

    [[nodiscard]] bool open(std::string_view directory, const sigset_t& blocked_signals) noexcept;
    // Explicit private registry; no initialization or mutation.
    [[nodiscard]] bool set_enrollment_directory(std::string_view directory) noexcept;
    [[nodiscard]] bool set_event_store(const storage::EventStore& store) noexcept;
    [[nodiscard]] bool set_split_event_store(const storage::SplitStoreOwner& store) noexcept;
    // Explicit startup-only authority for the same serialized durable store.
    [[nodiscard]] bool enable_operational() noexcept;
    [[nodiscard]] bool enable_pending_index(storage::EventStore& store) noexcept;
    [[nodiscard]] bool enable_split_index(storage::SplitStoreOwner& store) noexcept;
    [[nodiscard]] bool enable_volume_control(storage::VolumeEventStore& store,
        storage::OperationalRetentionPolicy retention = {}) noexcept;
    [[nodiscard]] bool set_alert_scope(detection::SchedulePolicy policy, std::string_view directory, bool writable);
    [[nodiscard]] bool enable_stored_detection(std::string_view schedule, std::string_view events, std::string_view audit);
    // SIGINT/SIGTERM must be blocked by the calling thread before this call.
    // Returns true only after a supported shutdown signal is consumed.
    [[nodiscard]] bool set_ingress(ManagerIngress& ingress) noexcept;
    [[nodiscard]] bool set_device(ManagerDevice& device) noexcept;
    [[nodiscard]] bool set_network(ManagerNetwork& network) noexcept;
    [[nodiscard]] bool serve(const Lifecycle& lifecycle, HealthTracker& health, AuditLog& audit) noexcept;

private:
    [[nodiscard]] bool prepare_event_session() noexcept;
    [[nodiscard]] bool process_split(AuditLog& audit) noexcept;
    [[nodiscard]] bool index_pending(AuditLog& audit) noexcept;
    [[nodiscard]] bool detection_current() const noexcept;
    [[nodiscard]] bool detect_stored(AuditLog& audit) noexcept;
    void close_all() noexcept;
    void handle_client(int client, const Lifecycle& lifecycle, HealthTracker& health, AuditLog& audit) noexcept;

    std::optional<detection::SchedulePolicy> alert_policy_;
    std::string alert_directory_;
    bool alert_writable_{};
    bool operational_{};
    std::optional<std::chrono::steady_clock::time_point> indexed_, detected_, published_;
    bool detection_backlog_{};
    std::array<std::string, 4> detection_paths_{};
    std::array<int, 4> detection_fds_{-1, -1, -1, -1};
    std::string detection_identity_;
    const storage::EventStore* event_store_{};
    const storage::SplitStoreOwner* split_events_{};
    storage::EventStore* index_store_{};
    storage::SplitStoreOwner* split_index_{};
    bool split_pressure_{};
    bool split_degraded_{}, split_degraded_audited_{};
    std::optional<std::chrono::steady_clock::time_point> split_retry_;
    storage::VolumeEventStore* volume_store_{};
    storage::OperationalRetentionPolicy retention_policy_{};
    std::size_t retention_cursor_{};
    std::chrono::steady_clock::time_point next_retention_{};
    unsigned retention_status_{}; // 0 disabled, 1 waiting, 2 scanned, 3 reclaimed, 4 sealed, 5 refused

    struct PendingRotation {
        std::optional<std::size_t> raw, index;
        std::optional<AuditActor> actor;
    };
    std::optional<PendingRotation> pending_rotation_;
    bool rotation_refused_{};
    ManagerIngress* ingress_{};
    ManagerDevice* device_{};
    ManagerNetwork* network_{};
    network_intelligence::MaterializedCatalog catalog_;
    bool catalog_requested_{};
    std::chrono::steady_clock::time_point next_catalog_{};
    std::array<char, 32> event_session_{};
    int enrollment_fd_{-1};
    int listen_fd_{-1};
    int signal_fd_{-1};
    int directory_fd_{-1};
    std::string socket_path_{};
    dev_t socket_device_{};
    ino_t socket_inode_{};
};

} // namespace knetsentry::service
