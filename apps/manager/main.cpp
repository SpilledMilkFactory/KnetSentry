// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/core/build_info.hpp"
#include "knetsentry/core/diagnostics.hpp"
#include "knetsentry/service/lifecycle.hpp"
#include "knetsentry/service/configuration.hpp"
#include "knetsentry/service/local_ipc.hpp"
#include "knetsentry/service/audit.hpp"
#include <knetsentry/storage/sqlite_event_store.hpp>
#include "storage_approval.hpp"
#include <memory>
#include <filesystem>
#include <knetsentry/service/manager_ingress.hpp>
#include <knetsentry/service/manager_device.hpp>
#include <knetsentry/service/manager_network.hpp>

#include <csignal>
#include <iostream>
#include <pthread.h>
#include <string_view>
#include <unistd.h>

namespace {
using knetsentry::core::DiagnosticComponent;
using knetsentry::core::DiagnosticEvent;
using knetsentry::core::DiagnosticLevel;
using knetsentry::core::DiagnosticLogger;
using knetsentry::core::DiagnosticOutcome;
using knetsentry::core::DiagnosticRecord;
using knetsentry::service::Lifecycle;
using knetsentry::service::AuditEvent;
using knetsentry::service::AuditLog;

[[nodiscard]] bool publish(DiagnosticLogger& logger, DiagnosticLevel level,
                           DiagnosticEvent event, DiagnosticOutcome outcome) noexcept {
    return logger.write(DiagnosticRecord{
        .level = level,
        .component = DiagnosticComponent::Manager,
        .event = event,
        .outcome = outcome,
    });
}

[[nodiscard]] int run(std::string_view configuration_path, std::string_view ipc_dir = {},
                      std::string_view audit_dir = {}, std::string_view enrollment_dir = {},
                      std::string_view event_dir = {}, std::string_view alert_dir = {},
                      std::string_view alert_access = {}, bool index_pending = false,
                      std::string_view ingress_profile = {}, std::string_view device_profile = {},
                      std::string_view device_evidence = {}, std::string_view schedule_dir = {}, bool operational = false,
                      std::string_view approval_path = {}, std::string_view expected_raw = {},
                      std::string_view expected_index = {}, std::string_view personal_raw = {},
                      std::string_view personal_index = {}, std::string_view volume_state = {}, bool volume_init = false,
                      std::vector<std::string> raw_next = {}, std::vector<std::string> index_next = {},
                      knetsentry::storage::OperationalRetentionPolicy retention = {},
                      std::string_view network_helper = {}, std::string_view network_scope = {}, std::string_view discovery_scope = {}) {
    // A management service must never accidentally inherit root authority.
    if (geteuid() == 0) {
        std::cerr << "knetsentryd: root execution prohibited\n";
        return 3;
    }
    const bool personal_storage = !personal_raw.empty() || !personal_index.empty();
    const bool volumes = !volume_state.empty();
    if ((!volumes && (volume_init || !raw_next.empty() || !index_next.empty() || retention.revision != 0)) ||
        (volumes && (!personal_storage || !index_pending))) return 2;
    const bool split_requested = personal_storage || !approval_path.empty();
    const bool network_requested = !network_helper.empty() || !network_scope.empty();
    const auto network_binding = knetsentry::service::parse_network_scopes(network_scope);
    if (network_requested && (network_helper.empty() || !network_binding || !split_requested || !index_pending ||
        ipc_dir.empty() || audit_dir.empty())) return 2;
    const auto discovery_binding = knetsentry::service::parse_discovery_scope(discovery_scope);
    if (!discovery_scope.empty() && (!discovery_binding || !split_requested || !index_pending || ipc_dir.empty() || audit_dir.empty())) return 2;
    if (personal_storage && (personal_raw.empty() || personal_index.empty() || !approval_path.empty() ||
        !expected_raw.empty() || !expected_index.empty())) return 2;
    if (!event_dir.empty() && (ipc_dir.empty() || audit_dir.empty() || event_dir == ipc_dir || event_dir == audit_dir || event_dir == enrollment_dir)) {
        std::cerr << "knetsentryd: event inspection requires separate private storage, IPC and persistent audit directories\n"; return 2;
    }
    if ((!alert_dir.empty() || !alert_access.empty()) &&
        (alert_dir.empty() || event_dir.empty() || alert_dir == event_dir || alert_dir == ipc_dir ||
         alert_dir == audit_dir || alert_dir == enrollment_dir || (alert_access != "read" && alert_access != "ack"))) {
        std::cerr << "knetsentryd: alert inspection requires explicit separate state and access policy\n"; return 2;
    }
    // Composition is a separate explicit authority; legacy standalone modes retain their restrictions.
    if (operational) {
        if (!index_pending || schedule_dir.empty() || alert_dir.empty() || event_dir.empty() ||
            ipc_dir.empty() || audit_dir.empty()) return 2;
        const std::array<std::string_view, 9> paths{ipc_dir, audit_dir, event_dir, alert_dir, schedule_dir,
            enrollment_dir, ingress_profile, device_profile, device_evidence};
        for (std::size_t i = 0; i < paths.size(); ++i) {
            if (paths[i].empty()) continue;
            for (std::size_t j = 0; j < i; ++j) {
                if (paths[j].empty()) continue;
                std::error_code error;
                if (std::filesystem::equivalent(paths[i], paths[j], error) || error) return 2;
            }
        }
    }
    if (index_pending && ((event_dir.empty() && !split_requested) || ipc_dir.empty() || audit_dir.empty() || (!operational && !alert_dir.empty()))) {
        std::cerr << "knetsentryd: pending indexing requires explicit event store, IPC and audit; no alert scope\n";
        return 2;
    }
    if (!ingress_profile.empty() && (!index_pending || enrollment_dir.empty() ||
        ingress_profile == event_dir || ingress_profile == ipc_dir || ingress_profile == audit_dir ||
        ingress_profile == enrollment_dir)) {
        std::cerr << "knetsentryd: ingress requires separate explicit profile, registry, indexing, IPC and audit\n";
        return 2;
    }
    if (!ingress_profile.empty()) {
        const std::array<std::string_view, 5> paths{ingress_profile, enrollment_dir, event_dir, ipc_dir, audit_dir};
        for (std::size_t i = 0; i < paths.size(); ++i) {
            if (paths[i].empty() && split_requested) continue;
            for (std::size_t j = 0; j < i; ++j) {
                if (paths[j].empty() && split_requested) continue;
                std::error_code error;
                if (std::filesystem::equivalent(paths[i], paths[j], error) || error) {
                    std::cerr << "knetsentryd: ingress directories must exist and be distinct\n";
                    return 2;
                }
            }
        }
    }
    if (!device_profile.empty() || !device_evidence.empty()) {
        if (device_profile.empty() || device_evidence.empty() || ipc_dir.empty() || audit_dir.empty() ||
            (!operational && (!event_dir.empty() || !enrollment_dir.empty() || !ingress_profile.empty() || !alert_dir.empty() || index_pending))) {
            std::cerr << "knetsentryd: device ingress requires separate profile, evidence, IPC and audit; device-only mode\n";
            return 2;
        }
        const std::array<std::string_view, 4> paths{device_profile, device_evidence, ipc_dir, audit_dir};
        for (std::size_t i = 0; i < paths.size(); ++i) {
            for (std::size_t j = 0; j < i; ++j) {
                std::error_code error;
                if (std::filesystem::equivalent(paths[i], paths[j], error) || error) return 2;
            }
        }
    }
    if (!schedule_dir.empty()) {
        if (alert_dir.empty() || event_dir.empty() || ipc_dir.empty() || audit_dir.empty() ||
            (!operational && (index_pending || !ingress_profile.empty() || !device_profile.empty() || !enrollment_dir.empty()))) {
            std::cerr << "knetsentryd: stored detection requires separate existing schedule, alerts, event store, IPC and audit; no ingress or indexing\n";
            return 2;
        }
        const std::array<std::string_view, 5> paths{schedule_dir, alert_dir, event_dir, ipc_dir, audit_dir};
        for (std::size_t i = 0; i < paths.size(); ++i) {
            for (std::size_t j = 0; j < i; ++j) {
                std::error_code error;
                if (std::filesystem::equivalent(paths[i], paths[j], error) || error) { return 2; }
            }
        }
    }
    if ((!expected_raw.empty() || !expected_index.empty()) &&
        (approval_path.empty() || expected_raw.empty() || expected_index.empty())) return 2;
    std::optional<knetsentry::storage::SplitStorageConfig> approved_storage;
    std::vector<std::string> raw_pool, index_pool;
    if (split_requested) {
        if (ipc_dir.empty() || audit_dir.empty() || !event_dir.empty() || !alert_dir.empty() ||
            !alert_access.empty() || !device_profile.empty() || !device_evidence.empty() ||
            !schedule_dir.empty() || operational ||
            (enrollment_dir.empty() != ingress_profile.empty()) || (!ingress_profile.empty() && !index_pending)) return 2;
        try {
            using namespace knetsentry::storage;
            if (personal_storage) {
                if (!independent_locations(std::string(personal_raw), std::string(personal_index))) return 4;
            } else {
                approved_storage = load_approval(std::string(approval_path));
                if (!approved_storage) return 4;
                if (!expected_raw.empty() && (approved_storage->expected_pair.empty() ||
                    approved_storage->raw.path != expected_raw || approved_storage->index.path != expected_index)) return 4;
                approved_storage = resolve_existing_approval(*approved_storage);
                if (!approved_storage) return 4;
            }
            std::error_code scope_error;
            const auto canonical_ipc = std::filesystem::canonical(ipc_dir, scope_error);
            if (scope_error) return 4;
            const auto canonical_audit = std::filesystem::canonical(audit_dir, scope_error);
            if (scope_error || !independent_locations(canonical_ipc.string(), canonical_audit.string()) ||
                std::filesystem::equivalent(canonical_ipc, canonical_audit, scope_error) || scope_error) return 4;
            const std::array<std::string_view, 4> scopes{ipc_dir, audit_dir, enrollment_dir, ingress_profile};
            for (std::size_t i = 0; i < scopes.size(); ++i) {
                if (scopes[i].empty()) continue;
                for (std::size_t j = 0; j < i; ++j) {
                    if (scopes[j].empty()) continue;
                    std::error_code error;
                    const auto a = std::filesystem::canonical(scopes[i], error);
                    if (error) return 4;
                    const auto b = std::filesystem::canonical(scopes[j], error);
                    if (error || !independent_locations(a.string(), b.string()) ||
                        std::filesystem::equivalent(a, b, error) || error) return 4;
                }
            }
            const std::array<std::string, 2> storage_paths = personal_storage
                ? std::array<std::string, 2>{std::string(personal_raw), std::string(personal_index)}
                : std::array<std::string, 2>{approved_storage->raw.path, approved_storage->index.path};
            if (!volumes) for (const auto& location : storage_paths) {
                for (const auto scope : scopes) {
                    if (scope.empty()) continue;
                    std::error_code error;
                    const auto canonical = std::filesystem::canonical(scope, error);
                    if (error || !independent_locations(location, canonical.string()) ||
                        std::filesystem::equivalent(location, scope, error) || error) return 4;
                }
            }
            if (volumes) {
                raw_pool.emplace_back(personal_raw); index_pool.emplace_back(personal_index);
                raw_pool.insert(raw_pool.end(), raw_next.begin(), raw_next.end());
                index_pool.insert(index_pool.end(), index_next.begin(), index_next.end());
                std::vector<std::string> paths{std::string(volume_state)};
                for (const auto* pool : {&raw_pool, &index_pool}) {
                    for (const auto& path : *pool) if (!path.empty()) paths.push_back(path);
                }
                // A missing unused spare must not block reopening retained evidence.
                // Present paths must still be canonical; all selected destinations are
                // validated again by descriptor before any new generation is created.
                std::vector<bool> present;
                for (std::size_t i = 0; i < paths.size(); ++i) {
                    std::error_code error;
                    if (!knetsentry::agent::valid_journal_directory(paths[i])) return 4;
                    const auto named = std::filesystem::symlink_status(paths[i], error);
                    const bool absent = error == std::errc::no_such_file_or_directory ||
                        (!error && named.type() == std::filesystem::file_type::not_found);
                    if (absent) {
                        if (i == 0) return 4;
                        // Check the nearest existing ancestor: do not accept a missing
                        // path reached through a symlink or other noncanonical parent.
                        auto ancestor = std::filesystem::path(paths[i]).parent_path();
                        while (!ancestor.empty()) {
                            error.clear();
                            const auto resolved = std::filesystem::canonical(ancestor, error);
                            if (!error) { if (resolved != ancestor) return 4; break; }
                            if (error != std::errc::no_such_file_or_directory || ancestor == ancestor.root_path()) return 4;
                            ancestor = ancestor.parent_path();
                        }
                    } else {
                        if (error || !std::filesystem::is_directory(named)) return 4;
                        const auto canonical = std::filesystem::canonical(paths[i], error);
                        if (error || canonical.string() != paths[i]) return 4;
                    }
                    present.push_back(!absent);
                    for (std::size_t j = 0; j < i; ++j) {
                        if (!independent_locations(paths[i], paths[j])) return 4;
                        if (present[i] && present[j] && (std::filesystem::equivalent(paths[i], paths[j], error) || error)) return 4;
                    }
                    for (const auto scope : scopes) {
                        if (scope.empty()) continue;
                        const auto other = std::filesystem::canonical(scope, error);
                        if (error || !independent_locations(paths[i], other.string()) ||
                            (present[i] && (std::filesystem::equivalent(paths[i], other, error) || error))) return 4;
                    }
                }
            } else if (personal_storage) approved_storage = personal_storage_locations(std::string(personal_raw), std::string(personal_index));
        } catch (...) { return 4; }
    }
    DiagnosticLogger logger(std::cerr);
    Lifecycle lifecycle;
    AuditLog audit;
    const auto audit_failure = [&]() {
        static_cast<void>(lifecycle.mark_failed());
        std::cerr << "knetsentryd: audit unavailable or incomplete (no fallback)\n";
        return 6;
    };
    if (!audit_dir.empty()) {
        // A file-size limit must become a reported write error, not an
        // unhandled SIGXFSZ that silently terminates the audit owner.
        struct sigaction file_limit{};
        file_limit.sa_handler = SIG_IGN;
        if (sigemptyset(&file_limit.sa_mask) != 0 ||
            sigaction(SIGXFSZ, &file_limit, nullptr) != 0 ||
            ((operational || ((approved_storage || volumes) && index_pending)) && !audit.enable_rotation()) || !audit.open(audit_dir)) { return audit_failure(); }
    }
    const auto fail = [&](int status) {
        return audit.record(AuditEvent::Failed) ? status : audit_failure();
    };
    knetsentry::service::HealthTracker health(!configuration_path.empty());

    // The blocking signal mask is installed before reporting readiness.
    // sigwait synchronously consumes SIGTERM/SIGINT; no signal handler calls
    // C++ code, allocates, or touches streams. No threads are spawned here.
    sigset_t stop_signals{};
    if (sigemptyset(&stop_signals) != 0 ||
        sigaddset(&stop_signals, SIGINT) != 0 ||
        sigaddset(&stop_signals, SIGTERM) != 0 ||
        pthread_sigmask(SIG_BLOCK, &stop_signals, nullptr) != 0) {
        static_cast<void>(lifecycle.mark_failed());
        static_cast<void>(publish(logger, DiagnosticLevel::Error,
            DiagnosticEvent::ManagerFailed, DiagnosticOutcome::Failure));
        return fail(1);
    }

    if (!audit.record(AuditEvent::Starting)) { return audit_failure(); }
    if (!lifecycle.begin_start() ||
        !publish(logger, DiagnosticLevel::Info, DiagnosticEvent::ManagerStarting,
                 DiagnosticOutcome::Started)) {
        static_cast<void>(lifecycle.mark_failed());
        return fail(1);
    }

    // M2.2: if the operator supplied a file it is mandatory and must pass
    // complete validation. Never replace a rejected file with safe defaults.
    // The built-in defaults apply ONLY when no configuration was supplied.
    if (!configuration_path.empty() &&
        !knetsentry::service::load_configuration(configuration_path).ok()) {
        static_cast<void>(lifecycle.mark_failed());
        static_cast<void>(publish(logger, DiagnosticLevel::Error,
            DiagnosticEvent::ManagerFailed, DiagnosticOutcome::Rejected));
        std::cerr << "knetsentryd: configuration rejected (no fallback)\n";
        if (!audit.record(AuditEvent::ConfigRejected)) { return audit_failure(); }
        return fail(4);
    }
    if (!audit.record(configuration_path.empty() ? AuditEvent::ConfigDefault :
                      AuditEvent::ConfigValidated)) { return audit_failure(); }

    // M2.3: local socket is strictly opt-in; bind and validate BEFORE ready.
    // Invalid directories, existing socket entries, and bind errors deny startup.
    std::unique_ptr<knetsentry::storage::SplitStoreOwner> split_store;
    knetsentry::storage::VolumeEventStore* volume_store{};
    if (volumes) {
        try {
            auto owner = std::make_unique<knetsentry::storage::VolumeEventStore>(
                std::string(volume_state), std::move(raw_pool), std::move(index_pool), volume_init,
                knetsentry::storage::StoragePolicy{}, 1024 * 1024, false, std::vector<std::string>{}, true);
            volume_store = owner.get(); split_store = std::move(owner);
        } catch (...) { std::cerr << "knetsentryd: volume storage unavailable (no fallback)\n"; return fail(4); }
        if (!audit.record(AuditEvent::StorageActivated)) return audit_failure();
    } else if (approved_storage) {
        try {
            split_store = std::make_unique<knetsentry::storage::SplitEventStore>(
                *approved_storage, personal_storage ? knetsentry::storage::SplitOpenMode::OpenOrCreate
                                                  : knetsentry::storage::SplitOpenMode::Existing);
        } catch (...) { std::cerr << "knetsentryd: approved split storage unavailable (no fallback)\n"; return fail(4); }
        if (!audit.record(AuditEvent::StorageActivated)) return audit_failure();
        std::cerr << "knetsentryd: approved split store opened; scoped event queries available; detection integration unavailable\n";
    }
    std::unique_ptr<knetsentry::storage::SqliteEventStore> event_store;
    knetsentry::service::ManagerIngress ingress;
    knetsentry::service::ManagerDevice device;
    knetsentry::service::ManagerNetwork network;
    knetsentry::service::LocalIpcServer ipc;
    if (operational && !ipc.enable_operational()) return fail(1);
    if (split_store && (!ipc.set_split_event_store(*split_store) ||
        (index_pending && !ipc.enable_split_index(*split_store)))) return fail(1);
    if (volume_store && !ipc.enable_volume_control(*volume_store, retention)) return fail(1);
    if (!event_dir.empty()) {
        try {
            using namespace knetsentry::storage;
            event_store = std::make_unique<SqliteEventStore>(std::string(event_dir), LegacyIntegrityPolicy::Reject, StoragePolicy{}, StorageOpenMode::ExistingV4);
            if (!ipc.set_event_store(*event_store) ||
                (index_pending && !ipc.enable_pending_index(*event_store))) { return fail(1); }
        } catch (...) { std::cerr << "knetsentryd: event store unavailable (no fallback)\n"; return fail(1); }
    }
    if (!alert_dir.empty()) {
        try {
            auto policy = knetsentry::service::load_alert_profile(alert_dir);
            if (!policy || !ipc.set_alert_scope(std::move(*policy),alert_dir,alert_access == "ack")) { return fail(1); }
        } catch (...) { return fail(1); }
    }
    if (!schedule_dir.empty()) {
        try {
            if (!ipc.enable_stored_detection(schedule_dir, event_dir, audit_dir)) { return fail(1); }
        } catch (...) { return fail(1); }
    }
    if (!ipc_dir.empty() && !ipc.open(ipc_dir, stop_signals)) {
        static_cast<void>(lifecycle.mark_failed());
        static_cast<void>(publish(logger, DiagnosticLevel::Error,
            DiagnosticEvent::ManagerFailed, DiagnosticOutcome::Rejected));
        std::cerr << "knetsentryd: local IPC unavailable (no fallback)\n";
        if (!audit.record(AuditEvent::IpcRejected)) { return audit_failure(); }
        return fail(5);
    }

    if (!enrollment_dir.empty() && (ipc_dir.empty() || !ipc.set_enrollment_directory(enrollment_dir))) {
        static_cast<void>(lifecycle.mark_failed());
        std::cerr << "knetsentryd: enrollment directory rejected (no fallback)\n";
        return fail(5);
    }
    if (!ipc_dir.empty() && !audit.record(AuditEvent::IpcReady)) { return audit_failure(); }

    if (!ingress_profile.empty()) {
        if (split_store) {
            if (!ingress.start(ingress_profile, enrollment_dir, *split_store, audit)) return fail(5);
        } else if (!event_store || !ingress.start(ingress_profile, enrollment_dir, *event_store, audit)) { return fail(5); }
        if (!ipc.set_ingress(ingress)) { return fail(5); }
    }

    if (!device_profile.empty() && (!device.start(device_profile, device_evidence, audit) || !ipc.set_device(device))) {
        return fail(5);
    }

    if (network_requested && (!split_store || !network.start(network_helper, *network_binding, *split_store, audit))) return fail(5);
    if (discovery_binding && (!split_store || !network.start_discovery(*discovery_binding, *split_store, audit))) return fail(5);
    if ((network_requested || discovery_binding) && !ipc.set_network(network)) return fail(5);

    // Readiness means lifecycle operation and optional local IPC/store access;
    // explicitly enabled indexing is local only, not monitoring or network authority.
    if (!lifecycle.mark_ready()) { return fail(1); }
    if (!audit.record(AuditEvent::Ready)) { return audit_failure(); }
    if (!publish(logger, DiagnosticLevel::Info, DiagnosticEvent::ManagerReady,
                 DiagnosticOutcome::Success)) {
        static_cast<void>(lifecycle.mark_failed());
        static_cast<void>(publish(logger, DiagnosticLevel::Error,
            DiagnosticEvent::ManagerFailed, DiagnosticOutcome::Failure));
        return fail(1);
    }

    int received = 0;
    const bool completed = ipc_dir.empty()
        ? (sigwait(&stop_signals, &received) == 0 &&
           (received == SIGINT || received == SIGTERM))
        : ipc.serve(lifecycle, health, audit);
    ingress.stop();
    device.stop();
    if (!network.stop()) return audit_failure();
    if (!audit.ok()) { return audit_failure(); }
    if (!completed) {
        static_cast<void>(lifecycle.mark_failed());
        static_cast<void>(publish(logger, DiagnosticLevel::Error,
            DiagnosticEvent::ManagerFailed, DiagnosticOutcome::Failure));
        return fail(1);
    }
    if (!lifecycle.request_stop()) { return fail(1); }
    if (!audit.record(AuditEvent::Stopping)) { return audit_failure(); }
    if (!publish(logger, DiagnosticLevel::Info, DiagnosticEvent::ManagerStopping,
                 DiagnosticOutcome::Started)) {
        static_cast<void>(lifecycle.mark_failed());
        return fail(1);
    }
    if (!lifecycle.complete_stop()) { return fail(1); }
    if (!audit.record(AuditEvent::Stopped)) { return audit_failure(); }
    if (!publish(logger, DiagnosticLevel::Info, DiagnosticEvent::ManagerStopped,
                 DiagnosticOutcome::Success)) {
        static_cast<void>(lifecycle.mark_failed());
        return fail(1);
    }
    return 0;
}
} // namespace

int main(int argc, char* argv[]) {
    if (argc == 2 && std::string_view(argv[1]) == "--version") {
        std::cout << "KnetSentry manager " << knetsentry::core::project_version() << '\n';
        return 0;
    }
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << "Usage: knetsentryd [--help|--version|--config ABS_PATH|--check-config ABS_PATH|--ipc-dir ABS_DIR|--audit-dir ABS_DIR|--enrollment-dir ABS_DIR|--event-store-dir ABS_DIR|--alert-dir ABS_DIR|--alert-access read|ack|--index-pending yes|--ingress-profile ABS_DIR|--device-profile ABS_DIR|--device-evidence-dir ABS_DIR|--schedule-dir ABS_DIR|--operational yes]\n"
                     "Storage: --describe-storage-pair RAW INDEX; --initialize-approved-storage ABS_FILE; --approved-storage-file ABS_FILE with separate IPC and audit; optional --index-pending yes and explicit ingress profile/registry.\n"
                     "--describe-existing-storage-pair RAW INDEX: propose pair-pinned KSA2 approval.\n"
                     "--expected-storage-raw PATH --expected-storage-index PATH: require matching KSA2 approval.\n"
                     "Personal storage: --storage-raw PATH --storage-index PATH with separate IPC and audit. Creates an empty pair or reopens an existing pair as the current user.\n"
                     "Volume storage: --storage-volume-state ABS_DIR with personal storage and --index-pending yes; --storage-volume-init yes only for first initialization. Repeat --storage-raw-next PATH or --storage-index-next PATH for additional slots (use - for empty).\n"
                     "LAN discovery: --lan-discovery IFACE:INDEX:IPV4_NUMERIC:MASK_NUMERIC@PORT[,PORT-RANGE...] or append +IPV6_PREFIX before @ and @SOURCE;TARGET[,TARGET...] (or @SOURCE;auto) after the ports. Explicit bounded TCP job, no application writes.\n"
                     "LAN metadata: --lan-sensor ABS_REVIEWED_HELPER --lan-scope [mirror:]IFACE:INDEX:IPV4_NUMERIC:MASK_NUMERIC[,SCOPE...] (up to four interfaces; session-only, split storage and indexing required).\n"
                     "Volume retention: --retention-policy REV:RAW_DAYS:INDEX_DAYS:RAW_PRESSURE_DAYS:INDEX_PRESSURE_DAYS:FREE_PERCENT (explicit opt-in, zero disables trigger).\n"
                     "Run options may be combined once each; audit requires a fresh private directory.\n"
                     "Foreground-only, unprivileged lifecycle foundation.\n"
                     "Explicit pending indexing requires existing event store, IPC and audit; incompatible with alert scope unless --operational yes is explicitly approved.\n"
                     "Stop with SIGTERM or SIGINT; remote ingress disabled unless explicitly configured.\n";
        return 0;
    }
    if (argc == 3 && std::string_view(argv[1]) == "--check-config") {
        if (!knetsentry::service::load_configuration(argv[2]).ok()) {
            std::cerr << "knetsentryd: configuration rejected (no fallback)\n";
            return 4;
        }
        std::cout << "KnetSentry configuration schema v1: valid (lifecycle only)\n";
        return 0;
    }
    if (argc == 4 && (std::string_view(argv[1]) == "--describe-storage-pair" ||
                      std::string_view(argv[1]) == "--describe-existing-storage-pair")) {
        if (geteuid() == 0) return 3;
        try {
            using namespace knetsentry::storage;
            if (!independent_locations(argv[2], argv[3])) return 2;
            SplitStorageConfig config{inspect_storage_location(argv[2]), inspect_storage_location(argv[3])};
            if (std::string_view(argv[1]) == "--describe-existing-storage-pair") {
                const SplitEventStore store(config, SplitOpenMode::Existing);
                config.expected_pair = store.pair_id();
            }
            const auto encoded = encode_approval(config);
            if (!decode_approval(encoded)) return 4;
            std::cout << encoded;
            return std::cout.good() ? 0 : 4;
        } catch (...) { return 4; }
    }
    if (argc == 3 && std::string_view(argv[1]) == "--initialize-approved-storage") {
        if (geteuid() == 0) return 3;
        try {
            using namespace knetsentry::storage;
            const auto config = load_approval(argv[2]);
            if (!config || !config->expected_pair.empty()) return 4;
            const SplitEventStore store(*config, SplitOpenMode::CreateNew);
            std::cout << "Approved split store initialized (no monitoring or ingestion enabled)\n";
            return 0;
        } catch (...) { std::cerr << "knetsentryd: initialization refused (no fallback)\n"; return 4; }
    }
    std::string_view approval_path, expected_raw, expected_index, personal_raw, personal_index, volume_state;
    bool volume_init = false;
    std::optional<knetsentry::storage::OperationalRetentionPolicy> retention;
    std::vector<std::string> raw_next, index_next;
    std::string_view config_path;
    std::string_view ipc_dir;
    std::string_view audit_dir;
    std::string_view enrollment_dir;
    std::string_view event_dir;
    std::string_view alert_dir, alert_access;
    bool index_pending = false;
    std::string_view ingress_profile;
    std::string_view device_profile, device_evidence;
    std::string_view schedule_dir, network_helper, network_scope, discovery_scope;
    bool operational = false;
    if (argc <= 555 && argc % 2 == 1) {
        bool valid = true;
        for (int i = 1; i < argc; i += 2) {
            const std::string_view option(argv[i]);
            const std::string_view value(argv[i + 1]);
            if (value.empty()) { valid = false; break; }
            if (option == "--operational" && !operational && value == "yes") { operational = true; }
            else if (option == "--storage-raw" && personal_raw.empty()) { personal_raw = value; }
            else if (option == "--storage-index" && personal_index.empty()) { personal_index = value; }
            else if (option == "--storage-volume-state" && volume_state.empty()) { volume_state = value; }
            else if (option == "--retention-policy" && !retention) {
                retention = knetsentry::storage::decode_retention_policy(value);
                if (!retention || retention->revision == 0) { valid = false; break; }
            }
            else if (option == "--storage-volume-init" && !volume_init && value == "yes") { volume_init = true; }
            else if (option == "--storage-raw-next" && raw_next.size() < 127) { raw_next.emplace_back(value == "-" ? std::string_view{} : value); }
            else if (option == "--storage-index-next" && index_next.size() < 127) { index_next.emplace_back(value == "-" ? std::string_view{} : value); }
            else if (option == "--approved-storage-file" && approval_path.empty()) { approval_path = value; }
            else if (option == "--expected-storage-raw" && expected_raw.empty()) { expected_raw = value; }
            else if (option == "--expected-storage-index" && expected_index.empty()) { expected_index = value; }
            else if (option == "--config" && config_path.empty()) { config_path = value; }
            else if (option == "--ipc-dir" && ipc_dir.empty()) { ipc_dir = value; }
            else if (option == "--audit-dir" && audit_dir.empty()) { audit_dir = value; }
            else if (option == "--enrollment-dir" && enrollment_dir.empty()) { enrollment_dir = value; }
            else if (option == "--event-store-dir" && event_dir.empty()) { event_dir = value; }
            else if (option == "--alert-dir" && alert_dir.empty()) { alert_dir = value; }
            else if (option == "--alert-access" && alert_access.empty()) { alert_access = value; }
            else if (option == "--index-pending" && !index_pending && value == "yes") { index_pending = true; }
            else if (option == "--ingress-profile" && ingress_profile.empty()) { ingress_profile = value; }
            else if (option == "--device-profile" && device_profile.empty()) { device_profile = value; }
            else if (option == "--device-evidence-dir" && device_evidence.empty()) { device_evidence = value; }
            else if (option == "--schedule-dir" && schedule_dir.empty()) { schedule_dir = value; }
            else if (option == "--lan-sensor" && network_helper.empty()) { network_helper = value; }
            else if (option == "--lan-scope" && network_scope.empty()) { network_scope = value; }
            else if (option == "--lan-discovery" && discovery_scope.empty()) { discovery_scope = value; }
            else { valid = false; break; }
        }
        if (valid) { return run(config_path, ipc_dir, audit_dir, enrollment_dir, event_dir, alert_dir, alert_access, index_pending, ingress_profile, device_profile, device_evidence, schedule_dir, operational, approval_path, expected_raw, expected_index, personal_raw, personal_index, volume_state, volume_init, std::move(raw_next), std::move(index_next), retention.value_or(knetsentry::storage::OperationalRetentionPolicy{}), network_helper, network_scope, discovery_scope); }
    }
    std::cerr << "knetsentryd: unsupported argument (see --help)\n";
    return 2;
}
