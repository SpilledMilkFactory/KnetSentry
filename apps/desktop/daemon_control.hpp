// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include "service_health_model.hpp"

#include <QElapsedTimer>
#include <QProcess>
#include <QStringList>
#include <QTemporaryDir>
#include <memory>
#include <cstdint>

namespace knetsentry::desktop {

// Only the desktop-owned child is controllable; no PID discovery or systemd.
class DaemonControl : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("The desktop owns daemon control")
    Q_PROPERTY(int tone READ tone NOTIFY changed FINAL)
    Q_PROPERTY(QString status READ status NOTIFY changed FINAL)
    Q_PROPERTY(bool pulse READ pulse NOTIFY changed FINAL)
    Q_PROPERTY(bool canStart READ canStart NOTIFY changed FINAL)
    Q_PROPERTY(bool canStop READ canStop NOTIFY changed FINAL)
public:
    DaemonControl(ServiceHealthModel& health, bool external, const QString& program);
    ~DaemonControl() override;
    [[nodiscard]] int tone() const;
    [[nodiscard]] QString status() const;
    [[nodiscard]] bool pulse() const noexcept { return pulse_; }
    [[nodiscard]] bool canStart() const;
    [[nodiscard]] bool canStop() const;
    // C++ only: ordinary same-user storage; no privileged approval.
    void configureNetwork(const QString& helper, const QString& scope);
    void configureDiscovery(const QString& scope);
    void configureStorage(const QString& auditRoot);
    void configureVolumeStorage();
    void configureRetention(const QString& policy);
    void configureIngress(const QString& profile, const QString& registry);
    void setStoragePools(QStringList raw, QStringList index);
    void requestPrimary(bool raw, int slot);
    [[nodiscard]] bool volumeMode() const noexcept { return volume_mode_; }
    [[nodiscard]] int activeRawSlot() const noexcept { return active_raw_; }
    [[nodiscard]] int activeIndexSlot() const noexcept { return active_index_; }
    [[nodiscard]] bool volumeReady() const noexcept { return active_raw_ >= 0 && active_index_ >= 0 && !volume_busy_ && !volume_degraded_; }
    [[nodiscard]] QString volumeStatus() const { return volume_status_; }
    void setStorageSelection(const QString& raw, const QString& index);
    void applyStorageSelection(const QString& raw, const QString& index);
    [[nodiscard]] QString approvedQueryDirectory() const;
    // C++ only: normal application exit, also used by the destructor.
    [[nodiscard]] bool shutdown();
    Q_INVOKABLE void startManager();
    Q_INVOKABLE void stopManager();
Q_SIGNALS:
    void changed();
    void volumeChanged();
    void primaryChanged(bool raw, int slot);
    void storageAvailabilityChanged(bool degraded);
private:
    friend class DaemonControlTest;
    enum class Phase { Idle, Stopped, Starting, Running, Stopping, Failed };
    void healthChanged();
    void finished(int code, QProcess::ExitStatus status);
    void tick();
    void pollVolumes();
    void advanceVolumes();
    void resetVolumes();
    [[nodiscard]] bool removeEmptyDirectory();
    ServiceHealthModel& health_;
    const bool external_;
    const QString program_;
    std::unique_ptr<QTemporaryDir> directory_;
    QProcess child_;
    QString network_helper_, network_scope_, discovery_scope_;
    QString audit_root_, selected_raw_, selected_index_, ingress_profile_, ingress_registry_;
    bool storage_requested_{false}, storage_child_{false}, storage_restart_{false};
    bool volume_mode_{false}, volume_busy_{false}, volume_rotation_{false}, volume_degraded_{false};
    int active_raw_{-1}, active_index_{-1}, last_raw_{-1}, last_index_{-1};
    std::int64_t volume_cursor_{-1};
    QStringList raw_pool_, index_pool_;
    QString volume_status_, retention_policy_;
    service::HealthClient volume_client_;
    QTimer volume_poll_, volume_exchange_;
    QTimer transition_;
    QTimer pulse_timer_;
    QElapsedTimer deadline_;
    Phase phase_{Phase::Idle};
    bool pulse_{false};
    bool timed_out_{false};
    bool shutting_down_{false};
    bool shutdown_clean_{true};
};
} // namespace knetsentry::desktop
