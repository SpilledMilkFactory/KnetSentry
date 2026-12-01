// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include "service_health_model.hpp"

#include <QElapsedTimer>
#include <QProcess>
#include <QTemporaryDir>
#include <memory>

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
    // C++ only, enabled for ordinary graphical sessions. The root-published
    // approval, not this selection, authorizes the child to open evidence.
    void configureStorage(const QString& approval, const QString& auditRoot);
    void setStorageSelection(const QString& raw, const QString& index);
    [[nodiscard]] QString approvedQueryDirectory() const;
    // C++ only: normal application exit, also used by the destructor.
    [[nodiscard]] bool shutdown();
    Q_INVOKABLE void startManager();
    Q_INVOKABLE void stopManager();
Q_SIGNALS:
    void changed();
private:
    friend class DaemonControlTest;
    enum class Phase { Idle, Stopped, Starting, Running, Stopping, Failed };
    void healthChanged();
    void finished(int code, QProcess::ExitStatus status);
    void tick();
    [[nodiscard]] bool removeEmptyDirectory();
    ServiceHealthModel& health_;
    const bool external_;
    const QString program_;
    std::unique_ptr<QTemporaryDir> directory_;
    QProcess child_;
    QString approval_, audit_root_, selected_raw_, selected_index_;
    bool storage_requested_{false}, storage_child_{false};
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
