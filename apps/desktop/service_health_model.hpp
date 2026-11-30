// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include "knetsentry/service/health_client.hpp"
#include "knetsentry/agent/telemetry_status.hpp"

#include <QByteArray>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QtQmlIntegration/qqmlintegration.h>

namespace knetsentry::desktop {

// Read-only presentation model. QML cannot create a client, change its
// endpoint, issue arbitrary requests or refresh outside the fixed cadence.
class ServiceHealthModel : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("The desktop owns the service health model")
    Q_PROPERTY(QString status READ status NOTIFY changed FINAL)
    Q_PROPERTY(bool operationalHealthEnabled READ operationalHealthEnabled CONSTANT FINAL)
    Q_PROPERTY(QString operationalStatus READ operationalStatus NOTIFY changed FINAL)
    Q_PROPERTY(QString components READ components NOTIFY changed FINAL)
    Q_PROPERTY(QString resources READ resources NOTIFY changed FINAL)
    Q_PROPERTY(QString errors READ errors NOTIFY changed FINAL)
    Q_PROPERTY(bool available READ available NOTIFY changed FINAL)
    Q_PROPERTY(QString scopeState READ scopeState NOTIFY changed FINAL)
    Q_PROPERTY(QString scopeNetworks READ scopeNetworks NOTIFY changed FINAL)
    Q_PROPERTY(QString scopeInterfaces READ scopeInterfaces NOTIFY changed FINAL)
    Q_PROPERTY(QString scopeDenials READ scopeDenials NOTIFY changed FINAL)
    Q_PROPERTY(QString agentRegistryStatus READ agentRegistryStatus NOTIFY changed FINAL)
    Q_PROPERTY(QString dashboardRegistry READ dashboardRegistry NOTIFY changed FINAL)
    Q_PROPERTY(QString approvedAgents READ approvedAgents NOTIFY changed FINAL)
    Q_PROPERTY(bool relationshipRegistryReady READ relationshipRegistryReady NOTIFY changed FINAL)
    Q_PROPERTY(QStringList approvedIdentityIds READ approvedIdentityIds NOTIFY changed FINAL)
    Q_PROPERTY(QStringList revokedIdentityIds READ revokedIdentityIds NOTIFY changed FINAL)
    Q_PROPERTY(QString revokedAgents READ revokedAgents NOTIFY changed FINAL)
    Q_PROPERTY(QString telemetryStatus READ telemetryStatus NOTIFY telemetryChanged FINAL)
    Q_PROPERTY(QString telemetryCollector READ telemetryCollector NOTIFY telemetryChanged FINAL)
    Q_PROPERTY(QString telemetryHealth READ telemetryHealth NOTIFY telemetryChanged FINAL)
    Q_PROPERTY(QString telemetryRate READ telemetryRate NOTIFY telemetryChanged FINAL)
    Q_PROPERTY(QString telemetryQueue READ telemetryQueue NOTIFY telemetryChanged FINAL)
    Q_PROPERTY(QString telemetryFailure READ telemetryFailure NOTIFY telemetryChanged FINAL)
public:
    explicit ServiceHealthModel(const QString& directory, QObject* parent = nullptr);
    [[nodiscard]] QString status() const;
    [[nodiscard]] QString operationalStatus() const;
    [[nodiscard]] bool operationalHealthEnabled() const noexcept { return operational_enabled_; }
    void enableOperationalHealth() noexcept { operational_enabled_ = true; }
    [[nodiscard]] QString components() const;
    [[nodiscard]] QString resources() const;
    [[nodiscard]] QString errors() const;
    [[nodiscard]] bool available() const noexcept;
    [[nodiscard]] QString scopeState() const;
    [[nodiscard]] QString scopeNetworks() const;
    [[nodiscard]] QString scopeInterfaces() const;
    [[nodiscard]] QString scopeDenials() const;
    [[nodiscard]] QString agentRegistryStatus() const;
    [[nodiscard]] QString dashboardRegistry() const;
    [[nodiscard]] QString approvedAgents() const;
    [[nodiscard]] QString revokedAgents() const;
    [[nodiscard]] bool relationshipRegistryReady() const noexcept;
    [[nodiscard]] QStringList approvedIdentityIds() const;
    [[nodiscard]] QStringList revokedIdentityIds() const;
    [[nodiscard]] QString telemetryStatus() const;
    [[nodiscard]] QString telemetryCollector() const;
    [[nodiscard]] QString telemetryHealth() const;
    [[nodiscard]] QString telemetryRate() const;
    [[nodiscard]] QString telemetryQueue() const;
    [[nodiscard]] QString telemetryFailure() const;
    bool attachTelemetry(int fd);
    void start();
    void setDirectory(const QString& directory);
    [[nodiscard]] service::HealthQueryState queryState() const noexcept;
    // C++ only: periodic refresh and deterministic test orchestration.
    void refresh();
Q_SIGNALS:
    void changed();
    void telemetryChanged();
private:
    void advance();
    QByteArray directory_;
    service::HealthClient client_;
    service::HealthClient agent_client_;
    service::HealthClient operational_client_;
    bool operational_enabled_{};
    QTimer refresh_timer_;
    QTimer exchange_timer_;
    agent::StatusReader telemetry_reader_;
    QTimer telemetry_timer_;
};

} // namespace knetsentry::desktop
