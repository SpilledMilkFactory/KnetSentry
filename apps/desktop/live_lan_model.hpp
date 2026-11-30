// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include "knetsentry/core/live_lan.hpp"
#include "knetsentry/core/linux_topology.hpp"
#include <knetsentry/storage/live_evidence_worker.hpp>
#include <knetsentry/detection/live_detection.hpp>

#include <QElapsedTimer>
#include <QObject>
#include <QProcess>
#include <QStringList>
#include <QTimer>
#include <QtQmlIntegration/qqmlintegration.h>
#include <memory>

namespace knetsentry::desktop {
class LiveLanModel : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Desktop-owned local observation session")
    Q_PROPERTY(bool sessionEnabled READ sessionEnabled CONSTANT FINAL)
    Q_PROPERTY(bool ready READ ready NOTIFY changed FINAL)
    Q_PROPERTY(bool active READ active NOTIFY changed FINAL)
    Q_PROPERTY(QStringList choices READ choices NOTIFY changed FINAL)
    Q_PROPERTY(QString summary READ summary NOTIFY changed FINAL)
    Q_PROPERTY(QString details READ details NOTIFY changed FINAL)
    Q_PROPERTY(QString evidenceSummary READ evidenceSummary NOTIFY changed FINAL)
    Q_PROPERTY(QString detectionSummary READ detectionSummary NOTIFY changed FINAL)
    Q_PROPERTY(bool detectionAttention READ detectionAttention NOTIFY changed FINAL)
    Q_PROPERTY(bool canAcknowledgeKernel READ canAcknowledgeKernel NOTIFY changed FINAL)
    Q_PROPERTY(bool canAcknowledgePassive READ canAcknowledgePassive NOTIFY changed FINAL)
    Q_PROPERTY(bool relationshipsAvailable READ relationshipsAvailable NOTIFY changed FINAL)
    Q_PROPERTY(int cachedNeighborCount READ cachedNeighborCount NOTIFY changed FINAL)
    Q_PROPERTY(int scopedTcpCount READ scopedTcpCount NOTIFY changed FINAL)
    Q_PROPERTY(QString relationshipScope READ relationshipScope NOTIFY changed FINAL)
    Q_PROPERTY(QStringList cachedAddresses READ cachedAddresses NOTIFY changed FINAL)
    Q_PROPERTY(QString passiveSummary READ passiveSummary NOTIFY changed FINAL)
public:
    explicit LiveLanModel(bool enabled);
    [[nodiscard]] bool sessionEnabled() const noexcept { return enabled_; }
    [[nodiscard]] bool ready() const noexcept { return ready_; }
    [[nodiscard]] bool active() const noexcept { return binding_.has_value(); }
    [[nodiscard]] QStringList choices() const { return choices_; }
    [[nodiscard]] QString summary() const { return summary_; }
    [[nodiscard]] QString details() const { return details_; }
    [[nodiscard]] QString passiveSummary() const { return passive_summary_; }
    [[nodiscard]] QString evidenceSummary() const { return evidence_summary_; }
    [[nodiscard]] QString detectionSummary() const;
    [[nodiscard]] bool detectionAttention() const noexcept;
    [[nodiscard]] bool relationshipsAvailable() const noexcept { return active() && relationships_.has_value(); }
    [[nodiscard]] int cachedNeighborCount() const noexcept;
    [[nodiscard]] int scopedTcpCount() const noexcept;
    [[nodiscard]] QString relationshipScope() const;
    [[nodiscard]] QStringList cachedAddresses() const;
    void setManagerReady(bool ready);
    Q_INVOKABLE void refreshChoices();
    Q_INVOKABLE void approve(int selection, bool passive_requested, bool evidence_requested);
    Q_INVOKABLE void stop();
    [[nodiscard]] bool canAcknowledgeKernel() const noexcept;
    [[nodiscard]] bool canAcknowledgePassive() const noexcept;
    Q_INVOKABLE void acknowledgeReview(bool passive);
Q_SIGNALS:
    void changed();
private:
    void sample();
    void startEvidence();
    void pollEvidence();
    void stopEvidence(const QString& reason);
    bool queueReview(const storage::live::ReviewCommand& command);
    struct ReviewSlot {
        std::uint64_t activation{};
        std::optional<storage::live::ReviewRecord> durable;
        bool acknowledging{}, recovering{};
    };
    ReviewSlot kernel_review_, passive_review_;
    void withdrawPassiveEvidence();
    void startPassive();
    void stopPassive();
    void updatePassive();
    void clear(const QString& reason);
    const bool enabled_;
    bool ready_{false};
    std::vector<core::live_lan::Binding> candidates_;
    QStringList choices_;
    std::optional<core::live_lan::Binding> binding_;
    std::unique_ptr<core::LinuxTopology> topology_;
    std::optional<core::live_lan::RelationshipSnapshot> relationships_;
    std::optional<core::live_lan::Counters> previous_;
    QElapsedTimer elapsed_;
    QTimer timer_;
    QString summary_;
    QString details_;
    QProcess passive_process_;
    QElapsedTimer passive_elapsed_;
    QByteArray passive_pending_;
    bool passive_requested_{false};
    QString passive_summary_;
    std::unique_ptr<storage::live::EvidenceWorker> evidence_;
    QTimer evidence_timer_;
    bool evidence_accepting_{false};
    std::size_t evidence_pending_{};
    QString evidence_summary_;
    std::unique_ptr<detection::live::SessionDetector> detector_;
};
} // namespace knetsentry::desktop
