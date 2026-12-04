// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <QObject>
#include <QByteArray>
#include <QProcess>
#include <QStringList>
#include <QVariant>
#include <vector>
#include <QTimer>
#include <QUrl>
#include <QtQmlIntegration/qqmlintegration.h>
#include "storage_preview.hpp"
#include <array>
#include <knetsentry/storage/retention_policy.hpp>

namespace knetsentry::desktop {
class StoragePreviewModel : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Desktop owns the storage preview")
    Q_PROPERTY(QVariantList rawSlotStates READ rawSlotStates NOTIFY changed FINAL)
    Q_PROPERTY(QVariantList indexSlotStates READ indexSlotStates NOTIFY changed FINAL)
    Q_PROPERTY(int selectedRawSlot READ selectedRawSlot NOTIFY changed FINAL)
    Q_PROPERTY(int selectedIndexSlot READ selectedIndexSlot NOTIFY changed FINAL)
    Q_PROPERTY(int preferredRawSlot READ preferredRawSlot NOTIFY changed FINAL)
    Q_PROPERTY(int preferredIndexSlot READ preferredIndexSlot NOTIFY changed FINAL)
    Q_PROPERTY(bool volumeMode READ volumeMode NOTIFY changed FINAL)
    Q_PROPERTY(bool volumeReady READ volumeReady NOTIFY changed FINAL)
    Q_PROPERTY(QString volumeStatus READ volumeStatus NOTIFY changed FINAL)
    Q_PROPERTY(QString volumeNotice READ volumeNotice NOTIFY capacityChanged FINAL)
    Q_PROPERTY(bool retentionEditable READ retentionEditable NOTIFY changed FINAL)
    Q_PROPERTY(int rawRetentionDays READ rawRetentionDays NOTIFY retentionChanged FINAL)
    Q_PROPERTY(int indexRetentionDays READ indexRetentionDays NOTIFY retentionChanged FINAL)
    Q_PROPERTY(int rawPressureDays READ rawPressureDays NOTIFY retentionChanged FINAL)
    Q_PROPERTY(int indexPressureDays READ indexPressureDays NOTIFY retentionChanged FINAL)
    Q_PROPERTY(int retentionFreePercent READ retentionFreePercent NOTIFY retentionChanged FINAL)
    Q_PROPERTY(QString retentionNotice READ retentionNotice NOTIFY retentionChanged FINAL)
    Q_PROPERTY(bool busy READ busy NOTIFY changed FINAL)
    Q_PROPERTY(QString status READ status NOTIFY changed FINAL)
    Q_PROPERTY(int rawState READ rawState NOTIFY changed FINAL)
    Q_PROPERTY(int indexState READ indexState NOTIFY changed FINAL)
    Q_PROPERTY(QString rawPath READ rawPath NOTIFY changed FINAL)
    Q_PROPERTY(QString indexPath READ indexPath NOTIFY changed FINAL)
    Q_PROPERTY(QString savedRaw READ savedRaw NOTIFY changed FINAL)
    Q_PROPERTY(QString savedIndex READ savedIndex NOTIFY changed FINAL)
    Q_PROPERTY(QString saveStatus READ saveStatus NOTIFY changed FINAL)
    Q_PROPERTY(QString rawCapacity READ rawCapacity NOTIFY capacityChanged FINAL)
    Q_PROPERTY(QString indexCapacity READ indexCapacity NOTIFY capacityChanged FINAL)
    Q_PROPERTY(QString capacityWarning READ capacityWarning NOTIFY capacityChanged FINAL)
    Q_PROPERTY(bool capacityCritical READ capacityCritical NOTIFY capacityChanged FINAL)
public:
    explicit StoragePreviewModel(bool persistent = false, bool nativePicker = false, QObject* parent = nullptr);
    ~StoragePreviewModel() override;
    [[nodiscard]] bool busy() const { return workerActive_ || pickerActive_; }
    [[nodiscard]] QString status() const { return status_; }
    // 0 empty, 1 validating, 2 valid, 3 invalid.
    [[nodiscard]] int rawState() const { return selectedSlot(0).state; }
    [[nodiscard]] int indexState() const { return selectedSlot(1).state; }
    [[nodiscard]] QString rawPath() const { return selectedSlot(0).path; }
    [[nodiscard]] QString indexPath() const { return selectedSlot(1).path; }
    [[nodiscard]] QString savedRaw() const { return slots_[0].front().saved; }
    [[nodiscard]] QString savedIndex() const { return slots_[1].front().saved; }
    [[nodiscard]] QString saveStatus() const { return saveStatus_; }
    [[nodiscard]] QString rawCapacity() const { return capacityText(0); }
    [[nodiscard]] QString indexCapacity() const { return capacityText(1); }
    [[nodiscard]] QString capacityWarning() const;
    [[nodiscard]] bool capacityCritical() const;
    [[nodiscard]] QVariantList rawSlotStates() const { return slotStates(0); }
    [[nodiscard]] QVariantList indexSlotStates() const { return slotStates(1); }
    [[nodiscard]] int selectedRawSlot() const { return static_cast<int>(selected_[0]); }
    [[nodiscard]] int selectedIndexSlot() const { return static_cast<int>(selected_[1]); }
    [[nodiscard]] bool volumeMode() const noexcept { return volume_mode_; }
    [[nodiscard]] bool volumeReady() const noexcept { return volume_ready_; }
    [[nodiscard]] QString volumeStatus() const { return volume_status_; }
    [[nodiscard]] QString volumeNotice() const { return volume_notice_; }
    void recordPrimaryNotice(bool raw, int slot);
    [[nodiscard]] QStringList savedPool(bool raw) const;
    void setVolumeState(bool mode, bool ready, int raw, int index, const QString& status);
    [[nodiscard]] int preferredRawSlot() const { return volume_mode_ ? active_raw_ : static_cast<int>(preferred_[0]); }
    [[nodiscard]] int preferredIndexSlot() const { return volume_mode_ ? active_index_ : static_cast<int>(preferred_[1]); }
    [[nodiscard]] bool retentionEditable() const noexcept { return retention_editable_ && volume_mode_ && !busy() && !configRoot_.isEmpty(); }
    [[nodiscard]] int rawRetentionDays() const noexcept { return static_cast<int>(retention_policy_.raw_days); }
    [[nodiscard]] int indexRetentionDays() const noexcept { return static_cast<int>(retention_policy_.index_days); }
    [[nodiscard]] int rawPressureDays() const noexcept { return static_cast<int>(retention_policy_.raw_pressure_days); }
    [[nodiscard]] int indexPressureDays() const noexcept { return static_cast<int>(retention_policy_.index_pressure_days); }
    [[nodiscard]] int retentionFreePercent() const noexcept { return static_cast<int>(retention_policy_.free_percent); }
    [[nodiscard]] QString retentionNotice() const { return retention_notice_; }
    [[nodiscard]] QString retentionPolicyArgument() const;
    void setRetentionEditable(bool enabled);
    Q_INVOKABLE bool saveRetentionPolicy(int raw, int index, int rawPressure, int indexPressure, int freePercent, bool confirmed);
    Q_INVOKABLE void preferSelectedSlot(bool rawRole);
    Q_INVOKABLE void selectSlot(bool rawRole, int number);
    Q_INVOKABLE void addSlot(bool rawRole);
    Q_INVOKABLE void setCapacityVisible(bool visible);
    Q_INVOKABLE bool browseNative(bool rawRole);
    Q_INVOKABLE QString localDirectory(const QUrl& url) const;
    // Fixed, non-sensitive outcome for the explicit integration self-test.
    [[nodiscard]] const char* completionCode() const { return completionCode_; }
    Q_INVOKABLE void inspect(const QString& path, bool rawRole);
Q_SIGNALS:
    void changed();
    void capacityChanged();
    void retentionChanged();
    void primaryRequested(bool raw, int slot);
    // Fixed role, slot number and state only; never a filesystem path or evidence.
    void storageNotice(bool rawRole, int number, int pressure);
private:
    storage::OperationalRetentionPolicy retention_policy_{};
    QString retention_notice_;
    bool retention_editable_{};
    bool volume_mode_{false}, volume_ready_{false};
    int active_raw_{-1}, active_index_{-1};
    QString volume_status_, volume_notice_;
    QTimer volume_notice_timer_;
    enum class Operation { None, Raw, Index };
    struct Slot {
        QString saved, path;
        int state{0};
        bool restore{false};
        QString capacityPath;
        std::optional<storage_preview::Capacity> capacity;
        bool capacityFailed{false};
        int lastNotice{0};
    };
    struct SlotRef { std::size_t role{}, number{}; };
    std::array<std::vector<Slot>, 2> slots_{std::vector<Slot>(1), std::vector<Slot>(1)};
    std::array<std::size_t, 2> selected_{}, preferred_{};
    [[nodiscard]] Slot& slot(SlotRef ref) { return slots_[ref.role][ref.number]; }
    [[nodiscard]] const Slot& selectedSlot(std::size_t role) const { return slots_[role][selected_[role]]; }
    [[nodiscard]] QVariantList slotStates(std::size_t role) const;
    bool persist(SlotRef ref, const QString& path);
    [[nodiscard]] bool independentOfOthers(SlotRef ref, const QString& path) const;
    void start(Operation operation, std::size_t number, const QString& path, bool restoring = false);
    void restoreNext();
    void finish(bool success, const char* failureCode);
    void syncCapacitySelection();
    void refreshCapacity();
    void nextCapacity();
    void finishCapacity(bool success);
    [[nodiscard]] QString capacityText(std::size_t role) const;
    [[nodiscard]] bool hasCapacityPaths() const;
    [[nodiscard]] QString roleWarning(SlotRef ref) const;
    void reportCapacityNotice(SlotRef ref);
    QProcess capacityProcess_;
    QTimer capacityTimer_, capacityDeadline_;
    std::vector<SlotRef> capacityQueue_;
    std::uint64_t capacityGeneration_{0}, sampledGeneration_{0};
    std::size_t nextCapacityRole_{0};
    SlotRef sampledSlot_{}, inspectedSlot_{};
    bool capacityVisible_{false}, capacityRunning_{false}, capacityPending_{false}, capacityAborted_{false};
    QByteArray capacityOutput_, capacityInput_;
    QProcess process_, picker_;
    QTimer pickerDeadline_;
    bool pickerActive_{false}, pickerCanceled_{false}, pickerRaw_{false}, nativePicker_{false};
    QByteArray pickerOutput_;
    QString configRoot_, saveStatus_, inspectedPath_;
    QTimer deadline_;
    Operation operation_{Operation::None};
    bool workerActive_{false}, restoring_{false};
    const char* completionCode_{"none"};
    QString status_;
    QByteArray output_, pendingPath_;
};
} // namespace knetsentry::desktop
