// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <QObject>
#include <QByteArray>
#include <QProcess>
#include <QStringList>
#include <QTimer>
#include <QUrl>
#include <QtQmlIntegration/qqmlintegration.h>
#include "storage_preview.hpp"
#include <array>

namespace knetsentry::desktop {
class StoragePreviewModel : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Desktop owns the storage preview")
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
    [[nodiscard]] int rawState() const { return rawState_; }
    [[nodiscard]] int indexState() const { return indexState_; }
    [[nodiscard]] QString rawPath() const { return rawPath_; }
    [[nodiscard]] QString indexPath() const { return indexPath_; }
    [[nodiscard]] QString savedRaw() const { return savedRaw_; }
    [[nodiscard]] QString savedIndex() const { return savedIndex_; }
    [[nodiscard]] QString saveStatus() const { return saveStatus_; }
    [[nodiscard]] QString rawCapacity() const { return capacityText(0); }
    [[nodiscard]] QString indexCapacity() const { return capacityText(1); }
    [[nodiscard]] QString capacityWarning() const;
    [[nodiscard]] bool capacityCritical() const;
    Q_INVOKABLE void setCapacityVisible(bool visible);
    Q_INVOKABLE bool browseNative(bool rawRole);
    Q_INVOKABLE QString localDirectory(const QUrl& url) const;
    // Fixed, non-sensitive outcome for the explicit integration self-test.
    [[nodiscard]] const char* completionCode() const { return completionCode_; }
    Q_INVOKABLE void inspect(const QString& path, bool rawRole);
Q_SIGNALS:
    void changed();
    void capacityChanged();
private:
    enum class Operation { None, Raw, Index };
    bool persist(const QString& raw, const QString& index);
    void start(Operation operation, const QString& path, bool restoring = false);
    void restoreNext();
    void finish(bool success, const char* failureCode);
    void syncCapacitySelection();
    void refreshCapacity();
    void nextCapacity();
    void finishCapacity(bool success);
    [[nodiscard]] QString capacityText(std::size_t role) const;
    [[nodiscard]] QString roleWarning(std::size_t role) const;
    QProcess capacityProcess_;
    QTimer capacityTimer_, capacityDeadline_;
    std::array<QString, 2> capacityPaths_;
    std::array<std::optional<storage_preview::Capacity>, 2> capacities_;
    std::array<bool, 2> capacityFailed_{};
    std::uint64_t capacityGeneration_{0}, sampledGeneration_{0};
    std::size_t nextCapacityRole_{0}, sampledRole_{0};
    bool capacityVisible_{false}, capacityRunning_{false}, capacityPending_{false}, capacityAborted_{false};
    QByteArray capacityOutput_, capacityInput_;
    QProcess process_, picker_;
    QTimer pickerDeadline_;
    bool pickerActive_{false}, pickerCanceled_{false}, pickerRaw_{false}, nativePicker_{false};
    QByteArray pickerOutput_;
    QString configRoot_, savedRaw_, savedIndex_, saveStatus_, rawPath_, indexPath_, inspectedPath_;
    QTimer deadline_;
    Operation operation_{Operation::None};
    bool workerActive_{false}, restoring_{false}, restoreRaw_{false}, restoreIndex_{false};
    const char* completionCode_{"none"};
    QString status_;
    int rawState_{0}, indexState_{0};
    QByteArray output_, pendingPath_;
};
} // namespace knetsentry::desktop
