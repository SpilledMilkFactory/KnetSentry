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

namespace knetsentry::desktop {
class StoragePreviewModel : public QObject {
    Q_OBJECT
    QML_ELEMENT
    QML_UNCREATABLE("Desktop owns the storage preview")
    Q_PROPERTY(bool busy READ busy NOTIFY changed FINAL)
    Q_PROPERTY(QStringList choices READ choices NOTIFY changed FINAL)
    Q_PROPERTY(QString status READ status NOTIFY changed FINAL)
    Q_PROPERTY(QString rawPreview READ rawPreview NOTIFY changed FINAL)
    Q_PROPERTY(QString indexPreview READ indexPreview NOTIFY changed FINAL)
    Q_PROPERTY(int rawState READ rawState NOTIFY changed FINAL)
    Q_PROPERTY(int indexState READ indexState NOTIFY changed FINAL)
    Q_PROPERTY(QString draft READ draft NOTIFY changed FINAL)
public:
    explicit StoragePreviewModel(QObject* parent = nullptr);
    ~StoragePreviewModel() override;
    [[nodiscard]] bool busy() const { return workerActive_; }
    [[nodiscard]] QStringList choices() const { return choices_; }
    [[nodiscard]] QString status() const { return status_; }
    [[nodiscard]] QString rawPreview() const { return raw_; }
    [[nodiscard]] QString indexPreview() const { return index_; }
    [[nodiscard]] QString draft() const { return draft_; }
    // 0 unverified, 1 checking, 2 inspected, 3 refused, 4 expired.
    [[nodiscard]] int rawState() const { return rawState_; }
    [[nodiscard]] int indexState() const { return indexState_; }
    Q_INVOKABLE QString localDirectory(const QUrl& url) const;
    // Fixed, non-sensitive outcome for the explicit integration self-test.
    [[nodiscard]] const char* completionCode() const { return completionCode_; }
    Q_INVOKABLE void refresh();
    Q_INVOKABLE void browse(const QString& path);
    Q_INVOKABLE void inspect(const QString& path, bool rawRole);
    Q_INVOKABLE void prepare(const QString& rawPath, const QString& indexPath);
    Q_INVOKABLE void invalidate(bool rawRole);
    Q_INVOKABLE void clear();
Q_SIGNALS:
    void changed();
private:
    enum class Operation { None, List, Browse, Raw, Index };
    void start(Operation operation, const QString& path = {});
    void finish(bool success, const char* failureCode);
    QProcess process_;
    QTimer deadline_, rawExpiry_, indexExpiry_;
    Operation operation_{Operation::None};
    bool workerActive_{false};
    const char* completionCode_{"none"};
    QStringList choices_;
    QString status_, raw_, index_, draft_;
    int rawState_{0}, indexState_{0};
    QByteArray output_, pendingPath_;
};
} // namespace knetsentry::desktop
