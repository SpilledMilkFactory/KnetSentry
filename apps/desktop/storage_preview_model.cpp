// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage_preview_model.hpp"
#include "storage_preview.hpp"
#include <QCoreApplication>
#include <QLocale>

namespace knetsentry::desktop {
namespace {
constexpr qsizetype max_output = 64 * 4096 + 64;
}
StoragePreviewModel::StoragePreviewModel(QObject* parent) : QObject(parent) {
    deadline_.setSingleShot(true);
    rawExpiry_.setSingleShot(true);
    indexExpiry_.setSingleShot(true);
    connect(&rawExpiry_, &QTimer::timeout, this, [this] { raw_.clear(); rawState_ = 4; Q_EMIT changed(); });
    connect(&indexExpiry_, &QTimer::timeout, this, [this] { index_.clear(); indexState_ = 4; Q_EMIT changed(); });
    process_.setStandardErrorFile(QProcess::nullDevice());
    connect(&process_, &QProcess::readyReadStandardOutput, this, [this] {
        const auto chunk = process_.readAllStandardOutput();
        if (operation_ == Operation::None) { return; }
        output_ += chunk;
        if (output_.size() > max_output) { finish(false, "output-limit"); process_.kill(); }
    });
    connect(&process_, &QProcess::started, this, [this] {
        if (operation_ == Operation::None) {
            process_.kill();
        } else if (!pendingPath_.isEmpty() && process_.write(pendingPath_) != pendingPath_.size()) {
            finish(false, "pipe-write"); process_.kill();
        }
        pendingPath_.clear();
        process_.closeWriteChannel();
    });
    // NotRunning precedes finished; do not advertise readiness until the
    // terminal callback has drained output and committed or discarded the result.
    connect(&process_, &QProcess::finished, this, [this](int code, QProcess::ExitStatus exitStatus) {
        const auto remaining = process_.readAllStandardOutput();
        if (operation_ != Operation::None) { output_ += remaining; }
        workerActive_ = false;
        const bool normal = code == 0 && exitStatus == QProcess::NormalExit;
        finish(normal && output_.size() <= max_output,
               normal ? "output-limit" : "worker-refused");
    });
    connect(&process_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            workerActive_ = false;
            finish(false, "start-failed");
        } else if (operation_ != Operation::None && (error == QProcess::WriteError || error == QProcess::ReadError)) {
            finish(false, "pipe-error"); process_.kill();
        }
    });
    connect(&deadline_, &QTimer::timeout, this, [this] { finish(false, "deadline"); process_.kill(); });
}
StoragePreviewModel::~StoragePreviewModel() {
    disconnect(&process_, nullptr, this, nullptr);
    deadline_.stop();
    if (busy()) { process_.kill(); }
}
void StoragePreviewModel::start(Operation operation, const QString& path) {
    if (busy() || operation_ != Operation::None) { return; }
    draft_.clear();
    if (operation == Operation::List || operation == Operation::Browse) { choices_.clear(); }
    if (operation == Operation::Raw) { rawExpiry_.stop(); raw_.clear(); rawState_ = 1; }
    if (operation == Operation::Index) { indexExpiry_.stop(); index_.clear(); indexState_ = 1; }
    if (operation != Operation::List && !storage_preview::valid_path(path.toStdString(), operation == Operation::Browse)) {
        if (operation == Operation::Raw) { rawState_ = 3; }
        if (operation == Operation::Index) { indexState_ = 3; }
        completionCode_ = "invalid-path";
        status_ = tr("Rejected directory syntax. Use an absolute mounted directory without traversal.");
        Q_EMIT changed(); return;
    }
    operation_ = operation;
    workerActive_ = true;
    completionCode_ = "pending";
    output_.clear(); pendingPath_.clear();
    status_ = tr("Inspecting desktop-visible mount metadata...");
    QStringList arguments{QStringLiteral("--storage-preview-worker")};
    if (operation == Operation::List) { arguments.append(QStringLiteral("list")); }
    else { arguments.append(operation == Operation::Browse ? QStringLiteral("browse") : QStringLiteral("inspect")); pendingPath_ = path.toUtf8(); }
    process_.setProgram(QCoreApplication::applicationFilePath());
    process_.setArguments(arguments);
    deadline_.start(3000);
    process_.start();
    Q_EMIT changed();
}
QString StoragePreviewModel::localDirectory(const QUrl& url) const {
    // Do not coerce remote URLs or file URLs with an authority into local paths.
    if (!url.isValid() || !url.isLocalFile() || !url.host().isEmpty() ||
        url.hasQuery() || url.hasFragment()) { return {}; }
    const auto path = url.toLocalFile();
    return path.size() <= 4095 ? path : QString{};
}
void StoragePreviewModel::refresh() { start(Operation::List); }
void StoragePreviewModel::browse(const QString& path) { start(Operation::Browse, path); }
void StoragePreviewModel::inspect(const QString& path, bool rawRole) { start(rawRole ? Operation::Raw : Operation::Index, path); }
void StoragePreviewModel::finish(bool success, const char* failureCode) {
    deadline_.stop(); pendingPath_.clear();
    const auto operation = operation_;
    operation_ = Operation::None;
    if (operation == Operation::None) { output_.clear(); Q_EMIT changed(); return; }
    const bool transportSuccess = success;
    const auto fields = QString::fromUtf8(output_).split(QLatin1Char('\n'));
    output_.clear();
    success = success && fields.size() >= 2 && fields.constFirst() == QStringLiteral("OK") && fields.constLast().isEmpty();
    if (success && (operation == Operation::List || operation == Operation::Browse)) {
        success = fields.size() <= 66;
        QStringList paths;
        for (qsizetype i = 1; success && i + 1 < fields.size(); ++i) {
            success = storage_preview::valid_path(fields.at(i).toStdString(), true);
            paths.append(fields.at(i));
        }
        if (success) { choices_ = paths; }
        status_ = choices_.isEmpty() ? tr("No eligible visible choices in this bounded result.") : tr("Choose a path; selection is not approval.");
    } else if (success && fields.size() == 8) {
        bool totalOk = false, availableOk = false;
        const auto total = fields.at(1).toULongLong(&totalOk);
        const auto available = fields.at(2).toULongLong(&availableOk);
        success = totalOk && availableOk && available <= total && storage_preview::supported(fields.at(6).toStdString());
        for (qsizetype i = 3; i <= 5; ++i) { success = success && (fields.at(i) == QStringLiteral("0") || fields.at(i) == QStringLiteral("1")); }
        if (success) {
            const QLocale locale;
            const auto summary = tr("Desktop snapshot (%7): %1 available / %2 total bytes. Mount: %3. Mode/UID hint: %4. Reported free inode: %5. 1 MiB reserve: %6. Manager health and approval: unavailable.")
                .arg(locale.toString(available), locale.toString(total), fields.at(3) == QStringLiteral("1") ? tr("not read-only") : tr("read-only"),
                     fields.at(4) == QStringLiteral("1") ? tr("yes") : tr("no"), fields.at(5) == QStringLiteral("1") ? tr("yes") : tr("no"),
                     available >= 1048576ULL ? tr("currently available") : tr("insufficient"),
                     fields.at(6));
            if (operation == Operation::Raw) { raw_ = summary; rawExpiry_.start(30000); }
            else { index_ = summary; indexExpiry_.start(30000); }
            status_ = tr("Snapshot complete; no manager authorization or storage integrity check was performed.");
        }
    } else { success = false; }
    if (operation == Operation::Raw) { rawState_ = success ? 2 : 3; }
    if (operation == Operation::Index) { indexState_ = success ? 2 : 3; }
    completionCode_ = success ? "success" : (transportSuccess ? "invalid-response" : failureCode);
    if (!success) { status_ = tr("Preview unavailable — unsupported, inaccessible, changed, over limit or timed out. No fallback."); }
    Q_EMIT changed();
}
void StoragePreviewModel::prepare(const QString& rawPath, const QString& indexPath) {
    if (busy()) { return; }
    draft_.clear();
    if (storage_preview::independent(rawPath.toStdString(), indexPath.toStdString())) {
        draft_ = tr("UNSUBMITTED STORAGE LOCATION REQUEST — administrator review required\nRaw: %1\nIndex: %2\nNo approval, activation, migration or manager submission has occurred.").arg(rawPath, indexPath);
        status_ = tr("Draft prepared locally. Only an authorized administrator can review and approve a future change.");
    } else { status_ = tr("Draft refused: choose distinct, non-nested absolute directories."); }
    Q_EMIT changed();
}
void StoragePreviewModel::invalidate(bool rawRole) {
    draft_.clear();
    if (rawRole) { rawExpiry_.stop(); raw_.clear(); rawState_ = 0; }
    else { indexExpiry_.stop(); index_.clear(); indexState_ = 0; }
    if (operation_ == (rawRole ? Operation::Raw : Operation::Index)) {
        operation_ = Operation::None;
        completionCode_ = "canceled";
        deadline_.stop(); pendingPath_.clear(); output_.clear(); process_.kill();
    }
    Q_EMIT changed();
}
void StoragePreviewModel::clear() {
    operation_ = Operation::None;
    completionCode_ = "none";
    deadline_.stop(); rawExpiry_.stop(); indexExpiry_.stop();
    if (busy()) { process_.kill(); }
    output_.clear(); pendingPath_.clear(); choices_.clear(); status_.clear(); raw_.clear(); index_.clear(); draft_.clear();
    rawState_ = 0; indexState_ = 0;
    Q_EMIT changed();
}
} // namespace knetsentry::desktop
