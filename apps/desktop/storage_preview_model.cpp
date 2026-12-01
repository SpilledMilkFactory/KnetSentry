// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage_preview_model.hpp"
#include "storage_preview.hpp"
#include "storage_locations.hpp"
#include <QDir>
#include <QFileInfo>
#include <QFile>
#include <QStandardPaths>
#include <QCoreApplication>

namespace knetsentry::desktop {
namespace {
constexpr qsizetype max_output = 64;
}
StoragePreviewModel::StoragePreviewModel(bool persistent, bool nativePicker, QObject* parent) : QObject(parent), nativePicker_(nativePicker) {
    if (persistent && ::geteuid() != 0) {
        configRoot_ = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
        if (!QDir::isAbsolutePath(configRoot_)) { configRoot_.clear(); }
        if (const auto saved = load_locations(QFile::encodeName(configRoot_).constData())) {
            savedRaw_ = QString::fromStdString(saved->raw);
            savedIndex_ = QString::fromStdString(saved->index);
            rawPath_ = savedRaw_; indexPath_ = savedIndex_;
            rawState_ = savedRaw_.isEmpty() ? 0 : 2;
            indexState_ = savedIndex_.isEmpty() ? 0 : 2;
            restoreRaw_ = !savedRaw_.isEmpty(); restoreIndex_ = !savedIndex_.isEmpty();
        }
    }
    picker_.setStandardErrorFile(QProcess::nullDevice());
    picker_.setStandardInputFile(QProcess::nullDevice());
    pickerDeadline_.setSingleShot(true);
    connect(&pickerDeadline_, &QTimer::timeout, this, [this] { pickerCanceled_ = true; picker_.kill(); });
    connect(&picker_, &QProcess::readyReadStandardOutput, this, [this] {
        const auto chunk = picker_.readAllStandardOutput();
        if (!pickerCanceled_) { pickerOutput_ += chunk; }
        if (pickerOutput_.size() > 4096) { pickerCanceled_ = true; pickerOutput_.clear(); picker_.kill(); }
    });
    connect(&picker_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) {
            pickerDeadline_.stop(); pickerActive_ = false; pickerOutput_.clear();
            status_ = tr("System folder chooser could not start."); Q_EMIT changed(); QTimer::singleShot(0, this, &StoragePreviewModel::restoreNext);
        }
    });
    connect(&picker_, &QProcess::finished, this, [this](int code, QProcess::ExitStatus exitStatus) {
        pickerDeadline_.stop();
        pickerOutput_ += picker_.readAllStandardOutput();
        const bool accepted = !pickerCanceled_ && code == 0 && exitStatus == QProcess::NormalExit && pickerOutput_.size() <= 4096;
        if (pickerOutput_.endsWith('\n')) { pickerOutput_.chop(1); }
        const auto path = QString::fromUtf8(pickerOutput_);
        const bool valid = accepted && storage_preview::valid_path(path.toStdString());
        pickerOutput_.clear(); pickerActive_ = false;
        if (accepted && !valid) { status_ = tr("Choose a mounted absolute directory; unsupported path refused."); }
        Q_EMIT changed();
        if (valid) { inspect(path, pickerRaw_); }
        QTimer::singleShot(0, this, &StoragePreviewModel::restoreNext);
    });
    deadline_.setSingleShot(true);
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
    QTimer::singleShot(0, this, &StoragePreviewModel::restoreNext);
}
StoragePreviewModel::~StoragePreviewModel() {
    disconnect(&process_, nullptr, this, nullptr);
    disconnect(&picker_, nullptr, this, nullptr);
    pickerDeadline_.stop();
    if (pickerActive_) { picker_.kill(); }
    deadline_.stop();
    if (workerActive_) { process_.kill(); }
}
void StoragePreviewModel::restoreNext() {
    if (busy()) return;
    if (restoreRaw_) { restoreRaw_ = false; start(Operation::Raw, savedRaw_, true); }
    else if (restoreIndex_) { restoreIndex_ = false; start(Operation::Index, savedIndex_, true); }
}
void StoragePreviewModel::start(Operation operation, const QString& path, bool restoring) {
    if (busy() || operation_ != Operation::None) { return; }
    const bool rawRole = operation == Operation::Raw;
    auto& selected = rawRole ? rawPath_ : indexPath_;
    auto& state = rawRole ? rawState_ : indexState_;
    if (!restoring && selected == path && (state == 0 || state == 2)) { return; }
    if (rawRole) restoreRaw_ = false; else restoreIndex_ = false;
    restoring_ = restoring;
    selected = path;
    state = path.isEmpty() ? 0 : 1;
    const auto other = rawRole ? savedIndex_ : savedRaw_;
    if (path.isEmpty() || !storage_preview::valid_path(path.toStdString()) ||
        (!other.isEmpty() && !storage_preview::independent(path.toStdString(), other.toStdString()))) {
        const bool persisted = restoring || persist(rawRole ? QString{} : savedRaw_, rawRole ? savedIndex_ : QString{});
        state = path.isEmpty() && persisted ? 0 : 3;
        completionCode_ = path.isEmpty() && persisted ? "success" : "invalid-path";
        Q_EMIT changed(); QTimer::singleShot(0, this, &StoragePreviewModel::restoreNext); return;
    }
    inspectedPath_ = path;
    operation_ = operation;
    workerActive_ = true;
    completionCode_ = "pending";
    output_.clear(); pendingPath_.clear();
    status_.clear();
    QStringList arguments{QStringLiteral("--storage-preview-worker")};
    arguments.append(QStringLiteral("validate")); pendingPath_ = path.toUtf8();
    process_.setProgram(QCoreApplication::applicationFilePath());
    process_.setArguments(arguments);
    deadline_.start(3000);
    process_.start();
    Q_EMIT changed();
}
bool StoragePreviewModel::browseNative(bool rawRole) {
    if (busy()) { return true; }
    if (!nativePicker_ || ::geteuid() == 0) { return false; } // Self-tests never launch host helpers.
    const auto desktop = qEnvironmentVariable("XDG_CURRENT_DESKTOP").toLower();
    const QString kde = QStringLiteral("/usr/bin/kdialog"), gtk = QStringLiteral("/usr/bin/zenity");
    const bool gnome = desktop.contains(QStringLiteral("gnome")) || desktop.contains(QStringLiteral("ubuntu"));
    const QStringList helpers = gnome && !desktop.contains(QStringLiteral("kde"))
        ? QStringList{gtk, kde} : QStringList{kde, gtk};
    for (const auto& helper : helpers) {
        if (!QFileInfo(helper).isExecutable()) { continue; }
        const auto title = rawRole ? tr("Choose raw evidence directory") : tr("Choose indexed evidence directory");
        picker_.setProgram(helper);
        picker_.setArguments(helper == kde ? QStringList{QStringLiteral("--title"), title, QStringLiteral("--getexistingdirectory"), QStringLiteral(".")}
            : QStringList{QStringLiteral("--file-selection"), QStringLiteral("--directory"), QStringLiteral("--title"), title});
        picker_.setWorkingDirectory(QDir::homePath());
        pickerRaw_ = rawRole; pickerCanceled_ = false; pickerActive_ = true; pickerOutput_.clear();
        pickerDeadline_.start(600000);
        picker_.start(); Q_EMIT changed(); return true;
    }
    return false; // Existing Qt directory chooser is the fallback if neither helper is installed.
}
bool StoragePreviewModel::persist(const QString& raw, const QString& index) {
    const StorageLocations value{raw.toStdString(), index.toStdString()};
    if (configRoot_.isEmpty() || !QDir().mkpath(configRoot_) ||
        !save_locations(QFile::encodeName(configRoot_).constData(), value)) {
        savedRaw_.clear(); savedIndex_.clear();
        rawState_ = rawPath_.isEmpty() ? 0 : 3; indexState_ = indexPath_.isEmpty() ? 0 : 3;
        saveStatus_ = tr("Could not save storage locations. Check configuration directory permissions.");
        return false;
    }
    savedRaw_ = raw; savedIndex_ = index; saveStatus_.clear();
    return true;
}
QString StoragePreviewModel::localDirectory(const QUrl& url) const {
    // Do not coerce remote URLs or file URLs with an authority into local paths.
    if (!url.isValid() || !url.isLocalFile() || !url.host().isEmpty() ||
        url.hasQuery() || url.hasFragment()) { return {}; }
    const auto path = url.toLocalFile();
    return path.size() <= 4095 ? path : QString{};
}
void StoragePreviewModel::inspect(const QString& path, bool rawRole) { start(rawRole ? Operation::Raw : Operation::Index, path); }
void StoragePreviewModel::finish(bool success, const char* failureCode) {
    deadline_.stop(); pendingPath_.clear();
    const auto operation = operation_;
    operation_ = Operation::None;
    if (operation == Operation::None) { output_.clear(); Q_EMIT changed(); QTimer::singleShot(0, this, &StoragePreviewModel::restoreNext); return; }
    const bool transportSuccess = success;
    success = success && output_ == QByteArrayLiteral("OK\n");
    output_.clear();
    if (!restoring_) {
        const auto committed = success ? inspectedPath_ : QString{};
        success = persist(operation == Operation::Raw ? committed : savedRaw_,
                          operation == Operation::Index ? committed : savedIndex_) && success;
    }
    restoring_ = false;
    if (operation == Operation::Raw) { rawState_ = success ? 2 : 3; }
    if (operation == Operation::Index) { indexState_ = success ? 2 : 3; }
    completionCode_ = success ? "success" : (transportSuccess ? "invalid-response" : failureCode);
    status_.clear();
    Q_EMIT changed();
    QTimer::singleShot(0, this, &StoragePreviewModel::restoreNext);
}
} // namespace knetsentry::desktop
