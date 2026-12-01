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
#include <QLocale>

namespace knetsentry::desktop {
namespace {
constexpr qsizetype max_output = 64 * 4096 + 64;
}
StoragePreviewModel::StoragePreviewModel(bool persistent, bool nativePicker, QObject* parent) : QObject(parent), nativePicker_(nativePicker) {
    if (persistent && ::geteuid() != 0) {
        configRoot_ = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
        if (!QDir::isAbsolutePath(configRoot_)) { configRoot_.clear(); }
        if (const auto saved = load_locations(QFile::encodeName(configRoot_).constData())) {
            savedRaw_ = QString::fromStdString(saved->raw);
            savedIndex_ = QString::fromStdString(saved->index);
            saveStatus_ = tr("Saved locations restored — not active evidence stores.");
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
            status_ = tr("System folder chooser could not start."); Q_EMIT changed();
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
        if (valid) { Q_EMIT directorySelected(path, pickerRaw_); }
    });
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
    disconnect(&picker_, nullptr, this, nullptr);
    pickerDeadline_.stop();
    if (pickerActive_) { picker_.kill(); }
    deadline_.stop();
    if (workerActive_) { process_.kill(); }
}
void StoragePreviewModel::start(Operation operation, const QString& path) {
    if (busy() || operation_ != Operation::None) { return; }
    draft_.clear();
    if (operation == Operation::List || operation == Operation::Browse) { choices_.clear(); }
    if (operation == Operation::Raw) { rawExpiry_.stop(); raw_.clear(); checkedRaw_.clear(); rawState_ = 1; }
    if (operation == Operation::Index) { indexExpiry_.stop(); index_.clear(); checkedIndex_.clear(); indexState_ = 1; }
    if (operation != Operation::List && !storage_preview::valid_path(path.toStdString(), operation == Operation::Browse)) {
        if (operation == Operation::Raw) { rawState_ = 3; }
        if (operation == Operation::Index) { indexState_ = 3; }
        completionCode_ = "invalid-path";
        status_ = tr("Rejected directory syntax. Use an absolute mounted directory without traversal.");
        Q_EMIT changed(); return;
    }
    inspectedPath_ = path;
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
void StoragePreviewModel::save(const QString& rawPath, const QString& indexPath) {
    if (!canSave() || rawPath != checkedRaw_ || indexPath != checkedIndex_ ||
        !storage_preview::independent(rawPath.toStdString(), indexPath.toStdString())) {
        saveStatus_ = tr("Save refused: check both distinct directories first."); Q_EMIT changed(); return;
    }
    const StorageLocations value{rawPath.toStdString(), indexPath.toStdString()};
    if (!QDir().mkpath(configRoot_) || !save_locations(QFile::encodeName(configRoot_).constData(), value)) {
        saveStatus_ = tr("Save not confirmed. Reopen Settings after restart to verify the on-disk state."); Q_EMIT changed(); return;
    }
    savedRaw_ = rawPath; savedIndex_ = indexPath;
    saveStatus_ = tr("Storage locations saved — administrator activation still required.");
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
            if (operation == Operation::Raw) { raw_ = summary; checkedRaw_ = inspectedPath_; rawExpiry_.start(30000); }
            else { index_ = summary; checkedIndex_ = inspectedPath_; indexExpiry_.start(30000); }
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
    if (rawRole) { rawExpiry_.stop(); raw_.clear(); checkedRaw_.clear(); rawState_ = 0; }
    else { indexExpiry_.stop(); index_.clear(); checkedIndex_.clear(); indexState_ = 0; }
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
    if (workerActive_) { process_.kill(); }
    if (pickerActive_) { pickerCanceled_ = true; pickerOutput_.clear(); picker_.kill(); }
    checkedRaw_.clear(); checkedIndex_.clear(); inspectedPath_.clear();
    output_.clear(); pendingPath_.clear(); choices_.clear(); status_.clear(); raw_.clear(); index_.clear(); draft_.clear();
    rawState_ = 0; indexState_ = 0;
    Q_EMIT changed();
}
} // namespace knetsentry::desktop
