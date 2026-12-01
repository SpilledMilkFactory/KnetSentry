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
constexpr qsizetype max_output = 64;
constexpr int visible_capacity_interval = 10000;
constexpr int background_capacity_interval = 60000;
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
    // Capacity has its own read-only subprocess, deadline and notification signal.
    // It never enters busy(), persists preferences, or restarts the manager.
    capacityTimer_.setSingleShot(true);
    capacityDeadline_.setSingleShot(true);
    capacityProcess_.setStandardErrorFile(QProcess::nullDevice());
    connect(&capacityTimer_, &QTimer::timeout, this, &StoragePreviewModel::refreshCapacity);
    connect(&capacityDeadline_, &QTimer::timeout, this, [this] {
        capacityAborted_ = true;
        if (sampledGeneration_ == capacityGeneration_) {
            capacities_[sampledRole_].reset(); capacityFailed_[sampledRole_] = true;
            Q_EMIT capacityChanged();
        }
        capacityProcess_.kill();
    });
    connect(&capacityProcess_, &QProcess::started, this, [this] {
        if (capacityAborted_ || capacityProcess_.write(capacityInput_) != capacityInput_.size()) {
            capacityAborted_ = true; capacityProcess_.kill();
        }
        capacityInput_.clear(); capacityProcess_.closeWriteChannel();
    });
    connect(&capacityProcess_, &QProcess::readyReadStandardOutput, this, [this] {
        const auto chunk = capacityProcess_.readAllStandardOutput();
        if (capacityAborted_) { return; }
        if (chunk.size() > max_output - capacityOutput_.size()) {
            capacityAborted_ = true; capacityOutput_.clear(); capacityProcess_.kill();
        } else { capacityOutput_ += chunk; }
    });
    connect(&capacityProcess_, &QProcess::finished, this, [this](int code, QProcess::ExitStatus exitStatus) {
        const auto tail = capacityProcess_.readAllStandardOutput();
        const bool bounded = tail.size() <= max_output - capacityOutput_.size();
        if (bounded && !capacityAborted_) { capacityOutput_ += tail; }
        finishCapacity(bounded && !capacityAborted_ && code == 0 && exitStatus == QProcess::NormalExit);
    });
    connect(&capacityProcess_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) { finishCapacity(false); }
        else if (error == QProcess::ReadError || error == QProcess::WriteError) {
            capacityAborted_ = true; capacityProcess_.kill();
        }
    });
    connect(this, &StoragePreviewModel::changed, this, &StoragePreviewModel::syncCapacitySelection);
    QTimer::singleShot(0, this, &StoragePreviewModel::restoreNext);
}
StoragePreviewModel::~StoragePreviewModel() {
    capacityTimer_.stop(); capacityDeadline_.stop();
    disconnect(&capacityProcess_, nullptr, this, nullptr);
    if (capacityProcess_.state() != QProcess::NotRunning) { capacityProcess_.kill(); }
    disconnect(&process_, nullptr, this, nullptr);
    disconnect(&picker_, nullptr, this, nullptr);
    pickerDeadline_.stop();
    if (pickerActive_) { picker_.kill(); }
    deadline_.stop();
    if (workerActive_) { process_.kill(); }
}
void StoragePreviewModel::syncCapacitySelection() {
    const std::array<QString, 2> paths{
        rawState_ == 2 && rawPath_ == savedRaw_ ? savedRaw_ : QString{},
        indexState_ == 2 && indexPath_ == savedIndex_ ? savedIndex_ : QString{}};
    bool replaced = false;
    for (std::size_t role = 0; role < paths.size(); ++role) {
        if (paths[role] != capacityPaths_[role]) {
            capacityPaths_[role] = paths[role]; capacities_[role].reset(); capacityFailed_[role] = false;
            replaced = true;
        }
    }
    if (replaced) {
        ++capacityGeneration_;
        if (capacityRunning_) { capacityPending_ = true; }
        else { capacityTimer_.start(0); }
    }
    Q_EMIT capacityChanged();
}
void StoragePreviewModel::setCapacityVisible(bool visible) {
    if (capacityVisible_ == visible) { return; }
    capacityVisible_ = visible;
    if (!capacityRunning_) {
        capacityTimer_.stop();
        if (!capacityPaths_[0].isEmpty() || !capacityPaths_[1].isEmpty()) {
            capacityTimer_.start(visible ? 0 : background_capacity_interval);
        }
    }
}
void StoragePreviewModel::refreshCapacity() {
    if (capacityRunning_ || (capacityPaths_[0].isEmpty() && capacityPaths_[1].isEmpty())) { return; }
    capacityRunning_ = true;
    capacityPending_ = false;
    nextCapacityRole_ = 0;
    nextCapacity();
}
void StoragePreviewModel::nextCapacity() {
    if (capacityPending_) { nextCapacityRole_ = 0; capacityPending_ = false; }
    while (nextCapacityRole_ < capacityPaths_.size() && capacityPaths_[nextCapacityRole_].isEmpty()) { ++nextCapacityRole_; }
    if (nextCapacityRole_ == capacityPaths_.size()) {
        capacityRunning_ = false;
        if (!capacityPaths_[0].isEmpty() || !capacityPaths_[1].isEmpty()) {
            capacityTimer_.start(capacityVisible_ ? visible_capacity_interval : background_capacity_interval);
        }
        return;
    }
    sampledRole_ = nextCapacityRole_++;
    sampledGeneration_ = capacityGeneration_;
    capacityInput_ = capacityPaths_[sampledRole_].toUtf8();
    capacityOutput_.clear(); capacityAborted_ = false;
    capacityProcess_.setProgram(QCoreApplication::applicationFilePath());
    capacityProcess_.setArguments({QStringLiteral("--storage-preview-worker"), QStringLiteral("capacity")});
    capacityDeadline_.start(3000);
    capacityProcess_.start();
}
void StoragePreviewModel::finishCapacity(bool success) {
    capacityDeadline_.stop(); capacityInput_.clear();
    if (sampledGeneration_ == capacityGeneration_) {
        capacities_[sampledRole_] = success ? storage_preview::parse_capacity(capacityOutput_.toStdString()) : std::nullopt;
        capacityFailed_[sampledRole_] = !capacities_[sampledRole_].has_value();
        Q_EMIT capacityChanged();
    }
    capacityOutput_.clear();
    QTimer::singleShot(0, this, &StoragePreviewModel::nextCapacity);
}
QString StoragePreviewModel::capacityText(std::size_t role) const {
    if (!capacities_[role]) { return tr("Free space: unavailable"); }
    const auto available = capacities_[role]->available;
    const QLocale locale;
    return tr("Free space: %1 MB (%2 GB)")
        .arg(locale.toString(static_cast<qulonglong>(available / 1'000'000U)),
             locale.toString(static_cast<double>(available) / 1'000'000'000.0, 'f', 2));
}
QString StoragePreviewModel::roleWarning(std::size_t role) const {
    const bool raw = role == 0;
    const auto& saved = raw ? savedRaw_ : savedIndex_;
    const auto state = raw ? rawState_ : indexState_;
    if (saved.isEmpty()) { return {}; }
    const auto name = raw ? tr("Raw evidence") : tr("Indexed evidence");
    if (state == 3 || capacityFailed_[role]) { return tr("%1 storage capacity unavailable").arg(name); }
    if (!capacities_[role]) { return {}; }
    switch (storage_preview::capacity_pressure(*capacities_[role])) {
    case storage_preview::CapacityPressure::Full: return tr("%1 drive full").arg(name);
    case storage_preview::CapacityPressure::Critical: return tr("%1 drive critically low on space").arg(name);
    case storage_preview::CapacityPressure::Low: return tr("%1 drive low on space").arg(name);
    case storage_preview::CapacityPressure::Normal: return {};
    }
    return {};
}
QString StoragePreviewModel::capacityWarning() const {
    QStringList warnings;
    for (std::size_t role = 0; role < capacityPaths_.size(); ++role) {
        const auto warning = roleWarning(role);
        if (!warning.isEmpty()) { warnings.append(warning); }
    }
    return warnings.join(QStringLiteral(" • "));
}
bool StoragePreviewModel::capacityCritical() const {
    for (const auto& capacity : capacities_) {
        if (capacity && storage_preview::capacity_pressure(*capacity) >= storage_preview::CapacityPressure::Critical) { return true; }
    }
    return false;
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
