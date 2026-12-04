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
#include <limits>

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
            const auto restore = [this](std::size_t role, const std::string& primary, const std::vector<std::string>& overflow) {
                slots_[role].resize(overflow.size() + 1);
                for (std::size_t i = 0; i < slots_[role].size(); ++i) {
                    auto& entry = slots_[role][i];
                    entry.saved = QString::fromStdString(i == 0 ? primary : overflow[i - 1]);
                    entry.path = entry.saved;
                    entry.state = entry.saved.isEmpty() ? 0 : 2;
                    entry.restore = !entry.saved.isEmpty();
                }
            };
            restore(0, saved->raw, saved->raw_overflow);
            restore(1, saved->index, saved->index_overflow);
            preferred_ = {saved->raw_primary, saved->index_primary};
            retention_policy_ = saved->retention;
        }
    }
    volume_notice_timer_.setSingleShot(true);
    volume_notice_timer_.setInterval(12000);
    connect(&volume_notice_timer_, &QTimer::timeout, this, [this] { volume_notice_.clear(); Q_EMIT capacityChanged(); });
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
            auto& entry = slot(sampledSlot_);
            entry.capacity.reset(); entry.capacityFailed = true;
            reportCapacityNotice(sampledSlot_);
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
QVariantList StoragePreviewModel::slotStates(std::size_t role) const {
    QVariantList result;
    for (const auto& entry : slots_[role]) { result.append(QVariant(entry.state)); }
    return result;
}
void StoragePreviewModel::selectSlot(bool rawRole, int number) {
    const std::size_t role = rawRole ? 0U : 1U;
    if (busy() || number < 0 || static_cast<std::size_t>(number) >= slots_[role].size()) { return; }
    selected_[role] = static_cast<std::size_t>(number);
    status_.clear();
    Q_EMIT changed();
    if (capacityVisible_ && !capacityRunning_ && hasCapacityPaths()) { capacityTimer_.start(0); }
}
void StoragePreviewModel::recordPrimaryNotice(bool raw, int slot) {
    if (slot < 0 || slot >= static_cast<int>(storage_slot_limit)) return;
    volume_notice_ = raw ? tr("Raw evidence %1 is now primary.").arg(slot) : tr("Indexed evidence %1 is now primary.").arg(slot);
    volume_notice_timer_.start();
    Q_EMIT capacityChanged();
}
QStringList StoragePreviewModel::savedPool(bool raw) const {
    QStringList result;
    for (const auto& entry : slots_[raw ? 0U : 1U]) result.append(entry.saved);
    return result;
}
void StoragePreviewModel::setVolumeState(bool mode, bool ready, int raw, int index, const QString& status) {
    if (mode == volume_mode_ && ready == volume_ready_ && raw == active_raw_ && index == active_index_ && status == volume_status_) return;
    volume_mode_ = mode; volume_ready_ = ready; active_raw_ = raw; active_index_ = index; volume_status_ = status;
    if ((raw < 0 || index < 0) && !volume_notice_.isEmpty()) {
        volume_notice_timer_.stop(); volume_notice_.clear(); Q_EMIT capacityChanged();
    }
    Q_EMIT changed();
}
void StoragePreviewModel::preferSelectedSlot(bool rawRole) {
    const std::size_t role = rawRole ? 0U : 1U;
    const auto number = selected_[role];
    if (busy() || selectedSlot(role).state != 2 || selectedSlot(role).saved.isEmpty()) return;
    if (volume_mode_) {
        if (volume_ready_ && static_cast<int>(number) != (rawRole ? active_raw_ : active_index_))
            Q_EMIT primaryRequested(rawRole, static_cast<int>(number));
        return;
    }
    if (preferred_[role] == number) return;
    const auto previous = preferred_[role];
    preferred_[role] = number;
    if (!persist({role, number}, selectedSlot(role).saved)) { preferred_[role] = previous; }
    Q_EMIT changed();
}
void StoragePreviewModel::addSlot(bool rawRole) {
    const std::size_t role = rawRole ? 0U : 1U;
    if (busy()) { return; }
    if (slots_[role].size() >= storage_slot_limit) {
        saveStatus_ = tr("Maximum of 128 storage locations per evidence type reached.");
        Q_EMIT changed(); return;
    }
    slots_[role].emplace_back();
    const auto number = slots_[role].size() - 1;
    if (!persist({role, number}, {})) { slots_[role].pop_back(); }
    else { selected_[role] = number; }
    Q_EMIT changed();
}
bool StoragePreviewModel::hasCapacityPaths() const {
    for (const auto& entries : slots_) {
        for (const auto& entry : entries) { if (!entry.capacityPath.isEmpty()) { return true; } }
    }
    return false;
}
void StoragePreviewModel::syncCapacitySelection() {
    bool replaced = false;
    for (std::size_t role = 0; role < slots_.size(); ++role) {
        for (std::size_t i = 0; i < slots_[role].size(); ++i) {
            auto& entry = slots_[role][i];
            const auto path = entry.state == 2 && entry.path == entry.saved ? entry.saved : QString{};
            if (path != entry.capacityPath) {
                entry.capacityPath = path; entry.capacity.reset(); entry.capacityFailed = false; entry.lastNotice = 0;
                replaced = true;
            }
            if (entry.state == 3 && !entry.saved.isEmpty()) {
                entry.capacityFailed = true;
                reportCapacityNotice({role, i});
            }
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
        if (hasCapacityPaths()) { capacityTimer_.start(visible ? 0 : background_capacity_interval); }
    }
}
void StoragePreviewModel::refreshCapacity() {
    if (capacityRunning_ || !hasCapacityPaths()) { return; }
    capacityRunning_ = true;
    capacityPending_ = true;
    nextCapacity();
}
void StoragePreviewModel::nextCapacity() {
    if (capacityPending_) {
        capacityQueue_.clear();
        // Selected locations first, then every other configured location once per cycle.
        for (std::size_t role = 0; role < slots_.size(); ++role) {
            capacityQueue_.push_back({role, selected_[role]});
        }
        for (std::size_t role = 0; role < slots_.size(); ++role) {
            for (std::size_t i = 0; i < slots_[role].size(); ++i) {
                if (i != selected_[role]) { capacityQueue_.push_back({role, i}); }
            }
        }
        nextCapacityRole_ = 0; capacityPending_ = false;
    }
    while (nextCapacityRole_ < capacityQueue_.size() && slot(capacityQueue_[nextCapacityRole_]).capacityPath.isEmpty()) { ++nextCapacityRole_; }
    if (nextCapacityRole_ == capacityQueue_.size()) {
        capacityRunning_ = false;
        if (hasCapacityPaths()) { capacityTimer_.start(capacityVisible_ ? visible_capacity_interval : background_capacity_interval); }
        return;
    }
    sampledSlot_ = capacityQueue_[nextCapacityRole_++];
    sampledGeneration_ = capacityGeneration_;
    capacityInput_ = slot(sampledSlot_).capacityPath.toUtf8();
    capacityOutput_.clear(); capacityAborted_ = false;
    capacityProcess_.setProgram(QCoreApplication::applicationFilePath());
    capacityProcess_.setArguments({QStringLiteral("--storage-preview-worker"), QStringLiteral("capacity")});
    capacityDeadline_.start(3000);
    capacityProcess_.start();
}
void StoragePreviewModel::finishCapacity(bool success) {
    capacityDeadline_.stop(); capacityInput_.clear();
    if (sampledGeneration_ == capacityGeneration_) {
        auto& entry = slot(sampledSlot_);
        entry.capacity = success ? storage_preview::parse_capacity(capacityOutput_.toStdString()) : std::nullopt;
        entry.capacityFailed = !entry.capacity.has_value();
        reportCapacityNotice(sampledSlot_);
        Q_EMIT capacityChanged();
    }
    capacityOutput_.clear();
    QTimer::singleShot(0, this, &StoragePreviewModel::nextCapacity);
}
QString StoragePreviewModel::capacityText(std::size_t role) const {
    const auto& capacity = selectedSlot(role).capacity;
    if (!capacity) { return tr("Free space: unavailable"); }
    const auto available = capacity->available;
    const QLocale locale;
    return tr("Free space: %1 MB (%2 GB)")
        .arg(locale.toString(static_cast<qulonglong>(available / 1'000'000U)),
             locale.toString(static_cast<double>(available) / 1'000'000'000.0, 'f', 2));
}
void StoragePreviewModel::reportCapacityNotice(SlotRef ref) {
    auto& entry = slot(ref);
    const int pressure = entry.capacityFailed ? 4 : entry.capacity ? static_cast<int>(storage_preview::capacity_pressure(*entry.capacity)) : 0;
    if (pressure == entry.lastNotice) { return; }
    entry.lastNotice = pressure;
    Q_EMIT storageNotice(ref.role == 0, static_cast<int>(ref.number), pressure);
}
QString StoragePreviewModel::roleWarning(SlotRef ref) const {
    const auto& entry = slots_[ref.role][ref.number];
    if (entry.saved.isEmpty()) { return {}; }
    const auto name = (ref.role == 0 ? tr("Raw evidence %1") : tr("Indexed evidence %1")).arg(static_cast<qulonglong>(ref.number));
    if (entry.state == 3 || entry.capacityFailed) { return tr("%1 storage capacity unavailable").arg(name); }
    if (!entry.capacity) { return {}; }
    switch (storage_preview::capacity_pressure(*entry.capacity)) {
    case storage_preview::CapacityPressure::Full: return tr("%1 drive full").arg(name);
    case storage_preview::CapacityPressure::Critical: return tr("%1 drive critically low on space").arg(name);
    case storage_preview::CapacityPressure::Low: return tr("%1 drive low on space").arg(name);
    case storage_preview::CapacityPressure::Normal: return {};
    }
    return {};
}
QString StoragePreviewModel::capacityWarning() const {
    QStringList warnings;
    int remaining = 0;
    for (std::size_t role = 0; role < slots_.size(); ++role) {
        for (std::size_t i = 0; i < slots_[role].size(); ++i) {
            const auto warning = roleWarning({role, i});
            if (!warning.isEmpty()) {
                if (warnings.size() < 2) { warnings.append(warning); } else { ++remaining; }
            }
        }
    }
    if (remaining > 0) { warnings.append(tr("%1 more storage warnings — see Settings").arg(remaining)); }
    return warnings.join(QStringLiteral(" • "));
}
bool StoragePreviewModel::capacityCritical() const {
    for (const auto& entries : slots_) {
        for (const auto& entry : entries) {
            if (entry.capacity && storage_preview::capacity_pressure(*entry.capacity) >= storage_preview::CapacityPressure::Critical) { return true; }
        }
    }
    return false;
}
void StoragePreviewModel::restoreNext() {
    if (busy()) return;
    for (std::size_t role = 0; role < slots_.size(); ++role) {
        for (std::size_t i = 0; i < slots_[role].size(); ++i) {
            if (slots_[role][i].restore) {
                start(role == 0 ? Operation::Raw : Operation::Index, i, slots_[role][i].saved, true);
                return;
            }
        }
    }
}
bool StoragePreviewModel::independentOfOthers(SlotRef ref, const QString& path) const {
    for (std::size_t role = 0; role < slots_.size(); ++role) {
        for (std::size_t i = 0; i < slots_[role].size(); ++i) {
            if (ref.role == role && ref.number == i) { continue; }
            const auto& other = slots_[role][i].saved;
            if (!other.isEmpty() && !storage_preview::independent(path.toStdString(), other.toStdString())) { return false; }
        }
    }
    return true;
}
void StoragePreviewModel::start(Operation operation, std::size_t number, const QString& path, bool restoring) {
    if (busy() || operation_ != Operation::None) { return; }
    const SlotRef ref{operation == Operation::Raw ? 0U : 1U, number};
    auto& entry = slot(ref);
    if (!restoring && entry.path == path && (entry.state == 0 || entry.state == 2)) { return; }
    entry.restore = false;
    restoring_ = restoring;
    entry.path = path;
    entry.state = path.isEmpty() ? 0 : 1;
    if (path.isEmpty() || !storage_preview::valid_path(path.toStdString()) || !independentOfOthers(ref, path)) {
        const bool persisted = restoring || persist(ref, {});
        entry.state = path.isEmpty() && persisted ? 0 : 3;
        completionCode_ = path.isEmpty() && persisted ? "success" : "invalid-path";
        Q_EMIT changed(); QTimer::singleShot(0, this, &StoragePreviewModel::restoreNext); return;
    }
    inspectedPath_ = path;
    inspectedSlot_ = ref;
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
bool StoragePreviewModel::persist(SlotRef ref, const QString& path) {
    StorageLocations value;
    value.retention = retention_policy_;
    const auto encode = [&](std::size_t role, std::string& primary, std::vector<std::string>& overflow) {
        for (std::size_t i = 0; i < slots_[role].size(); ++i) {
            const auto saved = (ref.role == role && ref.number == i ? path : slots_[role][i].saved).toStdString();
            if (i == 0) { primary = saved; }
            else { overflow.push_back(saved); }
        }
    };
    encode(0, value.raw, value.raw_overflow);
    encode(1, value.index, value.index_overflow);
    auto nextPreferred = preferred_;
    if (path.isEmpty() && ref.number == nextPreferred[ref.role]) { nextPreferred[ref.role] = 0; }
    value.raw_primary = nextPreferred[0];
    value.index_primary = nextPreferred[1];
    if (configRoot_.isEmpty() || !QDir().mkpath(configRoot_) ||
        !save_locations(QFile::encodeName(configRoot_).constData(), value)) {
        saveStatus_ = tr("Could not save storage locations. Check configuration directory permissions.");
        return false;
    }
    preferred_ = nextPreferred;
    slot(ref).saved = path;
    saveStatus_.clear();
    return true;
}
QString StoragePreviewModel::retentionPolicyArgument() const {
    return retention_policy_.enabled() ? QString::fromStdString(storage::encode_retention_policy(retention_policy_)) : QString{};
}
void StoragePreviewModel::setRetentionEditable(bool enabled) {
    if (retention_editable_ == enabled) return;
    retention_editable_ = enabled; Q_EMIT changed();
}
bool StoragePreviewModel::saveRetentionPolicy(int raw, int index, int rawPressure, int indexPressure, int freePercent, bool confirmed) {
    const auto refuse = [this](const QString& reason) {
        retention_notice_ = reason; Q_EMIT retentionChanged(); return false;
    };
    if (!retentionEditable() || !confirmed || raw < 0 || index < 0 || rawPressure < 0 || indexPressure < 0 || freePercent < 0 ||
        retention_policy_.revision == std::numeric_limits<std::uint64_t>::max())
        return refuse(tr("Stop the owned manager and explicitly confirm the policy before saving."));
    const storage::OperationalRetentionPolicy next{retention_policy_.revision + 1,
        static_cast<std::uint64_t>(raw), static_cast<std::uint64_t>(index), static_cast<std::uint64_t>(rawPressure),
        static_cast<std::uint64_t>(indexPressure), static_cast<std::uint64_t>(freePercent)};
    if (!storage::valid_retention_policy(next))
        return refuse(tr("Invalid policy: pressure needs a free-space threshold and an age floor no greater than the normal age."));
    StorageLocations value;
    const auto encode = [&](std::size_t role, std::string& primary, std::vector<std::string>& overflow) {
        for (std::size_t n = 0; n < slots_[role].size(); ++n) {
            const auto path = slots_[role][n].saved.toStdString();
            if (n == 0) primary = path; else overflow.push_back(path);
        }
    };
    encode(0, value.raw, value.raw_overflow); encode(1, value.index, value.index_overflow);
    value.raw_primary = preferred_[0]; value.index_primary = preferred_[1]; value.retention = next;
    if (!QDir().mkpath(configRoot_) || !save_locations(QFile::encodeName(configRoot_).constData(), value)) {
        // A failed directory sync can leave publication uncertain. Disable
        // automatic retention for this session rather than launch with stale policy.
        retention_policy_ = {next.revision, 0, 0, 0, 0, 0};
        return refuse(tr("Policy save failed or is uncertain. Retention disabled for this desktop session; verify and save again before starting."));
    }
    retention_policy_ = next;
    retention_notice_ = tr("Retention policy saved. Applies on the next owned-manager start.");
    Q_EMIT retentionChanged(); return true;
}
QString StoragePreviewModel::localDirectory(const QUrl& url) const {
    // Do not coerce remote URLs or file URLs with an authority into local paths.
    if (!url.isValid() || !url.isLocalFile() || !url.host().isEmpty() ||
        url.hasQuery() || url.hasFragment()) { return {}; }
    const auto path = url.toLocalFile();
    return path.size() <= 4095 ? path : QString{};
}
void StoragePreviewModel::inspect(const QString& path, bool rawRole) { start(rawRole ? Operation::Raw : Operation::Index, selected_[rawRole ? 0U : 1U], path); }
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
        success = persist(inspectedSlot_, committed) && success;
    }
    restoring_ = false;
    slot(inspectedSlot_).state = success ? 2 : 3;

    completionCode_ = success ? "success" : (transportSuccess ? "invalid-response" : failureCode);
    status_.clear();
    Q_EMIT changed();
    QTimer::singleShot(0, this, &StoragePreviewModel::restoreNext);
}
} // namespace knetsentry::desktop
