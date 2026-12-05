// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "daemon_control.hpp"

#include <QDir>
#include <QRandomGenerator>
#include <utility>
#include <QFileInfo>
#include <QFile>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <QStringList>
#include <unistd.h>
#include <csignal>
#include <sys/prctl.h>

namespace knetsentry::desktop {
DaemonControl::DaemonControl(ServiceHealthModel& health, bool external, const QString& program)
    : health_(health), external_(external), program_(program) {
    volume_poll_.setInterval(5000);
    volume_exchange_.setInterval(25);
    connect(&volume_poll_, &QTimer::timeout, this, &DaemonControl::pollVolumes);
    connect(&volume_exchange_, &QTimer::timeout, this, &DaemonControl::advanceVolumes);
    transition_.setInterval(250);
    pulse_timer_.setSingleShot(true);
    pulse_timer_.setInterval(900);
    child_.setProcessChannelMode(QProcess::ForwardedChannels);
    // Crash fallback: a child must not survive loss of its owning desktop.
    // Normal close still uses the existing graceful shutdown and reaping.
    const auto parent_pid = ::getpid();
    child_.setChildProcessModifier([parent_pid] {
        if (::prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || ::getppid() != parent_pid) {
            ::_exit(125);
        }
    });
    connect(&health_, &ServiceHealthModel::changed, this, &DaemonControl::healthChanged);
    connect(&transition_, &QTimer::timeout, this, &DaemonControl::tick);
    connect(&pulse_timer_, &QTimer::timeout, this, [this] {
        pulse_ = false;
        Q_EMIT changed();
    });
    connect(&child_, &QProcess::started, this, [this] {
        if (phase_ == Phase::Starting) { health_.start(); }
        else if (timed_out_) { child_.terminate(); }
        Q_EMIT changed();
    });
    connect(&child_, &QProcess::finished, this, &DaemonControl::finished);
    connect(&child_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) { finished(-1, QProcess::NormalExit); }
    });
}

DaemonControl::~DaemonControl() {
    static_cast<void>(shutdown());
}

bool DaemonControl::removeEmptyDirectory() {
    if (!directory_) { return true; }
    // Never recursively delete unexpected data or a stale socket. Only the
    // empty private directory created by this controller may be removed.
    const bool removed = QDir().rmdir(directory_->path());
    directory_.reset();
    return removed;
}

bool DaemonControl::shutdown() {
    if (shutting_down_) { return shutdown_clean_; }
    shutting_down_ = true;
    disconnect(&health_, nullptr, this, nullptr);
    disconnect(&child_, nullptr, this, nullptr);
    resetVolumes();
    transition_.stop();
    pulse_timer_.stop();
    pulse_ = false;
    if (!external_) { health_.setDirectory(QString{}); }
    if (child_.state() == QProcess::Starting) {
        // A terminate() issued before QProcess has a child PID is not reliable.
        static_cast<void>(child_.waitForStarted(1000));
    }
    if (phase_ == Phase::Starting && child_.state() == QProcess::Running && directory_) {
        // The manager blocks SIGTERM before creating its socket. Give a newly
        // exec'd child a short bounded opportunity to install that signal mask.
        QElapsedTimer readiness;
        readiness.start();
        while (child_.state() == QProcess::Running && readiness.elapsed() < 1000 &&
               !QFileInfo::exists(directory_->filePath(QStringLiteral("manager.sock")))) {
            static_cast<void>(child_.waitForFinished(20));
        }
    }
    if (child_.state() != QProcess::NotRunning) {
        child_.terminate();
        if (!child_.waitForFinished(3000) && child_.state() != QProcess::NotRunning) {
            shutdown_clean_ = false;
            child_.kill();
            static_cast<void>(child_.waitForFinished(3000));
        }
    }
    if (child_.state() != QProcess::NotRunning) {
        // QProcess's destructor remains the last child-only cleanup fallback.
        // Never remove its directory while a process may still be using it.
        shutdown_clean_ = false;
        return false;
    }
    if (directory_) {
        if (child_.exitStatus() != QProcess::NormalExit || child_.exitCode() != 0) {
            shutdown_clean_ = false;
        }
        if (!removeEmptyDirectory()) { shutdown_clean_ = false; }
    }
    return shutdown_clean_;
}

bool DaemonControl::canStart() const {
    return !shutting_down_ && !external_ && ::geteuid() != 0 && child_.state() == QProcess::NotRunning &&
           (phase_ == Phase::Idle || phase_ == Phase::Stopped || phase_ == Phase::Failed);
}
bool DaemonControl::canStop() const {
    return !shutting_down_ && !external_ && child_.state() == QProcess::Running &&
           (phase_ == Phase::Running || phase_ == Phase::Failed);
}
int DaemonControl::tone() const {
    if (::geteuid() == 0 || phase_ == Phase::Failed || phase_ == Phase::Stopped) { return 0; }
    if (phase_ == Phase::Starting || phase_ == Phase::Stopping) { return 1; }
    if (health_.available()) { return 2; }
    if (health_.queryState() == service::HealthQueryState::Pending ||
        health_.queryState() == service::HealthQueryState::Idle) {
        return 1;
    }
    return 0;
}
QString DaemonControl::status() const {
    if (::geteuid() == 0) { return tr("Daemon controls unavailable as root"); }
    if (phase_ == Phase::Stopped) { return tr("Desktop-owned daemon stopped"); }
    if (phase_ == Phase::Starting) { return tr("Starting desktop-owned daemon…"); }
    if (phase_ == Phase::Stopping) { return tr("Stopping desktop-owned daemon…"); }
    if (phase_ == Phase::Failed) {
        return child_.state() == QProcess::NotRunning
            ? (storage_requested_ ? tr("Storage startup failed — check directory access; start to retry")
                                  : tr("Desktop-owned daemon failed — start to retry"))
            : tr("Daemon transition timed out — stop to retry shutdown");
    }
    if (external_) { return tr("%1 — externally managed; controls disabled").arg(health_.status()); }
    if (storage_child_ && phase_ == Phase::Running && health_.available()) {
        return tr("%1 — storage opened; monitoring coverage not established").arg(health_.status());
    }
    return health_.status();
}

void DaemonControl::configureNetwork(const QString& helper, const QString& scope) {
    network_helper_ = helper; network_scope_ = scope;
}
void DaemonControl::configureDiscovery(const QString& scope) { discovery_scope_ = scope; }
void DaemonControl::configureStorage(const QString& auditRoot) {
    if (external_ || phase_ != Phase::Idle) return;
    audit_root_ = auditRoot;
}
void DaemonControl::configureIngress(const QString& profile, const QString& registry) {
    if (external_ || phase_ != Phase::Idle) return;
    ingress_profile_ = profile; ingress_registry_ = registry;
}
void DaemonControl::configureVolumeStorage() {
    if (!external_ && phase_ == Phase::Idle) volume_mode_ = true;
}
void DaemonControl::configureRetention(const QString& policy) {
    if (!external_ && volume_mode_ && canStart()) retention_policy_ = policy;
}
void DaemonControl::setStoragePools(QStringList raw, QStringList index) {
    // Empty trailing UI slots have no effect on the running writer.
    while (raw.size() > 1 && raw.constLast().isEmpty()) raw.removeLast();
    while (index.size() > 1 && index.constLast().isEmpty()) index.removeLast();
    if (raw == raw_pool_ && index == index_pool_) return;
    raw_pool_ = std::move(raw); index_pool_ = std::move(index);
    selected_raw_ = raw_pool_.value(0); selected_index_ = index_pool_.value(0);
    resetVolumes();
    if (canStop() && phase_ == Phase::Running) { storage_restart_ = true; stopManager(); }
    else if (phase_ == Phase::Starting) { storage_restart_ = true; }
    else if (phase_ == Phase::Failed && canStart()) startManager();
}
void DaemonControl::resetVolumes() {
    volume_poll_.stop(); volume_exchange_.stop(); volume_client_.cancel();
    volume_busy_ = false; volume_rotation_ = false; volume_degraded_ = false; active_raw_ = active_index_ = -1;
    volume_status_.clear();
    Q_EMIT volumeChanged();
}
void DaemonControl::pollVolumes() {
    if (!volume_mode_ || volume_busy_ || phase_ != Phase::Running || !directory_ || !storage_child_) return;
    const auto path = QFile::encodeName(directory_->path());
    const auto id = QByteArray::number(QRandomGenerator::system()->generate64(), 16).rightJustified(16, '0');
    volume_client_.begin_volumes(path.constData(), id.constData(), service::VolumeRequest{-1, -1, volume_cursor_});
    volume_busy_ = true; volume_rotation_ = false;
    volume_exchange_.start();
    Q_EMIT volumeChanged();
}
void DaemonControl::requestPrimary(bool raw, int slot) {
    if (!volumeMode() || !volumeReady() || phase_ != Phase::Running || !directory_ ||
        slot < 0 || slot >= 128 || (raw ? raw_pool_ : index_pool_).value(slot).isEmpty()) return;
    const auto path = QFile::encodeName(directory_->path());
    const auto id = QByteArray::number(QRandomGenerator::system()->generate64(), 16).rightJustified(16, '0');
    volume_client_.begin_volumes(path.constData(), id.constData(), raw ? service::VolumeRequest{slot, -1} : service::VolumeRequest{-1, slot});
    volume_busy_ = true; volume_rotation_ = true;
    volume_status_ = tr("Storage switch requested — waiting for manager confirmation.");
    volume_exchange_.start(); Q_EMIT volumeChanged();
}
void DaemonControl::advanceVolumes() {
    volume_client_.advance();
    if (volume_client_.state() == service::HealthQueryState::Pending) return;
    volume_exchange_.stop(); volume_busy_ = false;
    const auto result = volume_client_.volumes();
    volume_client_.cancel();
    if (!result || raw_pool_.value(result->raw).isEmpty() || index_pool_.value(result->index).isEmpty()) {
        active_raw_ = active_index_ = -1;
        volume_status_ = tr("Active storage unavailable — awaiting verified manager status.");
    } else {
        active_raw_ = result->raw; active_index_ = result->index;
        // Consume committed transitions in order, including intermediate switches
        // that happened between polls. Rotation replies never advance the journal.
        if (result->cursor >= 0) {
            if (result->event_raw >= 0) {
                if (last_raw_ >= 0 && last_raw_ != result->event_raw) Q_EMIT primaryChanged(true, result->event_raw);
                if (last_index_ >= 0 && last_index_ != result->event_index) Q_EMIT primaryChanged(false, result->event_index);
                last_raw_ = result->event_raw; last_index_ = result->event_index;
            } else {
                last_raw_ = active_raw_; last_index_ = active_index_;
            }
            volume_cursor_ = result->cursor;
        }
        if (volume_degraded_ != result->degraded) {
            volume_degraded_ = result->degraded;
            Q_EMIT storageAvailabilityChanged(volume_degraded_);
        }
        if (result->degraded) {
            volume_status_ = tr("Storage degraded — evidence availability or writable capacity is incomplete; awaiting verified recovery.");
        } else if (result->pending) {
            volume_status_ = tr("Storage switch queued — waiting for pending indexing to complete.");
        } else if (!result->accepted) {
            volume_status_ = tr("Storage switch refused by manager.");
        } else {
            volume_status_ = volume_rotation_ ? tr("Storage primary confirmed by manager.") : tr("Active storage verified by manager.");
        }
    }
    if (result && result->cursor >= 0 && !retention_policy_.isEmpty()) {
        switch (result->retention_status) {
        case 1: volume_status_ += tr(" Retention: waiting for first qualified scan."); break;
        case 2: volume_status_ += tr(" Retention: last scan completed; no eligible evidence reclaimed."); break;
        case 3: volume_status_ += tr(" Retention: evidence reclamation completed."); break;
        case 4: volume_status_ += tr(" Retention: aged active generation sealed."); break;
        case 5: volume_status_ += tr(" Retention: last operation refused; no new success asserted."); break;
        default: volume_status_ += tr(" Retention status unavailable."); break;
        }
    }
    const bool drain = result && active_raw_ >= 0 && (volume_rotation_ || (result->cursor >= 0 && result->cursor < result->total));
    volume_rotation_ = false;
    if (drain) { pollVolumes(); }
    Q_EMIT volumeChanged();
}
void DaemonControl::setStorageSelection(const QString& raw, const QString& index) {
    selected_raw_ = raw; selected_index_ = index;
}
void DaemonControl::applyStorageSelection(const QString& raw, const QString& index) {
    if (selected_raw_ == raw && selected_index_ == index) return;
    setStorageSelection(raw, index);
    if (canStop() && phase_ == Phase::Running) {
        storage_restart_ = true;
        stopManager();
    } else if (phase_ == Phase::Starting) {
        storage_restart_ = true;
    } else if (phase_ == Phase::Failed && canStart()) {
        startManager();
    }
}
QString DaemonControl::approvedQueryDirectory() const {
    return storage_child_ && phase_ == Phase::Running && health_.available() && directory_
        ? directory_->path() : QString{};
}

void DaemonControl::startManager() {
    if (!canStart()) { return; }
    const QFileInfo executable(program_);
    if (!executable.isAbsolute() || !executable.isFile() || !executable.isExecutable()) {
        phase_ = Phase::Failed;
        Q_EMIT changed();
        return;
    }
    storage_requested_ = !audit_root_.isEmpty() && !selected_raw_.isEmpty() && !selected_index_.isEmpty();
    if (volume_mode_ && !audit_root_.isEmpty() && !storage_requested_ &&
        (QFileInfo::exists(audit_root_ + QStringLiteral("/volume-state")) ||
         QFileInfo::exists(audit_root_ + QStringLiteral("/volume-anchor")))) {
        phase_ = Phase::Failed; Q_EMIT changed(); return;
    }
    if ((!ingress_profile_.isEmpty() || !ingress_registry_.isEmpty()) &&
        (!storage_requested_ || !volume_mode_ || ingress_profile_.isEmpty() || ingress_registry_.isEmpty())) {
        phase_ = Phase::Failed; Q_EMIT changed(); return;
    }
    if ((!network_helper_.isEmpty() || !network_scope_.isEmpty()) &&
        (!storage_requested_ || !volume_mode_ || network_helper_.isEmpty() || network_scope_.isEmpty())) {
        phase_ = Phase::Failed; Q_EMIT changed(); return;
    }
    if (!discovery_scope_.isEmpty() && (!storage_requested_ || !volume_mode_)) {
        phase_ = Phase::Failed; Q_EMIT changed(); return;
    }
    storage_child_ = storage_requested_;
    QStringList storageArguments;
    if (storage_child_) {
        struct stat info{};
        const auto root = QFile::encodeName(audit_root_);
        const auto parent = QFileInfo(audit_root_).absolutePath();
        if (!QDir().mkpath(parent) ||
            (::mkdir(root.constData(), 0700) != 0 && errno != EEXIST) ||
            selected_raw_.isEmpty() || selected_index_.isEmpty() ||
            !QDir::isAbsolutePath(audit_root_) || QFileInfo(audit_root_).canonicalFilePath() != audit_root_ ||
            ::lstat(root.constData(), &info) != 0 || !S_ISDIR(info.st_mode) ||
            info.st_uid != ::geteuid() || (info.st_mode & 07777U) != 0700U) {
            phase_ = Phase::Failed; Q_EMIT changed(); return;
        }
        QStringList volumeArguments;
        if (volume_mode_) {
            const auto statePath = audit_root_ + QStringLiteral("/volume-state");
            const auto stateName = QFile::encodeName(statePath);
            const auto anchorName = QFile::encodeName(audit_root_ + QStringLiteral("/volume-anchor"));
            // Before the external anchor exists, create and synchronize a
            // bootstrap marker inside the state directory. The native owner
            // removes it only after establishment is durable, before admission.
            const bool anchored = ::lstat(anchorName.constData(), &info) == 0;
            if (!anchored && errno != ENOENT) { phase_ = Phase::Failed; Q_EMIT changed(); return; }
            if (!anchored && ::mkdir(stateName.constData(), 0700) != 0 && errno != EEXIST) {
                phase_ = Phase::Failed; Q_EMIT changed(); return;
            }
            if (::lstat(stateName.constData(), &info) != 0 || !S_ISDIR(info.st_mode) ||
                info.st_uid != ::geteuid() || (info.st_mode & 07777U) != 0700U ||
                QFileInfo(statePath).canonicalFilePath() != statePath) { phase_ = Phase::Failed; Q_EMIT changed(); return; }
            const int stateFd = ::open(stateName.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (stateFd < 0) { phase_ = Phase::Failed; Q_EMIT changed(); return; }
            bool created = ::fstatat(stateFd, "bootstrap", &info, AT_SYMLINK_NOFOLLOW) == 0;
            bool valid = created || errno == ENOENT;
            if (valid && !anchored && !created) {
                valid = QDir(statePath).entryList(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot).isEmpty();
                if (valid) {
                    const int marker = ::openat(stateFd, ".", O_WRONLY | O_TMPFILE | O_CLOEXEC, 0600);
                    if (marker < 0) valid = false;
                    else {
                        const auto source = QByteArrayLiteral("/proc/self/fd/") + QByteArray::number(marker);
                        valid = ::write(marker, "KSB1\n", 5) == 5 && ::fsync(marker) == 0 &&
                            ::linkat(AT_FDCWD, source.constData(), stateFd, "bootstrap", AT_SYMLINK_FOLLOW) == 0 && ::fsync(stateFd) == 0;
                        static_cast<void>(::close(marker));
                    }
                    created = valid;
                }
            }
            if (valid && created) {
                const int marker = ::openat(stateFd, "bootstrap", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
                char bytes[6]{};
                valid = marker >= 0 && ::fstat(marker, &info) == 0 && S_ISREG(info.st_mode) &&
                    info.st_uid == ::geteuid() && info.st_nlink == 1 && (info.st_mode & 07777U) == 0600U &&
                    info.st_size == 5 && ::read(marker, bytes, sizeof(bytes)) == 5 && QByteArray(bytes, 5) == QByteArrayLiteral("KSB1\n") &&
                    ::fsync(stateFd) == 0;
                if (marker >= 0) static_cast<void>(::close(marker));
            }
            static_cast<void>(::close(stateFd));
            if (!valid) { phase_ = Phase::Failed; Q_EMIT changed(); return; }
            if (!anchored) {
                if (!created) { phase_ = Phase::Failed; Q_EMIT changed(); return; }
                const int anchor = ::open(anchorName.constData(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (anchor < 0) { phase_ = Phase::Failed; Q_EMIT changed(); return; }
                const bool durableAnchor = ::fsync(anchor) == 0;
                static_cast<void>(::close(anchor));
                if (!durableAnchor) { phase_ = Phase::Failed; Q_EMIT changed(); return; }
            }
            if (::lstat(anchorName.constData(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
                info.st_uid != ::geteuid() || (info.st_mode & 07777U) != 0600U || info.st_size != 0) {
                phase_ = Phase::Failed; Q_EMIT changed(); return;
            }
            volumeArguments << QStringLiteral("--storage-volume-state") << statePath;
            if (!retention_policy_.isEmpty()) volumeArguments << QStringLiteral("--retention-policy") << retention_policy_;
            if (created) volumeArguments << QStringLiteral("--storage-volume-init") << QStringLiteral("yes");
            for (qsizetype n = 1; n < raw_pool_.size(); ++n)
                volumeArguments << QStringLiteral("--storage-raw-next") << (raw_pool_.at(n).isEmpty() ? QStringLiteral("-") : raw_pool_.at(n));
            for (qsizetype n = 1; n < index_pool_.size(); ++n)
                volumeArguments << QStringLiteral("--storage-index-next") << (index_pool_.at(n).isEmpty() ? QStringLiteral("-") : index_pool_.at(n));
        }
        // Never reuse/truncate an audit session; preserve it on close/failure.
        QTemporaryDir audit(audit_root_ + QStringLiteral("/session-XXXXXX"));
        if (!audit.isValid()) { phase_ = Phase::Failed; Q_EMIT changed(); return; }
        audit.setAutoRemove(false);
        const int auditParent = ::open(root.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (auditParent < 0) { phase_ = Phase::Failed; Q_EMIT changed(); return; }
        const bool durable = ::fsync(auditParent) == 0;
        static_cast<void>(::close(auditParent));
        if (!durable) { phase_ = Phase::Failed; Q_EMIT changed(); return; }
        storageArguments = QStringList{QStringLiteral("--storage-raw"), selected_raw_,
            QStringLiteral("--storage-index"), selected_index_,
            QStringLiteral("--audit-dir"), audit.path(), QStringLiteral("--index-pending"), QStringLiteral("yes")} + volumeArguments;
        if (!ingress_profile_.isEmpty()) storageArguments << QStringLiteral("--ingress-profile") << ingress_profile_
            << QStringLiteral("--enrollment-dir") << ingress_registry_;
    }
    directory_ = std::make_unique<QTemporaryDir>(QStringLiteral("/tmp/ks29-XXXXXX"));
    if (!directory_->isValid()) {
        directory_.reset();
        phase_ = Phase::Failed;
        Q_EMIT changed();
        return;
    }
    directory_->setAutoRemove(false);
    phase_ = Phase::Starting;
    timed_out_ = false;
    health_.setDirectory(directory_->path());
    child_.setProgram(program_);
    if (!network_helper_.isEmpty()) {
        storageArguments << QStringLiteral("--lan-sensor") << network_helper_ << QStringLiteral("--lan-scope") << network_scope_;
        network_helper_.clear(); network_scope_.clear();
    }
    if (!discovery_scope_.isEmpty()) {
        storageArguments << QStringLiteral("--lan-discovery") << discovery_scope_;
        discovery_scope_.clear();
    }
    child_.setArguments(QStringList{QStringLiteral("--ipc-dir"), directory_->path()} + storageArguments);
    deadline_.start();
    transition_.start();
    child_.start();
    Q_EMIT changed();
}

void DaemonControl::stopManager() {
    if (!canStop()) { return; }
    resetVolumes();
    phase_ = Phase::Stopping;
    timed_out_ = false;
    pulse_timer_.stop();
    pulse_ = false;
    health_.setDirectory(QString{});
    deadline_.start();
    transition_.start();
    child_.terminate();
    Q_EMIT changed();
}

void DaemonControl::healthChanged() {
    if (phase_ == Phase::Starting && health_.available() && child_.state() == QProcess::Running) {
        phase_ = Phase::Running;
        transition_.stop();
        if (storage_restart_) { stopManager(); return; }
        if (volume_mode_ && storage_child_) { pollVolumes(); volume_poll_.start(); }
    }
    if (health_.available() && (external_ || phase_ == Phase::Running)) {
        pulse_ = true;
        pulse_timer_.start();
    } else {
        pulse_ = false;
        pulse_timer_.stop();
    }
    Q_EMIT changed();
}

void DaemonControl::tick() {
    if (deadline_.elapsed() >= 5000) {
        transition_.stop();
        timed_out_ = true;
        phase_ = Phase::Failed;
        health_.setDirectory(QString{});
        if (child_.state() == QProcess::Running) { child_.terminate(); }
        Q_EMIT changed();
        return;
    }
    if (phase_ == Phase::Starting && child_.state() == QProcess::Running) { health_.refresh(); }
}

void DaemonControl::finished(int code, QProcess::ExitStatus status) {
    resetVolumes();
    const bool superseded_start = phase_ == Phase::Starting && storage_restart_;
    const bool stale = directory_ && QFileInfo::exists(directory_->filePath(QStringLiteral("manager.sock")));
    const bool stopped = phase_ == Phase::Stopping && code == 0 &&
                         status == QProcess::NormalExit && !stale;
    transition_.stop();
    pulse_timer_.stop();
    pulse_ = false;
    phase_ = stopped && !timed_out_ ? Phase::Stopped : Phase::Failed;
    health_.setDirectory(QString{});
    // Preserve stale entries and any unexpected data; never reuse a directory.
    const bool clean = removeEmptyDirectory();
    if (!clean) { phase_ = Phase::Failed; }
    const bool restart = storage_restart_ && clean && !timed_out_ && !stale &&
        (phase_ == Phase::Stopped || superseded_start);
    storage_restart_ = false;
    if (volume_mode_ && phase_ == Phase::Failed) {
        volume_status_ = tr("Storage manager unavailable — restore configured locations and retry; no replacement manifest created.");
        Q_EMIT volumeChanged();
    }
    Q_EMIT changed();
    if (restart) startManager();
}
} // namespace knetsentry::desktop
