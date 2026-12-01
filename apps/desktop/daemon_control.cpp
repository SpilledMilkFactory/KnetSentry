// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "daemon_control.hpp"

#include <QDir>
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

void DaemonControl::configureStorage(const QString& auditRoot) {
    if (external_ || phase_ != Phase::Idle) return;
    audit_root_ = auditRoot;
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
            QStringLiteral("--audit-dir"), audit.path(), QStringLiteral("--index-pending"), QStringLiteral("yes")};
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
    child_.setArguments(QStringList{QStringLiteral("--ipc-dir"), directory_->path()} + storageArguments);
    deadline_.start();
    transition_.start();
    child_.start();
    Q_EMIT changed();
}

void DaemonControl::stopManager() {
    if (!canStop()) { return; }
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
    Q_EMIT changed();
    if (restart) startManager();
}
} // namespace knetsentry::desktop
