// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "live_lan_model.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QProcessEnvironment>
#include <array>

namespace knetsentry::desktop {
namespace {
QString label(const core::live_lan::Binding& binding) {
    return QStringLiteral("%1 — %2/%3 (local %4)")
        .arg(QString::fromStdString(binding.interface),
             QString::fromStdString(core::live_lan::address_text(binding.address & binding.mask)))
        .arg(core::live_lan::prefix_length(binding.mask))
        .arg(QString::fromStdString(core::live_lan::address_text(binding.address)));
}
// Do not elevate a build-tree executable or trust a PATH/environment override.
QString sensorPath() {
    return QStringLiteral("/usr/local/libexec/knetsentry-live2-sensor");
}
bool trustedSensorPath() {
    const auto sensor_path = sensorPath();
    for (const auto& path : {QStringLiteral("/"), QStringLiteral("/usr"),
            QStringLiteral("/usr/local"), QStringLiteral("/usr/local/libexec"), sensor_path}) {
        const QFileInfo info(path);
        if (!info.exists() || info.isSymLink() || info.ownerId() != 0U ||
            info.permission(QFileDevice::WriteGroup) || info.permission(QFileDevice::WriteOther) ||
            (path == sensor_path ? (!info.isFile() || !info.isExecutable()) : !info.isDir())) { return false; }
    }
    return true;
}
} // namespace
LiveLanModel::LiveLanModel(bool enabled) : enabled_(enabled) {
    summary_ = tr("Local observations stopped — approval required");
    passive_summary_ = tr("Passive packet sampling disabled");
    evidence_summary_ = tr("Evidence persistence disabled");
    timer_.setInterval(2000);
    connect(&timer_, &QTimer::timeout, this, &LiveLanModel::sample);
}
void LiveLanModel::setManagerReady(bool ready) {
    const bool next = enabled_ && ready;
    if (ready_ == next) { return; }
    ready_ = next;
    if (!ready_ && active()) { clear(tr("Local observations stopped — manager unavailable")); }
    else { Q_EMIT changed(); }
}
void LiveLanModel::refreshChoices() {
    if (!enabled_ || active()) { return; }
    candidates_ = core::live_lan::candidates();
    choices_.clear();
    for (const auto& binding : candidates_) { choices_.append(label(binding)); }
    Q_EMIT changed();
}
void LiveLanModel::approve(int selection, bool passive_requested, bool evidence_requested) {
    if (!enabled_ || !ready_ || active() || selection < 0 ||
        static_cast<std::size_t>(selection) >= candidates_.size()) { return; }
    topology_ = std::make_unique<core::LinuxTopology>();
    binding_ = candidates_[static_cast<std::size_t>(selection)];
    evidence_summary_ = tr("Evidence persistence disabled");
    previous_.reset();
    elapsed_.invalidate();
    sample();
    if (active()) {
        passive_requested_ = passive_requested;
        if (evidence_requested) { startEvidence(); }
        if (passive_requested_) { startPassive(); }
        timer_.start();
        Q_EMIT changed();
    }
}
void LiveLanModel::clear(const QString& reason) {
    timer_.stop();
    detector_.reset();
    evidence_.reset();
    evidence_summary_ = tr("Evidence persistence stopped — previously stored records retained");
    stopPassive();
    passive_requested_ = false;
    passive_summary_ = tr("Passive packet sampling disabled");
    relationships_.reset();
    binding_.reset();
    topology_.reset();
    previous_.reset();
    elapsed_.invalidate();
    candidates_.clear();
    choices_.clear();
    details_.clear();
    summary_ = reason;
    Q_EMIT changed();
}
void LiveLanModel::stop() {
    clear(tr("Local observations stopped — approval required"));
}
void LiveLanModel::sample() {
    if (!ready_ || !binding_ || !topology_ || topology_->check_changes() != core::TopologyState::Current) {
        clear(tr("Local observations unavailable — topology changed or cannot be verified; approve again"));
        return;
    }
    const auto result = core::live_lan::sample(*binding_, true);
    if (!result || topology_->check_changes() != core::TopologyState::Current) {
        clear(tr("Local observations unavailable — scope or kernel sample failed; approve again"));
        return;
    }
    relationships_ = core::live_lan::relationships(*binding_, *result, true);
    if (!relationships_) {
        clear(tr("Local observations unavailable — relationship sample rejected; approve again"));
        return;
    }
    QString rate = tr("Interface traffic rate: collecting baseline");
    if (previous_ && elapsed_.isValid()) {
        const auto ms = elapsed_.elapsed();
        if (ms > 0 && ms <= 10000 && result->counters.received >= previous_->received &&
            result->counters.transmitted >= previous_->transmitted) {
            const auto seconds = static_cast<double>(ms) / 1000.0;
            rate = tr("Interface RX %1 KiB/s · TX %2 KiB/s")
                .arg(static_cast<double>(result->counters.received - previous_->received) / seconds / 1024.0, 0, 'f', 1)
                .arg(static_cast<double>(result->counters.transmitted - previous_->transmitted) / seconds / 1024.0, 0, 'f', 1);
        } else {
            if (detector_) { detector_->reset_connections(); }
            rate = tr("Interface traffic rate unavailable — reset or sampling gap");
        }
    }
    previous_ = result->counters;
    elapsed_.start();
    summary_ = tr("LOCAL OBSERVATIONS · %1 cached IPv4 neighbors · %2 established local TCP sockets · %3")
        .arg(static_cast<qulonglong>(result->neighbors.size()))
        .arg(static_cast<qulonglong>(result->local_tcp_connections)).arg(rate);
    QStringList addresses;
    for (const auto address : result->neighbors) { addresses.append(QString::fromStdString(core::live_lan::address_text(address))); }
    details_ = tr("Approved scope: %1\n%2\nCached IPv4 addresses (not verified devices or current reachability):\n%3\n"
                  "Interface totals: RX %4 bytes · TX %5 bytes (all traffic on this interface, not just the selected prefix).\n"
                  "TCP count: established IPv4 sockets on this host with the selected local address and an in-scope peer. No direction or identity asserted.")
        .arg(label(*binding_), summary_, addresses.isEmpty() ? tr("No qualifying cached entries") : addresses.join(QLatin1Char('\n')))
        .arg(static_cast<qulonglong>(result->counters.received)).arg(static_cast<qulonglong>(result->counters.transmitted));
    if (evidence_) {
        try { evidenceResult(evidence_->append_snapshot(*result)); }
        catch (...) { evidenceResult(storage::live::Outcome::Unavailable); }
    }
    updatePassive();
    Q_EMIT changed();
}
int LiveLanModel::cachedNeighborCount() const noexcept {
    return relationshipsAvailable() ? static_cast<int>(relationships_->cached_addresses.size()) : -1;
}
int LiveLanModel::scopedTcpCount() const noexcept {
    return relationshipsAvailable() ? static_cast<int>(relationships_->local_tcp_connections) : -1;
}
QString LiveLanModel::relationshipScope() const {
    return relationshipsAvailable() ? label(*binding_) : QString{};
}
QStringList LiveLanModel::cachedAddresses() const {
    QStringList addresses;
    if (relationshipsAvailable()) {
        for (const auto address : relationships_->cached_addresses) {
            addresses.append(QString::fromStdString(core::live_lan::address_text(address)));
        }
    }
    return addresses;
}
void LiveLanModel::startEvidence() {
    if (!binding_ || !ready_ || !topology_ || topology_->check_changes() != core::TopologyState::Current) {
        evidence_summary_ = tr("Evidence unavailable — scope no longer current");
        return;
    }
    try {
        const auto directory = QDir::homePath() + QStringLiteral("/.knetsentry-live-evidence");
        evidence_ = std::make_unique<storage::live::EvidenceStore>(directory.toStdString(), *binding_, true);
        detector_ = std::make_unique<detection::live::SessionDetector>(*binding_, evidence_->records(), passive_requested_);
        evidence_summary_ = tr("Evidence ready — %1 previously stored records; awaiting next sample")
            .arg(static_cast<qulonglong>(evidence_->records()));
    } catch (...) {
        detector_.reset();
        evidence_.reset();
        evidence_summary_ = tr("Evidence unavailable — private local store refused; no fallback");
    }
}
void LiveLanModel::evidenceResult(storage::live::Outcome result) {
    if (result == storage::live::Outcome::Stored && evidence_) {
        evidence_summary_ = tr("Evidence durably written — %1 / 8192 total records")
            .arg(static_cast<qulonglong>(evidence_->records()));
        // Evaluate only the readback of the newly durable record, never history.
        const auto record = evidence_->read(evidence_->records());
        if (record && detector_ && topology_ && topology_->check_changes() == core::TopologyState::Current &&
            detector_->consume(*record)) { return; }
        result = storage::live::Outcome::Unavailable;
    }
    detector_.reset();
    evidence_.reset();
    evidence_summary_ = result == storage::live::Outcome::Full
        ? tr("Evidence stopped — capacity reached; existing records retained")
        : tr("Evidence stopped — admission or storage failed; last write may be uncertain");
}
bool LiveLanModel::detectionAttention() const noexcept {
    return detector_ && detector_->valid() &&
        (detector_->connections().active || detector_->sampling_limit().active);
}
QString LiveLanModel::detectionSummary() const {
    if (!detector_ || !detector_->valid()) {
        return tr("Local review rules unavailable — active durable evidence required");
    }
    const auto describe = [](const detection::live::Finding& finding, const QString& name) {
        if (!finding.observed) { return tr("%1: awaiting evidence").arg(name); }
        if (!finding.active) { return tr("%1: no active threshold finding (last evidence #%2)")
            .arg(name).arg(static_cast<qulonglong>(finding.last_sequence)); }
        return tr("REVIEW · %1 (evidence #%2 through #%3)").arg(name)
            .arg(static_cast<qulonglong>(finding.first_sequence)).arg(static_cast<qulonglong>(finding.last_sequence));
    };
    const auto connections = describe(detector_->connections(), tr("Sustained local TCP count"));
    const auto passive = detector_->passive_available()
        ? describe(detector_->sampling_limit(), tr("Repeated passive batch limit"))
        : tr("Passive review unavailable — source inactive");
    return connections + QLatin1Char('\n') + passive;
}
void LiveLanModel::startPassive() {
    if (!binding_ || !passive_requested_ || passive_process_.state() != QProcess::NotRunning || !trustedSensorPath()) {
        if (detector_) { detector_->withdraw_passive(); }
        passive_summary_ = tr("Passive sampling unavailable — reviewed helper not provisioned or not executable");
        return;
    }
    passive_pending_.clear();
    passive_elapsed_.start();
    passive_summary_ = tr("Passive sampling starting — awaiting bounded observations");
    QProcessEnvironment environment;
    environment.insert(QStringLiteral("LC_ALL"), QStringLiteral("C"));
    passive_process_.setProcessEnvironment(environment);
    passive_process_.setStandardInputFile(QProcess::nullDevice());
    passive_process_.setStandardErrorFile(QProcess::nullDevice());
    passive_process_.start(sensorPath(), {QStringLiteral("--approved-session"),
        QString::number(QCoreApplication::applicationPid()), QString::fromStdString(binding_->interface),
        QString::number(binding_->index), QString::number(binding_->address), QString::number(binding_->mask)});
}
void LiveLanModel::stopPassive() {
    if (detector_) { detector_->withdraw_passive(); }
    if (passive_process_.state() != QProcess::NotRunning) {
        passive_process_.kill();
        (void)passive_process_.waitForFinished(1000);
    }
    passive_elapsed_.invalidate();
    passive_pending_.clear();
    (void)passive_process_.readAllStandardOutput();
}
void LiveLanModel::updatePassive() {
    if (!passive_requested_ || !passive_elapsed_.isValid()) { return; }
    const auto fail = [this] {
        stopPassive();
        passive_summary_ = tr("Passive sampling unavailable — helper stopped or output invalid; stop and reapprove to retry");
    };
    if (passive_process_.state() == QProcess::NotRunning || passive_elapsed_.elapsed() > 6000) { fail(); return; }
    passive_pending_.append(passive_process_.readAllStandardOutput());
    if (passive_pending_.size() > 1024) { fail(); return; }
    for (;;) {
        const auto newline = passive_pending_.indexOf('\n');
        if (newline < 0) { break; }
        const auto fields = passive_pending_.left(newline).split(' ');
        passive_pending_.remove(0, newline + 1);
        if (fields.size() != 5) { fail(); return; }
        std::array<unsigned int, 5> values{};
        for (std::size_t index = 0; index < values.size(); ++index) {
            const auto& field = fields.at(static_cast<qsizetype>(index));
            bool ok = false;
            const auto value = field.toUInt(&ok);
            if (!ok || value > 256U || field != QByteArray::number(value)) { fail(); return; }
            values[index] = value;
        }
        const auto accepted = values[0] + values[1] + values[2];
        if (accepted > values[4] || values[3] > accepted) { fail(); return; }
        if (evidence_) {
            if (!topology_ || topology_->check_changes() != core::TopologyState::Current) {
                clear(tr("Local observations unavailable — topology changed; approve again"));
                return;
            }
            try { evidenceResult(evidence_->append_passive({values[0], values[1], values[2], values[3], values[4]})); }
            catch (...) { evidenceResult(storage::live::Outcome::Unavailable); }
        }
        passive_elapsed_.restart();
        passive_summary_ = tr("Passive batch: TCP %1 · UDP %2 · ICMP %3 · outside-prefix %4 · examined %5/256. Loss unknown; not a traffic rate or complete coverage.")
            .arg(values[0]).arg(values[1]).arg(values[2]).arg(values[3]).arg(values[4]);
    }
}
} // namespace knetsentry::desktop
