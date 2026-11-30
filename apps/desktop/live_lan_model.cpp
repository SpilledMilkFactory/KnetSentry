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
    evidence_timer_.setInterval(100);
    connect(&evidence_timer_, &QTimer::timeout, this, &LiveLanModel::pollEvidence);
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
    stopEvidence(tr("Evidence persistence stopped — existing records and reviews retained; an in-flight write may finish"));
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
            if (evidence_pending_ != 0U) {
                stopEvidence(tr("Evidence stopped — sampling gap with pending evidence; reapprove to retry"));
            } else if (detector_) { detector_->reset_connections(); kernel_review_ = {}; }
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
    if (evidence_accepting_ && detector_) {
        if (evidence_->submit_snapshot(*result)) { ++evidence_pending_; }
        else { pollEvidence(); if (!active()) { return; } }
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
    if (evidence_) {
        evidence_summary_ = tr("Evidence unavailable — previous writer still closing; stop and reapprove later");
        return;
    }
    try {
        const auto directory = QDir::homePath() + QStringLiteral("/.knetsentry-live-evidence");
        evidence_ = std::make_unique<storage::live::EvidenceWorker>(directory.toStdString(), *binding_, true, false,
            storage::live::EvidenceStore::max_records, storage::live::EvidenceStore::max_segments);
        evidence_accepting_ = true;
        evidence_summary_ = tr("Evidence opening — awaiting private store validation");
        evidence_timer_.start();
    } catch (...) {
        stopEvidence(tr("Evidence unavailable — private local store refused; no fallback"));
    }
}
void LiveLanModel::stopEvidence(const QString& reason) {
    detector_.reset();
    kernel_review_ = {};
    passive_review_ = {};
    evidence_accepting_ = false;
    evidence_pending_ = 0;
    if (evidence_) { evidence_->stop(); }
    evidence_summary_ = reason;
}
void LiveLanModel::withdrawPassiveEvidence() {
    // A pending passive record cannot be evaluated after source withdrawal.
    // Refuse all pending evidence rather than skip its sequence or revive a finding.
    if (evidence_pending_ != 0U && detector_ && detector_->passive_available()) {
        stopEvidence(tr("Evidence stopped — passive source withdrawn with pending evidence; reapprove to retry"));
    } else if (detector_) { detector_->withdraw_passive(); passive_review_ = {}; }
}
void LiveLanModel::pollEvidence() {
    using Worker = storage::live::EvidenceWorker;
    if (!evidence_) { evidence_timer_.stop(); return; }
    bool notify = false;
    for (std::size_t turn = 0; turn < Worker::capacity; ++turn) {
        const auto update = evidence_->poll();
        evidence_pending_ = update.pending;
        if (!evidence_accepting_) {
            evidence_pending_ = 0;
            if (update.finished) { evidence_.reset(); evidence_timer_.stop(); }
            break;
        }
        if (update.state == Worker::State::Opening) { break; }
        if (update.state != Worker::State::Ready) {
            const auto reason = update.state == Worker::State::Full
                ? tr("Evidence stopped — capacity reached; existing records retained")
                : (update.state == Worker::State::ReviewFailed
                    ? tr("Evidence stopped — local review journal refused, full or failed; no fallback")
                    : (!detector_ ? tr("Evidence unavailable — private local store refused or timed out; no fallback")
                                  : tr("Evidence stopped — admission, backlog or storage failed; last write may be uncertain")));
            stopEvidence(reason);
            if (update.finished) { evidence_.reset(); evidence_timer_.stop(); }
            notify = true;
            break;
        }
        if (detector_ && !update.record && !update.review) { break; }
        if (!ready_ || !binding_ || !topology_ || topology_->check_changes() != core::TopologyState::Current) {
            clear(tr("Local observations unavailable — topology changed; approve again"));
            return;
        }
        if (!detector_) {
            try {
                detector_ = std::make_unique<detection::live::SessionDetector>(*binding_, update.prior_records,
                    passive_requested_ && passive_elapsed_.isValid());
                evidence_summary_ = tr("Evidence ready — %1 previously stored records; awaiting next sample")
                    .arg(static_cast<qulonglong>(update.prior_records));
                notify = true;
            } catch (...) {
                stopEvidence(tr("Evidence stopped — detector initialization failed"));
                notify = true;
                break;
            }
        }
        if (update.review) {
            auto& slot = update.review->kind == storage::live::Kind::KernelSnapshot ? kernel_review_ : passive_review_;
            if (slot.activation == update.review->activation) {
                if (update.review->kind == storage::live::Kind::PassiveBatch &&
                    (passive_process_.state() == QProcess::NotRunning || !passive_elapsed_.isValid() ||
                     passive_elapsed_.elapsed() > 6000)) {
                    stopEvidence(tr("Evidence stopped — passive source unavailable before review publication"));
                    notify = true;
                    break;
                }
                slot.durable = update.review;
                if (update.review->action == storage::live::ReviewAction::Acknowledge) { slot.acknowledging = false; }
                if (update.review->action == storage::live::ReviewAction::Recover) { slot.recovering = false; }
            }
            notify = true;
            continue;
        }
        if (!update.record) { break; }
        if (update.record->kind == storage::live::Kind::PassiveBatch &&
            (passive_process_.state() == QProcess::NotRunning || !passive_elapsed_.isValid() ||
             passive_elapsed_.elapsed() > 6000)) {
            stopEvidence(tr("Evidence stopped — passive source unavailable before durable publication"));
            notify = true;
            break;
        }
        const bool is_kernel = update.record->kind == storage::live::Kind::KernelSnapshot;
        auto& slot = is_kernel ? kernel_review_ : passive_review_;
        const bool was_active = is_kernel ? detector_->connections().active : detector_->sampling_limit().active;
        if (!detector_->consume(*update.record)) {
            stopEvidence(tr("Evidence stopped — durable readback rejected"));
            notify = true;
            break;
        }
        const bool now_active = is_kernel ? detector_->connections().active : detector_->sampling_limit().active;
        if (!was_active && now_active) {
            slot = {};
            slot.activation = update.record->sequence;
            if (!queueReview({storage::live::ReviewAction::Activate, update.record->kind,
                    slot.activation, update.record->sequence, 0})) { notify = true; break; }
        } else if (was_active && !now_active) {
            const auto activation = slot.activation;
            slot.acknowledging = false;
            slot.recovering = true;
            if (activation != 0 && !queueReview({storage::live::ReviewAction::Recover, update.record->kind,
                    activation, update.record->sequence, 0})) { notify = true; break; }
        }
        evidence_summary_ = tr("Evidence durably written — %1 / %2 total records")
            .arg(static_cast<qulonglong>(update.record->sequence))
            .arg(static_cast<qulonglong>(storage::live::EvidenceStore::max_total_records));
        notify = true;
    }
    if (notify) { Q_EMIT changed(); }
}
bool LiveLanModel::queueReview(const storage::live::ReviewCommand& command) {
    if (evidence_accepting_ && evidence_ && evidence_->submit_review(command)) {
        ++evidence_pending_;
        return true;
    }
    stopEvidence(tr("Evidence stopped — local review ledger admission failed"));
    return false;
}
bool LiveLanModel::canAcknowledgeKernel() const noexcept {
    return evidence_accepting_ && detector_ && detector_->connections().active && kernel_review_.durable &&
        kernel_review_.durable->action == storage::live::ReviewAction::Activate && !kernel_review_.acknowledging;
}
bool LiveLanModel::canAcknowledgePassive() const noexcept {
    return evidence_accepting_ && detector_ && detector_->sampling_limit().active && passive_review_.durable &&
        passive_review_.durable->action == storage::live::ReviewAction::Activate && !passive_review_.acknowledging;
}
void LiveLanModel::acknowledgeReview(bool passive) {
    if (!(passive ? canAcknowledgePassive() : canAcknowledgeKernel())) { return; }
    if (!ready_ || !binding_ || !topology_ || topology_->check_changes() != core::TopologyState::Current) {
        clear(tr("Local observations unavailable — topology changed; approve again"));
        return;
    }
    if (passive && (passive_process_.state() == QProcess::NotRunning || !passive_elapsed_.isValid() ||
                    passive_elapsed_.elapsed() > 6000)) {
        stopEvidence(tr("Evidence stopped — passive source unavailable before acknowledgement"));
        Q_EMIT changed();
        return;
    }
    auto& slot = passive ? passive_review_ : kernel_review_;
    const auto& entry = *slot.durable;
    const storage::live::ReviewCommand command{storage::live::ReviewAction::Acknowledge, entry.kind,
        entry.activation, entry.last, entry.revision};
    slot.acknowledging = true;
    (void)queueReview(command);
    Q_EMIT changed();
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
    const auto journal = [](const ReviewSlot& slot) {
        if (slot.activation == 0) { return QString{}; }
        if (slot.recovering) { return tr(" — recovery journal pending"); }
        if (slot.acknowledging) { return tr(" — acknowledgement pending"); }
        if (!slot.durable) { return tr(" — journal pending"); }
        if (slot.durable->action == storage::live::ReviewAction::Recover) { return tr(" — recovery durably recorded"); }
        return slot.durable->action == storage::live::ReviewAction::Acknowledge
            ? tr(" — review #%1 durably acknowledged (still requires review)").arg(static_cast<qulonglong>(slot.activation))
            : tr(" — review #%1 durably recorded").arg(static_cast<qulonglong>(slot.activation));
    };
    return connections + journal(kernel_review_) + QLatin1Char('\n') + passive + journal(passive_review_);
}
void LiveLanModel::startPassive() {
    if (!binding_ || !passive_requested_ || passive_process_.state() != QProcess::NotRunning || !trustedSensorPath()) {
        withdrawPassiveEvidence();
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
    withdrawPassiveEvidence();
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
        if (evidence_accepting_ && detector_) {
            if (!topology_ || topology_->check_changes() != core::TopologyState::Current) {
                clear(tr("Local observations unavailable — topology changed; approve again"));
                return;
            }
            if (evidence_->submit_passive({values[0], values[1], values[2], values[3], values[4]})) { ++evidence_pending_; }
            else { pollEvidence(); if (!active()) { return; } }
        }
        passive_elapsed_.restart();
        passive_summary_ = tr("Passive batch: TCP %1 · UDP %2 · ICMP %3 · outside-prefix %4 · examined %5/256. Loss unknown; not a traffic rate or complete coverage.")
            .arg(values[0]).arg(values[1]).arg(values[2]).arg(values[3]).arg(values[4]);
    }
}
} // namespace knetsentry::desktop
