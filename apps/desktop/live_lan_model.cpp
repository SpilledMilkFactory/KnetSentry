// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "live_lan_model.hpp"

namespace knetsentry::desktop {
namespace {
QString label(const core::live_lan::Binding& binding) {
    return QStringLiteral("%1 — %2/%3 (local %4)")
        .arg(QString::fromStdString(binding.interface),
             QString::fromStdString(core::live_lan::address_text(binding.address & binding.mask)))
        .arg(core::live_lan::prefix_length(binding.mask))
        .arg(QString::fromStdString(core::live_lan::address_text(binding.address)));
}
} // namespace
LiveLanModel::LiveLanModel(bool enabled) : enabled_(enabled) {
    summary_ = tr("Local observations stopped — approval required");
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
void LiveLanModel::approve(int selection) {
    if (!enabled_ || !ready_ || active() || selection < 0 ||
        static_cast<std::size_t>(selection) >= candidates_.size()) { return; }
    topology_ = std::make_unique<core::LinuxTopology>();
    binding_ = candidates_[static_cast<std::size_t>(selection)];
    previous_.reset();
    elapsed_.invalidate();
    sample();
    if (active()) { timer_.start(); }
}
void LiveLanModel::clear(const QString& reason) {
    timer_.stop();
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
    QString rate = tr("Interface traffic rate: collecting baseline");
    if (previous_ && elapsed_.isValid()) {
        const auto ms = elapsed_.elapsed();
        if (ms > 0 && ms <= 10000 && result->counters.received >= previous_->received &&
            result->counters.transmitted >= previous_->transmitted) {
            const auto seconds = static_cast<double>(ms) / 1000.0;
            rate = tr("Interface RX %1 KiB/s · TX %2 KiB/s")
                .arg(static_cast<double>(result->counters.received - previous_->received) / seconds / 1024.0, 0, 'f', 1)
                .arg(static_cast<double>(result->counters.transmitted - previous_->transmitted) / seconds / 1024.0, 0, 'f', 1);
        } else { rate = tr("Interface traffic rate unavailable — reset or sampling gap"); }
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
    Q_EMIT changed();
}
} // namespace knetsentry::desktop
