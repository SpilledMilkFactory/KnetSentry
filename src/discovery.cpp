// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "discovery.hpp"
#include <QFile>
#include <QNetworkInterface>
#include <QNetworkProxy>
#include <algorithm>
#include <utility>
#include <fstream>

namespace ks {
std::vector<Lan> available_lans() {
    std::vector<Lan> result;
    for (const auto& iface : QNetworkInterface::allInterfaces()) {
        const auto flags = iface.flags();
        if (!flags.testFlag(QNetworkInterface::IsUp) || !flags.testFlag(QNetworkInterface::IsRunning) ||
            flags.testFlag(QNetworkInterface::IsLoopBack) || !flags.testFlag(QNetworkInterface::CanBroadcast)) continue;
        std::vector<Scope6> scopes6;
        const auto entries=iface.addressEntries();
        for (const auto& entry:entries) {
            if (entry.ip().protocol()!=QAbstractSocket::IPv6Protocol || entry.prefixLength()<0) continue;
            const auto address=entry.ip().toIPv6Address(); Ip6 bytes{};
            for (std::size_t i=0;i<bytes.size();++i) bytes[i]=address.c[i];
            const Scope6 candidate{bytes,static_cast<unsigned>(entry.prefixLength())};
            if (candidate.valid()) scopes6.push_back(candidate);
        }
        std::sort(scopes6.begin(),scopes6.end()); scopes6.erase(std::unique(scopes6.begin(),scopes6.end()),scopes6.end());
        // An excessive set is unsupported rather than silently approving only part of it.
        if (!valid_scopes6(scopes6)) scopes6.clear();
        for (const auto& entry : entries) {
            if (entry.ip().protocol() != QAbstractSocket::IPv4Protocol || entry.prefixLength() < 0) continue;
            const auto scope = Scope::create(entry.ip().toIPv4Address(), static_cast<unsigned>(entry.prefixLength()));
            if (scope) result.push_back({iface.name(), iface.humanReadableName(), iface.hardwareAddress(), iface.index(), *scope, scopes6});
        }
    }
    std::sort(result.begin(), result.end(), [](const Lan& a, const Lan& b) {
        if (a.index != b.index) return a.index < b.index;
        return a.scope.local < b.scope.local;
    });
    return result;
}
bool still_available(const Lan& lan) {
    const auto current = available_lans();
    return std::find(current.begin(), current.end(), lan) != current.end();
}
std::optional<Ip> default_gateway(const Lan& lan) {
#ifdef Q_OS_LINUX
    if (!still_available(lan)) return {};
    std::ifstream routes("/proc/net/route");
    if (routes) return linux_default_gateway(routes, lan.name.toStdString(), lan.scope);
#else
    (void)lan;
#endif
    return {};
}
TcpProbe::TcpProbe(QObject* parent) : QObject(parent) {
    socket_.setProxy(QNetworkProxy(QNetworkProxy::NoProxy));
    timeout_.setSingleShot(true);
    connect(&timeout_, &QTimer::timeout, this, [this] { finish(Outcome::unknown); });
    connect(&socket_, &QTcpSocket::connected, this, [this] { finish(Outcome::open); });
    connect(&socket_, &QTcpSocket::errorOccurred, this, [this](QAbstractSocket::SocketError error) {
        finish(error == QAbstractSocket::ConnectionRefusedError ? Outcome::refused : Outcome::unknown);
    });
}
void TcpProbe::start(const QHostAddress& source, const QHostAddress& target, quint16 port, Result result) {
    cancel();
    result_ = std::move(result);
    running_ = true;
    if (!socket_.bind(source, 0)) { finish(Outcome::unknown); return; }
    timeout_.start(450);
    socket_.connectToHost(target, port, QIODevice::ReadWrite);
}
void TcpProbe::finish(Outcome outcome) {
    if (!running_) return;
    running_ = false;
    timeout_.stop();
    auto callback = std::move(result_);
    socket_.abort();
    if (callback) callback(outcome);
}
void TcpProbe::cancel() {
    running_ = false;
    result_ = {};
    timeout_.stop();
    socket_.abort();
}
Scanner::Scanner(QObject* parent) : QObject(parent) {
    tick_.setInterval(50);
    connect(&tick_, &QTimer::timeout, this, [this] { tick(); });
}
Scanner::~Scanner() {
    finished = {};
    stop();
}
bool Scanner::start(const Lan& approved) {
    if (running_ || !still_available(approved)) return false;
    auto targets = plan(approved.scope);
    if (targets.empty()) return false;
    lan_ = approved;
    targets_ = std::move(targets);
    next_ = completed_ = neighbor_ticks_ = 0;
    running_ = true;
    if (progress) progress(0, targets_.size());
    read_neighbors();
    tick_.start();
    return true;
}
void Scanner::stop() { if (running_) end(false, QStringLiteral("Discovery stopped.")); }
void Scanner::end(bool complete, const QString& reason) {
    running_ = false;
    tick_.stop();
    for (auto* probe : active_) { probe->cancel(); probe->deleteLater(); }
    active_.clear();
    targets_.clear();
    if (finished) finished(complete, reason);
}
void Scanner::tick() {
    if (!running_) return;
    if (!still_available(lan_)) { end(false, QStringLiteral("Interface changed. Select the network and approve again.")); return; }
    if (++neighbor_ticks_ >= 20) { neighbor_ticks_ = 0; read_neighbors(); }
    constexpr std::size_t max_active = 24;
    constexpr unsigned max_new_per_tick = 6;
    for (unsigned i = 0; i < max_new_per_tick && next_ < targets_.size() && active_.size() < max_active; ++i) {
        const auto target = targets_[next_++];
        auto* probe = new TcpProbe(this);
        active_.insert(probe);
        probe->start(QHostAddress(lan_.scope.local), QHostAddress(target.address), target.port,
            [this, probe, target](Outcome outcome) {
                if (!running_ || active_.erase(probe) == 0) return;
                probe->deleteLater();
                ++completed_;
                if (observed) observed(target, outcome);
                if (progress) progress(completed_, targets_.size());
            });
    }
    if (next_ == targets_.size() && active_.empty()) {
        read_neighbors();
        end(true, QStringLiteral("Sweep finished. Unanswered addresses remain unknown."));
    }
}
void Scanner::read_neighbors() {
#ifdef Q_OS_LINUX
    // An ARP cache entry is a hint, not proof of current reachability.
    QFile cache(QStringLiteral("/proc/net/arp"));
    if (!cache.open(QIODevice::ReadOnly)) return;
    const auto name = lan_.name.toStdString();
    std::vector<Neighbor> snapshot;
    for (unsigned n = 0; n < 4096; ++n) {
        const auto line = cache.readLine(258);
        if (line.isEmpty() || !line.endsWith('\n')) break;
        const auto parsed = parse_linux_neighbor(std::string_view(line.constData(), static_cast<std::size_t>(line.size())), name, lan_.scope);
        if (parsed) snapshot.push_back(*parsed);
    }
    if (neighbors) neighbors(snapshot);
#endif
}
}
