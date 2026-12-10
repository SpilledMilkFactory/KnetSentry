// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "ip_address.hpp"
#include <QObject>
#include <QHostAddress>
#include <QTcpSocket>
#include <QTimer>
#include <QString>
#include <functional>
#include <set>

namespace ks {
struct Lan {
    QString name, label, mac;
    int index{};
    Scope scope;
    std::vector<Scope6> ipv6_scopes{};
    bool operator==(const Lan&) const = default;
};
std::vector<Lan> available_lans();
bool still_available(const Lan& lan);
std::optional<Ip> default_gateway(const Lan& lan);

// A single nonblocking, source-bound TCP connection. Sends no application data.
class TcpProbe final : public QObject {
public:
    using Result = std::function<void(Outcome)>;
    explicit TcpProbe(QObject* parent = nullptr);
    void start(const QHostAddress& source, const QHostAddress& target, quint16 port, Result result);
    void cancel();
private:
    void finish(Outcome outcome);
    QTcpSocket socket_;
    QTimer timeout_;
    Result result_;
    bool running_{};
};

class Scanner final : public QObject {
public:
    explicit Scanner(QObject* parent = nullptr);
    ~Scanner() override;
    bool start(const Lan& approved);
    void stop();
    bool running() const { return running_; }
    std::function<void(Target, Outcome)> observed;
    std::function<void(const std::vector<Neighbor>&)> neighbors;
    std::function<void(std::size_t, std::size_t)> progress;
    std::function<void(bool, const QString&)> finished;
private:
    void tick();
    void read_neighbors();
    void end(bool complete, const QString& reason);
    QTimer tick_;
    Lan lan_;
    std::vector<Target> targets_;
    std::set<TcpProbe*> active_;
    std::size_t next_{}, completed_{};
    unsigned neighbor_ticks_{};
    bool running_{};
};
}
