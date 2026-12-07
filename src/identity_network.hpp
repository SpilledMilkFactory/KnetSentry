// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "identity_core.hpp"
#include <QHostAddress>
#include <QByteArray>
#include <QObject>
#include <QTcpSocket>
#include <QUdpSocket>
#include <QTimer>
#include <functional>
namespace ks {
struct NameEvidence { QString name, source; };
class LocalNameProbe final : public QObject {
public:
    explicit LocalNameProbe(QObject* parent=nullptr);
    void start(const QHostAddress& source, Ip target, int interface_index, std::function<void(NameEvidence)> result, std::function<bool()> allowed = {});
    void cancel();
private:
    void request(identity::NameProtocol protocol, bool multicast = false);
    void receive();
    void finish(NameEvidence evidence);
    QUdpSocket socket_;
    QTimer timer_;
    QHostAddress source_;
    Ip target_{};
    int interface_index_{};
    bool multicast_{};
    quint16 id_{};
    identity::NameProtocol protocol_{identity::NameProtocol::mdns};
    std::function<void(NameEvidence)> result_;
    std::function<bool()> allowed_;
};
struct ServiceObservation { Outcome outcome{Outcome::unknown}; identity::Service service; };
class ServiceProbe final : public QObject {
public:
    explicit ServiceProbe(QObject* parent=nullptr);
    void start(const QHostAddress& source,const QHostAddress& target,quint16 port,std::function<void(ServiceObservation)> result);
    void cancel();
private:
    void receive();
    void finish(Outcome outcome,identity::Service service={});
    QTcpSocket socket_;
    QTimer timer_;
    QHostAddress target_;
    quint16 port_{};
    bool connected_{};
    QByteArray bytes_;
    std::function<void(ServiceObservation)> result_;
};
}
