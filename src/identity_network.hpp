// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "identity_core.hpp"
#include <QHostAddress>
#include <QByteArray>
#include <QObject>
#include <QTcpSocket>
#include <QSslSocket>
#include <QUdpSocket>
#include <QTimer>
#include <QStringList>
#include <functional>
#include <vector>
namespace ks {
// Install once at process startup, before any network objects are used.
void install_network_proxy_policy();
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
class ServiceBrowse final : public QObject {
public:
    explicit ServiceBrowse(QObject* parent=nullptr);
    using Result=std::function<void(QStringList,bool)>;
    void start(const QHostAddress& source, Ip target, int interface_index, Result result, std::function<bool()> allowed);
    void cancel();
private:
    void next();
    void receive();
    void finish(bool complete);
    QUdpSocket socket_;
    QTimer timer_;
    QHostAddress source_;
    Ip target_{};
    int interface_index_{};
    std::size_t next_{};
    quint16 id_{};
    struct Instance { std::string type, name; QStringList srv, txt; };
    std::vector<Instance> instances_;
    std::size_t detail_next_{};
    QStringList rows_;
    bool limited_{};
    unsigned datagrams_{};
    Result result_;
    std::function<bool()> allowed_;
};
struct ServiceObservation { Outcome outcome{Outcome::unknown}; identity::Service service; };
enum class ServiceTransport { plain, https };
class ServiceProbe final : public QObject {
public:
    explicit ServiceProbe(QObject* parent=nullptr);
    void start(const QHostAddress& source,const QHostAddress& target,quint16 port,std::function<void(ServiceObservation)> result,ServiceTransport transport=ServiceTransport::plain);
    void cancel();
private:
    void receive();
    void finish(Outcome outcome,identity::Service service={});
    void tls_receive();
    identity::Service tls_evidence();
    QTcpSocket socket_;
    QSslSocket tls_socket_;
    QTimer timer_;
    QHostAddress target_;
    quint16 port_{};
    bool connected_{};
    bool tls_verified_{};
    ServiceTransport transport_{ServiceTransport::plain};
    std::string tls_status_;
    std::string tls_fingerprint_;
    QByteArray bytes_;
    std::function<void(ServiceObservation)> result_;
};
}
