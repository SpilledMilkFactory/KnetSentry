// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "discovery.hpp"
#include "identity_network.hpp"
#include <QCoreApplication>
#include <QEventLoop>
#include <QTcpServer>
#include <cstdlib>
#include <iostream>
static void check(bool value) { if (!value) std::abort(); }
static ks::Outcome probe(quint16 port) {
    QEventLoop loop;
    ks::TcpProbe probe;
    std::optional<ks::Outcome> outcome;
    QTimer deadline;
    deadline.setSingleShot(true);
    QObject::connect(&deadline, &QTimer::timeout, &loop, &QEventLoop::quit);
    deadline.start(2000);
    probe.start(QHostAddress::LocalHost, QHostAddress::LocalHost, port, [&](ks::Outcome value) { outcome = value; loop.quit(); });
    if (!outcome) loop.exec();
    check(outcome.has_value()); return *outcome;
}
int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    QTcpServer server;
    check(server.listen(QHostAddress::LocalHost, 0));
    const auto port = server.serverPort();
    check(probe(port) == ks::Outcome::open);
    server.close();
    check(probe(port) == ks::Outcome::refused);
    // Only loopback; no LAN transmissions or privilege escalation.
    QTcpServer banner_server;
    check(banner_server.listen(QHostAddress::LocalHost, 0));
    QObject::connect(&banner_server,&QTcpServer::newConnection,&app,[&] {
        auto* peer=banner_server.nextPendingConnection();
        peer->write("SSH-2.0-OpenSSH_9.2p1 fixture\r\n");
        peer->disconnectFromHost();
    });
    QEventLoop banner_loop; QTimer banner_timeout; banner_timeout.setSingleShot(true);
    QObject::connect(&banner_timeout,&QTimer::timeout,&banner_loop,&QEventLoop::quit);
    ks::ServiceProbe service; std::optional<ks::ServiceObservation> evidence;
    banner_timeout.start(3000);
    service.start(QHostAddress::LocalHost,QHostAddress::LocalHost,banner_server.serverPort(),[&](ks::ServiceObservation value){evidence=std::move(value); banner_loop.quit();});
    if(!evidence) banner_loop.exec();
    check(evidence&&evidence->outcome==ks::Outcome::open&&evidence->service.product==ks::identity::Product{"openbsd","openssh","9.2p1"});
    banner_timeout.stop();
    // Cancel while a connection may be pending. Its result must never escape.
    bool called=false; service.start(QHostAddress::LocalHost,QHostAddress::LocalHost,banner_server.serverPort(),[&](ks::ServiceObservation){called=true;});
    service.cancel(); QCoreApplication::processEvents(); check(!called);
    ks::LocalNameProbe name; bool refused=false;
    name.start(QHostAddress::LocalHost,0x7f000001u,0,[&](ks::NameEvidence result){refused=result.name.isEmpty();},[]{return false;});
    check(refused);
    ks::ServiceBrowse browse; bool denied=false;
    browse.start(QHostAddress::LocalHost,0x7f000001u,0,[&](QStringList rows,bool complete){denied=rows.isEmpty()&&!complete;},[]{return false;});
    check(denied); browse.cancel();
    std::cout << "Actual loopback server greeting, cancellation and refused name scope: PASS\n";
    ks::Scanner scanner;
    check(!scanner.start(ks::Lan{}));
    check(!scanner.running());
    std::cout << "Actual loopback TCP response/refusal and invalid scope: PASS\n";
}
