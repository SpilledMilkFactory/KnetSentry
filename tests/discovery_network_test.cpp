// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "discovery.hpp"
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
    ks::Scanner scanner;
    check(!scanner.start(ks::Lan{}));
    check(!scanner.running());
    std::cout << "Actual loopback TCP response/refusal and invalid scope: PASS\n";
}
