// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "window.hpp"
#include "portable_appearance.hpp"
#include "identity_network.hpp"
#include <QApplication>
#include <QTimer>
int main(int argc, char** argv) {
    bool smoke=false;
    for(int i=1;i<argc;++i) if(QByteArray(argv[i])=="--smoke-test")smoke=true;
    const auto scale=ks::configure_startup_scale(smoke);
    QApplication app(argc, argv);
    app.setProperty("ksStartupScale",scale);
    ks::install_network_proxy_policy();
    app.setApplicationName(QStringLiteral("KnetSentry"));
    app.setOrganizationName(QStringLiteral("KnetSentry"));
    ks::Window window(app.arguments().contains(QStringLiteral("--smoke-test")));
    window.show();
    if (app.arguments().contains(QStringLiteral("--smoke-test"))) {
        const bool empty = window.empty_on_start();
        QTimer::singleShot(0, &app, [&app, empty] { app.exit(empty ? 0 : 1); });
    }
    return app.exec();
}
