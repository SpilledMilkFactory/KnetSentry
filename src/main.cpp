// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "window.hpp"
#include "portable_appearance.hpp"
#include "identity_network.hpp"
#include <QApplication>
#include <QTimer>
#include <QMessageBox>
int main(int argc, char** argv) {
    bool smoke=false;
    for(int i=1;i<argc;++i) if(QByteArray(argv[i])=="--smoke-test")smoke=true;
    const auto scale=ks::configure_startup_scale(smoke);
    QApplication app(argc, argv);
    app.setProperty("ksStartupScale",scale);
    ks::install_network_proxy_policy();
    app.setApplicationName(QStringLiteral("KnetSentry"));
    app.setOrganizationName(QStringLiteral("KnetSentry"));
    if (!smoke) {
        const auto path=QDir(ks::portable_data_root(QDir(QCoreApplication::applicationDirPath()))).filePath(QStringLiteral("settings.ini"));
        const auto validation=ks::inspect_config(path);
        if (!validation.error.isEmpty()) {
            QMessageBox message(QMessageBox::Critical,QStringLiteral("Portable configuration refused"),
                validation.error+QStringLiteral("\n\nSettings were not changed. Restore a known-good settings.ini with the original installation ID and storage locations. Do not delete your evidence folders.\n\n")+path,
                QMessageBox::Ok);
            message.setTextFormat(Qt::PlainText); message.exec(); return 2;
        }
    }
    ks::Window window(smoke);
    if (!window.configuration_error().isEmpty()) {
        QMessageBox message(QMessageBox::Critical,QStringLiteral("Portable configuration refused"),window.configuration_error(),QMessageBox::Ok);
        message.setTextFormat(Qt::PlainText); message.exec(); return 2;
    }
    window.show();
    if (app.arguments().contains(QStringLiteral("--smoke-test"))) {
        const bool empty = window.empty_on_start();
        QTimer::singleShot(0, &app, [&app, empty] { app.exit(empty ? 0 : 1); });
    }
    return app.exec();
}
