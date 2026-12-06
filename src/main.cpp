// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "window.hpp"
#include <QApplication>
#include <QTimer>
int main(int argc, char** argv) {
    QApplication app(argc, argv);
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
