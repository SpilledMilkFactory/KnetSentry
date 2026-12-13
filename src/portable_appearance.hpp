// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "ui_scale_geometry.hpp"
#include "portable_config.hpp"
#include <QDir>
#include <QFileInfo>
#include <QSettings>
#include <QByteArray>
#include <QtGlobal>
#ifdef Q_OS_WIN
#include <qt_windows.h>
#elif defined(Q_OS_MACOS)
#include <mach-o/dyld.h>
#endif
namespace ks {
inline QString portable_data_root(QDir dir) {
#ifdef Q_OS_MACOS
    QDir bundle(dir);
    if (dir.dirName() == QStringLiteral("MacOS") && bundle.cdUp() &&
        bundle.dirName() == QStringLiteral("Contents") && bundle.cdUp() &&
        bundle.dirName().endsWith(QStringLiteral(".app"), Qt::CaseInsensitive) && bundle.cdUp())
        dir = bundle;
#endif
    const auto canonical = dir.canonicalPath();
    return QDir(canonical.isEmpty() ? dir.absolutePath() : canonical).filePath(QStringLiteral("KnetSentry-data"));
}
// Resolve the actual executable before QApplication initializes high-DPI support.
// Do not trust cwd, argv[0], PATH or a user-specified alternate settings file.
inline QString startup_executable() {
#ifdef Q_OS_LINUX
    return QFileInfo(QStringLiteral("/proc/self/exe")).canonicalFilePath();
#elif defined(Q_OS_WIN)
    wchar_t path[32768]{};
    const auto size=GetModuleFileNameW(nullptr,path,static_cast<DWORD>(sizeof(path)/sizeof(path[0])));
    if(!size||size>=static_cast<DWORD>(sizeof(path)/sizeof(path[0]))) return {};
    return QFileInfo(QString::fromWCharArray(path,static_cast<qsizetype>(size))).canonicalFilePath();
#elif defined(Q_OS_MACOS)
    char path[4096]{};
    uint32_t size=static_cast<uint32_t>(sizeof(path));
    if(_NSGetExecutablePath(path,&size)!=0) return {};
    return QFileInfo(QString::fromUtf8(path)).canonicalFilePath();
#else
    return {};
#endif
}
inline int read_portable_ui_scale(const QString& root_path) {
    const QFileInfo root(root_path), file(QDir(root_path).filePath(QStringLiteral("settings.ini")));
    if(!root.isDir()||root.isSymLink()||root.canonicalFilePath()!=root_path||!root.isWritable()||
       !file.isFile()||!file.isReadable()||file.isSymLink()) return 100;
    if (!inspect_config(file.absoluteFilePath()).error.isEmpty()) return 100;
    QSettings settings(file.absoluteFilePath(),QSettings::IniFormat);
    settings.setFallbacksEnabled(false);
    const int scale=validated_ui_scale(settings.value(QStringLiteral("uiScalePercent"),100).toInt());
    return settings.status()==QSettings::NoError?scale:100;
}
inline int configure_startup_scale(bool smoke) {
    if(smoke) return 100;
    const auto exe=startup_executable();
    if(exe.isEmpty()) return 100;
    const auto scale=read_portable_ui_scale(portable_data_root(QFileInfo(exe).absoluteDir()));
    // Application multiplier relative to native platform DPI; not a font-only change.
    qputenv("QT_SCALE_FACTOR",scale==150?QByteArray("1.5"):scale==125?QByteArray("1.25"):QByteArray("1"));
    return scale;
}
}
