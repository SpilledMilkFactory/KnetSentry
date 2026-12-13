// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <QDir>
#include <QFileInfo>
#include <QMetaType>
#include <QSettings>
#include <QSet>
#include <QString>
#include <QUuid>
#include <QVariant>

namespace ks {
inline constexpr int portable_config_version=1;
inline constexpr qint64 portable_config_max_bytes=2*1024*1024;

// Check before QSettings parses a file (including the early DPI read).
// A missing file is a first launch; a redirected/nonregular file is not.
inline QString config_file_error(const QString& path) {
    const QFileInfo file(path), parent(file.absolutePath());
    if (file.isSymLink() || (file.exists() && (!file.isFile() || !file.isReadable() || !file.isWritable() || file.size()>portable_config_max_bytes)))
        return QStringLiteral("Settings file is redirected, nonregular, inaccessible or exceeds 2 MiB.");
    if (parent.isSymLink() || (parent.exists() && (!parent.isDir() || !parent.isWritable() || parent.canonicalFilePath()!=parent.absoluteFilePath())))
        return QStringLiteral("Settings directory is unavailable or redirected.");
    return {};
}
inline bool config_text(const QVariant& value) {
    return value.metaType().id()==QMetaType::QString;
}
inline bool config_bool(const QVariant& value) {
    if (value.metaType().id()==QMetaType::Bool) return true;
    if (!config_text(value)) return false;
    const auto text=value.toString();
    return text==QStringLiteral("true") || text==QStringLiteral("false") || text==QStringLiteral("1") || text==QStringLiteral("0");
}
inline bool config_int(const QVariant& value,int minimum,int maximum) {
    if (!config_text(value) && value.metaType().id()!=QMetaType::Int) return false;
    const auto text=value.toString();
    if (text.isEmpty() || text.size()>10) return false;
    for (const auto c:text) if (c<QLatin1Char('0') || c>QLatin1Char('9')) return false;
    bool ok=false; const auto number=text.toInt(&ok);
    return ok && number>=minimum && number<=maximum;
}
inline bool config_path(const QVariant& value) {
    if (!config_text(value)) return false;
    const auto text=value.toString();
    if (text.isEmpty() || text.size()>32768 || !QDir::isAbsolutePath(text)) return false;
    for (const auto c:text) if (c.isNull() || c.category()==QChar::Other_Control) return false;
    return true;
}
inline bool config_pool(const QVariant& value) {
    // QSettings INI can represent an empty QVariantList as an invalid variant.
    // This is an empty pool, never permission to create a new default location.
    if (!value.isValid()) return true;
    if (value.metaType().id()==QMetaType::QStringList) return value.toStringList().isEmpty();
    if (value.metaType().id()!=QMetaType::QVariantList) return false;
    const auto list=value.toList();
    QSet<QString> paths; bool relative=false;
    for (const auto& entry:list) {
        if (entry.metaType().id()!=QMetaType::QVariantMap) return false;
        const auto map=entry.toMap();
        if (map.contains(QStringLiteral("portableDefault"))) {
            const auto flag=map.value(QStringLiteral("portableDefault"));
            if (map.size()!=1 || !config_bool(flag) || !flag.toBool() || relative) return false;
            relative=true; continue;
        }
        const auto path=map.value(QStringLiteral("path"));
        const auto root=map.value(QStringLiteral("root"));
        const auto device=map.value(QStringLiteral("device"));
        if (map.size()!=3 || !config_path(path) || !config_path(root) ||
            device.metaType().id()!=QMetaType::QByteArray || device.toByteArray().isEmpty() || device.toByteArray().size()>32768 || paths.contains(path.toString())) return false;
        paths.insert(path.toString());
    }
    return true;
}
struct ConfigValidation { QString error; bool legacy{}; };
inline ConfigValidation validate_config(QSettings& settings,bool existing) {
    const auto keys=settings.allKeys(); // Force INI parsing before inspecting status.
    if (settings.status()!=QSettings::NoError) return {QStringLiteral("Settings INI could not be parsed or read."),false};
    const auto bad=[](const QString& key) {return ConfigValidation{QStringLiteral("Invalid portable setting: %1.").arg(key),false};};
    const auto version=QStringLiteral("schemaVersion");
    const bool legacy=!settings.contains(version);
    if (!legacy && !config_int(settings.value(version),portable_config_version,portable_config_version)) return bad(version);
    const auto id=QStringLiteral("id");
    if (existing || !keys.isEmpty()) {
        const auto value=settings.value(id); const auto text=value.toString(); const QUuid uuid(text);
        if (!config_text(value) || uuid.isNull() || text.compare(uuid.toString(QUuid::WithoutBraces),Qt::CaseInsensitive)!=0) return bad(id);
    }
    for (const auto& key:{QStringLiteral("raw"),QStringLiteral("indexed")}) {
        if ((existing || !keys.isEmpty()) && (!settings.contains(key) || !config_pool(settings.value(key)))) return bad(key);
    }
    for (const auto& key:{QStringLiteral("record"),QStringLiteral("fullPackets"),QStringLiteral("autoIndex"),QStringLiteral("repeatDiscovery"),QStringLiteral("cveSyncDaysEnabled"),QStringLiteral("cpeSyncDaysEnabled")}) {
        if (settings.contains(key) && !config_bool(settings.value(key))) return bad(key);
    }
    for (const auto& key:{QStringLiteral("rawDays"),QStringLiteral("indexDays"),QStringLiteral("pressureDays")}) {
        if (settings.contains(key) && !config_int(settings.value(key),0,3650)) return bad(key);
    }
    if (settings.contains(QStringLiteral("reserve")) && !config_int(settings.value(QStringLiteral("reserve")),legacy?0:16,65536)) return bad(QStringLiteral("reserve"));
    if (settings.contains(QStringLiteral("discoveryMinutes")) && !config_int(settings.value(QStringLiteral("discoveryMinutes")),1,1440)) return bad(QStringLiteral("discoveryMinutes"));
    for (const auto& key:{QStringLiteral("cveSyncDays"),QStringLiteral("cpeSyncDays")}) {
        if (settings.contains(key) && !config_int(settings.value(key),1,365)) return bad(key);
    }
    return {{},legacy};
}
inline ConfigValidation inspect_config(const QString& path) {
    const auto error=config_file_error(path);
    if (!error.isEmpty()) return {error,false};
    QSettings settings(path,QSettings::IniFormat); settings.setFallbacksEnabled(false);
    return validate_config(settings,QFileInfo::exists(path));
}
}
