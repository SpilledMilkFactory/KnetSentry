// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMetaType>
#include <QSettings>
#include <QSet>
#include <QString>
#include <QTemporaryFile>
#include <QUuid>
#include <QVariant>
#include <charconv>
#include "hunt_model.hpp"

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
    for (const auto& key:{QStringLiteral("record"),QStringLiteral("fullPackets"),QStringLiteral("autoIndex"),QStringLiteral("repeatDiscovery"),QStringLiteral("cveSyncDaysEnabled"),QStringLiteral("cpeSyncDaysEnabled"),QStringLiteral("responseActions")}) {
        if (settings.contains(key) && !config_bool(settings.value(key))) return bad(key);
    }
    for (const auto& key:{QStringLiteral("rawDays"),QStringLiteral("indexDays"),QStringLiteral("pressureDays")}) {
        if (settings.contains(key) && !config_int(settings.value(key),0,3650)) return bad(key);
    }
    if (settings.contains(QStringLiteral("reserve")) && !config_int(settings.value(QStringLiteral("reserve")),legacy?0:16,65536)) return bad(QStringLiteral("reserve"));
    if (settings.contains(QStringLiteral("discoveryMinutes")) && !config_int(settings.value(QStringLiteral("discoveryMinutes")),1,1440)) return bad(QStringLiteral("discoveryMinutes"));
    if (settings.contains(QStringLiteral("uiMode")) && !config_int(settings.value(QStringLiteral("uiMode")),0,1)) return bad(QStringLiteral("uiMode"));
    for (const auto& key:{QStringLiteral("cveSyncDays"),QStringLiteral("cpeSyncDays")}) {
        if (settings.contains(key) && !config_int(settings.value(key),1,365)) return bad(key);
    }
    // Hunt-session arrays (saved searches, annotations). Structure, types,
    // lengths, control characters and digit fields are validated here; semantic
    // filter ranges are enforced when a saved search is applied (hunt_explorer.hpp).
    const auto config_hunt_text=[](const QVariant& value,std::size_t maximum){
        if(!config_text(value))return false;
        const auto text=value.toString();
        if(text.size()>static_cast<int>(maximum))return false;
        for(const auto c:text)if(c.unicode()<0x20||c.unicode()==0x7f)return false;
        return true;
    };
    const auto config_hunt_digits=[](const QVariant& value){
        if(!config_text(value))return false;
        const auto text=value.toString();
        if(text.isEmpty())return true;
        for(const auto c:text)if(c<QLatin1Char('0')||c>QLatin1Char('9'))return false;
        const auto utf8=text.toUtf8();
        std::int64_t parsed{};
        const auto result=std::from_chars(utf8.constData(),utf8.constData()+utf8.size(),parsed);
        return result.ec==std::errc{}&&result.ptr==utf8.constData()+utf8.size()&&parsed>=0;
    };
    const auto hunt_array=[&](const QString& key,int maximum,const QList<QString>& required,const QList<QPair<QString,std::size_t>>& fields,const QList<QString>& digit_fields)->ConfigValidation{
        const auto prefix=key+QStringLiteral("/");
        const auto keys=settings.allKeys();
        bool any=false;
        for(const auto& k:keys)if(k.startsWith(prefix)){any=true;break;}
        if(!any)return {{},legacy};
        const auto size_key=key+QStringLiteral("/size");
        if(!settings.contains(size_key))return bad(size_key);
        const auto size_value=settings.value(size_key);
        if(!config_int(size_value,0,maximum))return bad(size_key);
        const int size=size_value.toInt();
        for(const auto& k:keys){
            if(!k.startsWith(prefix)||k==size_key)continue;
            const auto parts=k.mid(prefix.size()).split(QLatin1Char('/'));
            if(parts.size()!=2)return bad(k);
            bool ok=false;const int index=parts[0].toInt(&ok);
            if(!ok||index<1||index>size)return bad(k);
            bool known=false;
            for(const auto& field:fields)if(field.first==parts[1]){known=true;break;}
            if(!known)return bad(k);
        }
        settings.beginReadArray(key);
        for(int i=0;i<size;++i){
            settings.setArrayIndex(i);
            for(const auto& field:fields){
                if(!settings.contains(field.first)){
                    if(required.contains(field.first)){settings.endArray();return bad(key);}
                    continue;
                }
                const auto value=settings.value(field.first);
                const bool valid=digit_fields.contains(field.first)?config_hunt_digits(value):config_hunt_text(value,field.second);
                if(!valid){settings.endArray();return bad(key);}
            }
        }
        settings.endArray();
        return {{},legacy};
    };
    {
        QList<QPair<QString,std::size_t>> search_fields{{QStringLiteral("name"),hunt::max_name}};
        QList<QString> search_digits;
        for(std::size_t f=0;f<hunt::field_names.size();++f){
            const auto name=QString::fromLatin1(hunt::field_names[f]);
            search_fields.append({name,hunt::field_limits[f]});
            if(name==QStringLiteral("from")||name==QStringLiteral("to")||name==QStringLiteral("family")||name==QStringLiteral("vlan")||name==QStringLiteral("protocol")||name==QStringLiteral("port")||name==QStringLiteral("severity"))search_digits.append(name);
        }
        const auto search_error=hunt_array(QStringLiteral("huntSearches"),static_cast<int>(hunt::max_saved_searches),{QStringLiteral("name")},search_fields,search_digits);
        if(!search_error.error.isEmpty())return search_error;
        const auto annotation_error=hunt_array(QStringLiteral("huntAnnotations"),static_cast<int>(hunt::max_annotations),
            {QStringLiteral("source"),QStringLiteral("scope"),QStringLiteral("record"),QStringLiteral("text")},
            {{QStringLiteral("source"),32},{QStringLiteral("scope"),512},{QStringLiteral("record"),1024},{QStringLiteral("time"),20},{QStringLiteral("text"),hunt::max_annotation_text}},
            {QStringLiteral("time")});
        if(!annotation_error.error.isEmpty())return annotation_error;
    }
    return {{},legacy};
}
inline ConfigValidation inspect_config(const QString& path) {
    const auto error=config_file_error(path);
    if (!error.isEmpty()) return {error,false};
    if (!QFileInfo::exists(path)) return {{},true};
    // QSettings shares parsed INI data by filename, but FormatError belongs to
    // an individual instance. A later reader can see recovered keys without
    // the original parse error. Validate the actual bounded bytes using Qt's
    // codec at a unique filename, not the shared cache of the authoritative INI.
    QFile source(path);
    if (!source.open(QIODevice::ReadOnly)) return {QStringLiteral("Settings INI could not be read."),false};
    const auto bytes=source.read(portable_config_max_bytes+1);
    if (source.error()!=QFileDevice::NoError || bytes.size()>portable_config_max_bytes || !source.atEnd())
        return {QStringLiteral("Settings INI could not be read or exceeds 2 MiB."),false};
    source.close();
    // One content-addressed verdict per thread. Read and hash on every check,
    // but do not write a scratch file on every unchanged scheduler tick.
    struct CachedValidation { QByteArray digest; ConfigValidation verdict; };
    static thread_local CachedValidation cached;
    const auto digest=QCryptographicHash::hash(bytes,QCryptographicHash::Sha256);
    if (cached.digest==digest) return cached.verdict;
    QTemporaryFile snapshot(QDir(QFileInfo(path).absolutePath()).filePath(
        QStringLiteral(".settings-check-")+QUuid::createUuid().toString(QUuid::WithoutBraces)+QStringLiteral("-XXXXXX.ini")));
    if (!snapshot.open() || !snapshot.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner) ||
        snapshot.write(bytes)!=bytes.size() || !snapshot.flush())
        return {QStringLiteral("Could not create private settings validation snapshot."),false};
    snapshot.close();
    ConfigValidation verdict;
    bool cacheable=false;
    {
        QSettings settings(snapshot.fileName(),QSettings::IniFormat); settings.setFallbacksEnabled(false);
        verdict=validate_config(settings,true);
        // Do not cache transient I/O errors; a later check may recover.
        cacheable=settings.status()!=QSettings::AccessError;
    }
    if (!snapshot.remove()) return {QStringLiteral("Could not remove private settings validation snapshot."),false};
    if (cacheable) cached={digest,verdict};
    return verdict;
}
}
