// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage.hpp"
#include "local_log_store.hpp"
#include <QJsonArray>
#include <QJsonDocument>
#include "portable_config.hpp"
#include "portable_appearance.hpp"
#include <charconv>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QStorageInfo>
#include <QCoreApplication>
#include <QDesktopServices>
#include <QUrl>
#include <QUuid>
#include <QVariant>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGroupBox>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QFileDialog>
#include <QMessageBox>
#include <QCheckBox>
#include <QSpinBox>
#include <QStyle>
#include <QTimer>
#include <algorithm>
#include <tuple>
namespace ks {
namespace {
void le(QByteArray& b, quint32 value, unsigned bytes = 4) {
    for (unsigned i = 0; i < bytes; ++i) b.append(static_cast<char>((value >> (8 * i)) & 255u));
}
QByteArray header(quint32 snaplen) {
    QByteArray b; le(b, 0xa1b2c3d4); le(b, 2, 2); le(b, 4, 2); le(b, 0); le(b, 0); le(b, snaplen); le(b, 1); return b;
}
QString unique_name() { return QUuid::createUuid().toString(QUuid::WithoutBraces); }
bool remove_capture(const QFileInfo& file) {
    if (!QFile::remove(file.absoluteFilePath())) return false;
    // The tiny indexing hint is optional bookkeeping, never packet evidence.
    const auto marker = QDir(file.absolutePath()).filePath(QStringLiteral(".") + file.fileName() + QStringLiteral(".indexed"));
    if (QFileInfo(marker).isFile() && !QFileInfo(marker).isSymLink()) QFile::remove(marker);
    return true;
}
QString software_path(const QString& dir) { return QDir(dir).filePath(QStringLiteral("software.sqlite")); }
QString db_path(const QString& dir) { return QDir(dir).filePath(QStringLiteral("inventory.sqlite")); }
QString portable_root() { return portable_data_root(QDir(QCoreApplication::applicationDirPath())); }

}
Storage::Storage(bool temporary, qint64 segment_limit, const QString& settings_file, bool portable_defaults)
    : portable_root_(settings_file.isEmpty() ? portable_root() :
                     portable_defaults ? QFileInfo(settings_file).absolutePath() : QString{}),
      settings_path_(settings_file.isEmpty() ? QDir(portable_root_).filePath(QStringLiteral("settings.ini")) : QFileInfo(settings_file).absoluteFilePath()),
      temporary_(temporary), segment_limit_(segment_limit) {
    if (temporary_) { namespace_ = unique_name(); return; }
    if (!portable_root_.isEmpty()) {
        const bool existed = QFileInfo::exists(portable_root_);
        if ((!existed && !QDir().mkpath(portable_root_)) || !portable_ready()) {
            settings_status = QStringLiteral("Portable data folder is unavailable or not writable. Use a writable installation folder; no alternate location is used.");
            configuration_ok_=false; auto_index=false;
            return;
        }
        if (!existed) QFile::setPermissions(portable_root_, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
    }
    const auto preflight=inspect_config(settings_path_);
    if (!preflight.error.isEmpty()) {configuration_ok_=false;auto_index=false;settings_status=preflight.error;return;}
    settings_.emplace(settings_path_,QSettings::IniFormat);
    settings_->setFallbacksEnabled(false);
    const auto validation=validate_config(*settings_,QFileInfo::exists(settings_path_));
    if (!validation.error.isEmpty()) {configuration_ok_=false;auto_index=false;settings_status=validation.error;return;}
    namespace_ = settings_->value(QStringLiteral("id")).toString();
    if (QUuid(namespace_).isNull()) namespace_ = unique_name();
    auto restore = [this](const QString& key, std::vector<Volume>& pool, bool is_raw) {
        for (const auto& item : settings_->value(key).toList()) {
            const auto m = item.toMap();
            if (m.value(QStringLiteral("portableDefault")).toBool()) {
                // Only the built-in relative locations rebind when the entire portable folder moves.
                // Existing role directories must survive the move; do not recreate a missing mount.
                if (portable_root_.isEmpty()) continue;
                const auto path = default_path(is_raw);
                const QStorageInfo v(path), base(portable_root_);
                Volume candidate{path, v.rootPath(), v.device(), true};
                if (v.device() != base.device() || v.rootPath() != base.rootPath() || folder(candidate, is_raw, false).isEmpty()) { candidate.root.clear(); candidate.device.clear(); }
                pool.push_back(std::move(candidate));
            } else {
                const auto path = m.value(QStringLiteral("path")).toString();
                if (QDir::isAbsolutePath(path)) pool.push_back({path, m.value(QStringLiteral("root")).toString(), m.value(QStringLiteral("device")).toByteArray()});
            }
        }
    };
    restore(QStringLiteral("raw"), raw, true); restore(QStringLiteral("indexed"), indexed, false);
    full_packets = settings_->value(QStringLiteral("fullPackets"), false).toBool();
    record = settings_->value(QStringLiteral("record"), false).toBool();
    auto_index = settings_->value(QStringLiteral("autoIndex"), true).toBool();
    const auto stored_theme = settings_->value(QStringLiteral("theme"), QStringLiteral("system")).toString();
    theme = stored_theme == QStringLiteral("light") ? Theme::light : stored_theme == QStringLiteral("dark") ? Theme::dark : Theme::system;
    ui_scale=validated_ui_scale(settings_->value(QStringLiteral("uiScalePercent"),100).toInt());
    colorblind=settings_->value(QStringLiteral("colorblindMode"),false).toBool();
    ui_mode=settings_->value(QStringLiteral("uiMode"),0).toInt()==1?UiMode::simple:UiMode::advanced;
    const auto profile_value=settings_->value(QStringLiteral("workspaceProfile"),0);
    workspace_layout=workspace::preset(workspace::profile(config_int(profile_value,0,2)?profile_value.toInt():0));
    const auto overview=settings_->value(QStringLiteral("workspaceOverview"),workspace_layout.overview);
    const auto details=settings_->value(QStringLiteral("workspaceDetails"),workspace_layout.details);
    const auto result_share=settings_->value(QStringLiteral("workspaceResultShare"),60);
    if(config_bool(overview))workspace_layout.overview=overview.toBool();
    if(config_bool(details))workspace_layout.details=details.toBool();
    workspace_layout.result_share=config_int(result_share,25,75)?result_share.toInt():60;

    discovery_minutes = std::clamp(settings_->value(QStringLiteral("discoveryMinutes"),2).toInt(),1,1440);
    repeat_discovery = settings_->value(QStringLiteral("repeatDiscovery"),true).toBool();
    raw_days = std::clamp(settings_->value(QStringLiteral("rawDays"), 0).toInt(), 0, 3650);
    index_days = std::clamp(settings_->value(QStringLiteral("indexDays"), 0).toInt(), 0, 3650);
    pressure_days = std::clamp(settings_->value(QStringLiteral("pressureDays"), 0).toInt(), 0, 3650);
    reserve_mib = std::clamp(settings_->value(QStringLiteral("reserve"), 128).toInt(), 16, 65536);
    response_actions_enabled = settings_->value(QStringLiteral("responseActions"),false).toBool();
    const auto hunt_text=[this](const QString& key,std::size_t maximum)->std::optional<std::string>{
        if(!settings_->contains(key))return std::string{};
        const auto value=settings_->value(key);
        if(!config_text(value))return std::nullopt;
        const auto text=value.toString().toStdString();
        if(text.size()>maximum)return std::nullopt;
        return text;
    };
    if(settings_->contains(QStringLiteral("huntSearches/size"))){
        const int size=settings_->value(QStringLiteral("huntSearches/size")).toInt();
        if(size>=0&&size<=static_cast<int>(hunt::max_saved_searches)){
            settings_->beginReadArray(QStringLiteral("huntSearches"));
            for(int i=0;i<size;++i){
                settings_->setArrayIndex(i);
                const auto name=hunt_text(QStringLiteral("name"),hunt::max_name);
                if(!name||!hunt::valid_text(*name,hunt::max_name))continue;
                hunt::SavedSearch search{*name,{}};
                bool ok=true;
                for(std::size_t f=0;f<hunt::field_names.size();++f){
                    const auto value=hunt_text(QString::fromLatin1(hunt::field_names[f]),hunt::field_limits[f]);
                    if(!value){ok=false;break;}
                    search.fields.values[f]=*value;
                }
                if(ok)saved_searches.push_back(std::move(search));
            }
            settings_->endArray();
        }
    }
    if(settings_->contains(QStringLiteral("huntAnnotations/size"))){
        const int size=settings_->value(QStringLiteral("huntAnnotations/size")).toInt();
        if(size>=0&&size<=static_cast<int>(hunt::max_annotations)){
            settings_->beginReadArray(QStringLiteral("huntAnnotations"));
            for(int i=0;i<size;++i){
                settings_->setArrayIndex(i);
                const auto source=hunt_text(QStringLiteral("source"),32);
                const auto scope=hunt_text(QStringLiteral("scope"),512);
                const auto record=hunt_text(QStringLiteral("record"),1024);
                const auto time=hunt_text(QStringLiteral("time"),20);
                const auto text=hunt_text(QStringLiteral("text"),hunt::max_annotation_text);
                if(!source||!scope||!record||!time||!text)continue;
                if(!hunt::valid_text(*source,32)||!hunt::valid_text(*scope,512)||!hunt::valid_text(*record,1024)||!hunt::valid_text(*text,hunt::max_annotation_text))continue;
                hunt::Annotation annotation{*source,*scope,*record,*text,0,false};
                if(!time->empty()){
                    std::int64_t at{};
                    const auto* begin=time->data();const auto* end=begin+time->size();
                    const auto parsed=std::from_chars(begin,end,at);
                    if(parsed.ec!=std::errc{}||parsed.ptr!=end||at<0)continue;
                    annotation.has_time=true;annotation.time_ms=at;
                }
                hunt_annotations.push_back(std::move(annotation));
            }
            settings_->endArray();
        }
    }
    if (!settings_->contains(QStringLiteral("id"))) {
        // Explicit settings fixtures without portable defaults remain empty.
        if (!portable_root_.isEmpty()) {
            for (auto* pool : {&raw, &indexed}) {
                const auto path = default_path(pool == &raw);
                if (QDir().mkpath(path) && QFileInfo(path).canonicalFilePath() == path) add(*pool, path);
            }
        }
        persist();
        if (!settings_status.isEmpty()) configuration_ok_=false;
    } else if (!settings_->isWritable() || settings_->status() != QSettings::NoError) {
        configuration_ok_=false;
        settings_status = QStringLiteral("Portable settings cannot be saved; check installation folder permissions.");
    } else if (validation.legacy) {
        // Stamp only the validated schema and normalize the historical reserve floor.
        // Preserve UUID, pools, aliases, schedules, and unknown extension keys.
        settings_->setValue(QStringLiteral("schemaVersion"),portable_config_version);
        settings_->setValue(QStringLiteral("reserve"),reserve_mib);
        settings_->sync();
        if (settings_->status()!=QSettings::NoError) {
            configuration_ok_=false; settings_status=QStringLiteral("Portable settings migration failed.");
        } else QFile::setPermissions(settings_path_,QFileDevice::ReadOwner|QFileDevice::WriteOwner);
    }
    if (!configuration_ok_) { raw.clear(); indexed.clear(); record=false; full_packets=false; auto_index=false; }
}
QString Storage::default_path(bool is_raw) const {
    return QDir(portable_root_).filePath(is_raw ? QStringLiteral("raw") : QStringLiteral("indexed"));
}
bool Storage::portable_ready() const {
    if (!configuration_ok_) return false;
    if (portable_root_.isEmpty()) return true;
    const QFileInfo root(portable_root_), file(settings_path_);
    return root.isDir() && root.isWritable() && !root.isSymLink() && root.canonicalFilePath() == portable_root_ && !file.isSymLink() && (!file.exists() || file.isFile());
}
QString Storage::intelligence_path() const {
    if (temporary_ || portable_root_.isEmpty() || !portable_ready()) return {};
    return QDir(portable_root_).filePath(QStringLiteral("cve.sqlite"));
}
QString Storage::cpe_path() const {
    if (temporary_ || portable_root_.isEmpty() || !portable_ready()) return {};
    return QDir(portable_root_).filePath(QStringLiteral("cpe.sqlite"));
}
QString Storage::match_path() const {
    if (temporary_ || portable_root_.isEmpty() || !portable_ready()) return {};
    return QDir(portable_root_).filePath(QStringLiteral("cpe_match.sqlite"));
}
QString Storage::attack_path() const {
    if (temporary_ || portable_root_.isEmpty() || !portable_ready()) return {};
    return QDir(portable_root_).filePath(QStringLiteral("attack.sqlite"));
}
QString Storage::capture_provenance_path() const {
    if (temporary_ || portable_root_.isEmpty() || !portable_ready()) return {};
    return QDir(portable_root_).filePath(QStringLiteral("capture_sessions.sqlite"));
}
QString Storage::alert_history_path(bool write) const {
    if (temporary_ || portable_root_.isEmpty() || !portable_ready()) return {};
    const auto path=QDir(portable_root_).filePath(QStringLiteral("alert_history.sqlite"));
    const QFileInfo info(path);
    if (info.isSymLink() || (info.exists() && !info.isFile())) return {};
    // Reject redirected sidecars as well; do not use an alternate storage root.
    for (const auto& suffix : {QStringLiteral("-journal"),QStringLiteral("-wal"),QStringLiteral("-shm")}) {
        const QFileInfo sidecar(path+suffix);
        if (sidecar.isSymLink() || (sidecar.exists() && !sidecar.isFile())) return {};
    }
    if (write) {
        const QStorageInfo disk(portable_root_);
        if (!disk.isValid() || !disk.isReady() || disk.bytesAvailable()<static_cast<qint64>(reserve_mib)*1024*1024+1048576) return {};
        if (!info.exists()) {
            QFile file(path);
            if (!file.open(QIODevice::WriteOnly|QIODevice::NewOnly) || !file.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner)) return {};
        }
    }
    return path;
}
bool Storage::save_capture_provenance(const QString& key, const QByteArray& json) {
    const auto path=capture_provenance_path();
    if (path.isEmpty()) return false;
    const QFileInfo info(path); const QStorageInfo disk(portable_root_);
    if (info.isSymLink() || (info.exists() && !info.isFile()) || !disk.isValid() || !disk.isReady() ||
        disk.bytesAvailable()<static_cast<qint64>(reserve_mib)*1024*1024+131072 || json.size()>32768) return false;
    const auto now=QDateTime::currentMSecsSinceEpoch(); std::string error;
    if (!save_snapshot(path.toUtf8().toStdString(),key.toUtf8().toStdString(),{now,json.toStdString()},
                       index_days ? now-static_cast<qint64>(index_days)*86400000 : 0,error,true)) return false;
    QFile::setPermissions(path,QFileDevice::ReadOwner|QFileDevice::WriteOwner);
    return true;
}
std::vector<Snapshot> Storage::capture_sessions(QString& error) const {
    error.clear(); const auto path=capture_provenance_path();
    if (path.isEmpty() || QFileInfo(path).isSymLink()) { error=QStringLiteral("Capture provenance storage unavailable"); return {}; }
    if (!QFileInfo::exists(path)) return {};
    std::string message;
    auto rows=recent_capture_sessions(path.toUtf8().toStdString(),index_days ? QDateTime::currentMSecsSinceEpoch()-static_cast<qint64>(index_days)*86400000 : 0,message);
    error=QString::fromStdString(message); return rows;
}
QString Storage::session_segment_suggestion(const QString& session_id, QString& error) const {
    error.clear();
    const auto path=capture_provenance_path();
    if(path.isEmpty()||QFileInfo(path).isSymLink()){error=QStringLiteral("Capture provenance storage unavailable");return {};}
    if(!QFileInfo::exists(path))return {};
    std::string message;
    const auto scopes=segment_scopes_for_session(path.toUtf8().toStdString(),session_id.toStdString(),message);
    if(!message.empty()){error=QString::fromStdString(message);return {};}
    if(scopes.size()>1u){error=QStringLiteral("Multiple segment records claim this session; choose the segment manually");return {};}
    if(scopes.empty())return {};
    const auto name=QString::fromStdString(scopes.front()).mid(8); // strip the "segment:" scope prefix
    if(!audit::valid_segment(name.toStdString())){error=QStringLiteral("Provenance claim is not a valid completed-capture identity");return {};}
    return name;
}
Storage::~Storage() { stop_recording(); finish_evidence(); }
namespace {
QString alias_setting(const QString& key) {
    return QStringLiteral("deviceAliases/")+QString::fromLatin1(QCryptographicHash::hash(key.toUtf8(),QCryptographicHash::Sha256).toHex());
}
bool valid_alias(const QString& value) {
    // Plain single-line text; reject controls, format/bidi characters and markup delimiters.
    if(value.size()>80) return false;
    for(const auto c:value) if(!c.isPrint()||c.category()==QChar::Separator_Line||c.category()==QChar::Separator_Paragraph||c==QLatin1Char('<')||c==QLatin1Char('>')) return false;
    return true;
}
}
QString Storage::device_alias(const QString& key) const {
    if(temporary_||key.isEmpty()||key.size()>128||!portable_ready()) return {};
    const auto value=settings_->value(alias_setting(key)).toString();
    return valid_alias(value)?value:QString{};
}
bool Storage::set_device_alias(const QString& key,const QString& alias) {
    const auto value=alias.trimmed();
    if(temporary_||key.isEmpty()||key.size()>128||!valid_alias(alias)||!portable_ready()||!settings_->isWritable()||!inspect_config(settings_path_).error.isEmpty()) return false;
    const auto setting=alias_setting(key);
    if(!value.isEmpty()&&!settings_->contains(setting)) {
        settings_->beginGroup(QStringLiteral("deviceAliases")); const auto count=settings_->childKeys().size(); settings_->endGroup();
        if(count>=1024) return false;
    }
    const auto previous=settings_->value(setting);
    if(value.isEmpty()) settings_->remove(setting); else settings_->setValue(setting,value);
    settings_->sync();
    if(settings_->status()!=QSettings::NoError) {if(previous.isValid()) settings_->setValue(setting,previous); else settings_->remove(setting); settings_status=QStringLiteral("Device alias could not be saved"); return false;}
    QFile::setPermissions(settings_path_,QFileDevice::ReadOwner|QFileDevice::WriteOwner);
    return true;
}
void Storage::persist() {
    if (temporary_ || !configuration_ok_) return;
    if (!portable_ready() || !inspect_config(settings_path_).error.isEmpty() || !settings_->isWritable()) {
        settings_status = QStringLiteral("Portable settings cannot be saved; check installation folder permissions.");
        return;
    }
    if (QUuid(namespace_).isNull()) namespace_ = unique_name();
    auto store = [this](const QString& key, const std::vector<Volume>& pool) {
        QVariantList list;
        for (const auto& v : pool) {
            if (v.portable_default) list.append(QVariantMap{{QStringLiteral("portableDefault"), true}});
            else list.append(QVariantMap{{QStringLiteral("path"), v.path}, {QStringLiteral("root"), v.root}, {QStringLiteral("device"), v.device}});
        }
        settings_->setValue(key, list);
    };
    settings_->setValue(QStringLiteral("schemaVersion"),portable_config_version);
    settings_->setValue(QStringLiteral("id"), namespace_); store(QStringLiteral("raw"), raw); store(QStringLiteral("indexed"), indexed);
    settings_->setValue(QStringLiteral("theme"), theme == Theme::light ? QStringLiteral("light") : theme == Theme::dark ? QStringLiteral("dark") : QStringLiteral("system"));
    settings_->setValue(QStringLiteral("uiScalePercent"),validated_ui_scale(ui_scale));
    settings_->setValue(QStringLiteral("colorblindMode"),colorblind);
    settings_->setValue(QStringLiteral("uiMode"),ui_mode==UiMode::simple?1:0);
    settings_->setValue(QStringLiteral("workspaceProfile"),static_cast<int>(workspace_layout.profile));
    settings_->setValue(QStringLiteral("workspaceOverview"),workspace_layout.overview);
    settings_->setValue(QStringLiteral("workspaceDetails"),workspace_layout.details);
    settings_->setValue(QStringLiteral("workspaceResultShare"),workspace::share(workspace_layout.result_share));
    settings_->setValue(QStringLiteral("discoveryMinutes"),discovery_minutes); settings_->setValue(QStringLiteral("repeatDiscovery"),repeat_discovery);
    settings_->setValue(QStringLiteral("autoIndex"), auto_index); settings_->setValue(QStringLiteral("record"), record); settings_->setValue(QStringLiteral("fullPackets"), full_packets); settings_->setValue(QStringLiteral("rawDays"), raw_days);
    settings_->setValue(QStringLiteral("indexDays"), index_days); settings_->setValue(QStringLiteral("reserve"), std::clamp(reserve_mib,16,65536)); settings_->setValue(QStringLiteral("pressureDays"), pressure_days);
    settings_->setValue(QStringLiteral("responseActions"), response_actions_enabled);
    const auto hunt_search_count=std::min(saved_searches.size(),hunt::max_saved_searches);
    settings_->remove(QStringLiteral("huntSearches")); // Clear orphaned entries from prior larger arrays
    settings_->beginWriteArray(QStringLiteral("huntSearches"),static_cast<int>(hunt_search_count));
    for(std::size_t i=0;i<hunt_search_count;++i){
        settings_->setArrayIndex(static_cast<int>(i));
        const auto& search=saved_searches[i];
        settings_->setValue(QStringLiteral("name"),QString::fromStdString(search.name));
        for(std::size_t f=0;f<hunt::field_names.size();++f)
            settings_->setValue(QString::fromLatin1(hunt::field_names[f]),QString::fromStdString(search.fields.values[f]));
    }
    settings_->endArray();
    const auto hunt_annotation_count=std::min(hunt_annotations.size(),hunt::max_annotations);
    settings_->remove(QStringLiteral("huntAnnotations")); // Clear orphaned entries from prior larger arrays
    settings_->beginWriteArray(QStringLiteral("huntAnnotations"),static_cast<int>(hunt_annotation_count));
    for(std::size_t i=0;i<hunt_annotation_count;++i){
        settings_->setArrayIndex(static_cast<int>(i));
        const auto& annotation=hunt_annotations[i];
        settings_->setValue(QStringLiteral("source"),QString::fromStdString(annotation.source));
        settings_->setValue(QStringLiteral("scope"),QString::fromStdString(annotation.scope));
        settings_->setValue(QStringLiteral("record"),QString::fromStdString(annotation.record));
        settings_->setValue(QStringLiteral("time"),annotation.has_time?QString::number(static_cast<qlonglong>(annotation.time_ms)):QString{});
        settings_->setValue(QStringLiteral("text"),QString::fromStdString(annotation.text));
    }
    settings_->endArray();
    settings_->sync();
    if (settings_->status() != QSettings::NoError) settings_status = QStringLiteral("Portable settings could not be saved");
    else {
        QFile::setPermissions(settings_path_, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        settings_status.clear();
    }
}
bool Storage::add(std::vector<Volume>& pool, const QString& path) {
    if (!configuration_ok_) return false;
    const QFileInfo info(path); const auto canonical = info.canonicalFilePath(); QStorageInfo volume(canonical);
    if (canonical.isEmpty() || !info.isDir() || !info.isWritable() || !volume.isValid() || !volume.isReady() || volume.isReadOnly() || volume.device().isEmpty() ||
        !config_path(QVariant(canonical)) || !config_path(QVariant(volume.rootPath())) || volume.device().size()>32768) return false;
    if (std::any_of(pool.begin(), pool.end(), [&](const Volume& v) { return v.path == canonical; })) return false;
    if (QUuid(namespace_).isNull()) namespace_ = unique_name();
    const QStorageInfo base(portable_root_);
    const bool relative = !portable_root_.isEmpty() && canonical == default_path(&pool == &raw) &&
        volume.device() == base.device() && volume.rootPath() == base.rootPath();
    Volume v{canonical, volume.rootPath(), volume.device(), relative};
    if (folder(v, &pool == &raw, true).isEmpty()) return false;
    pool.push_back(std::move(v)); return true;
}
bool Storage::available(const Volume& v, qint64 needed) const {
    const QFileInfo info(v.path); if (!info.isDir() || !info.isWritable() || info.canonicalFilePath() != v.path) return false;
    QStorageInfo s(v.path); s.refresh();
    return s.isValid() && s.isReady() && !s.isReadOnly() && !v.device.isEmpty() && s.device() == v.device && s.rootPath() == v.root && s.bytesAvailable() >= needed;
}
StatusTone Storage::volume_tone(const Volume& v,bool is_raw) const {
    return folder(v,is_raw,false).isEmpty()||!available(v,static_cast<qint64>(reserve_mib)*1024*1024)?StatusTone::warning:StatusTone::success;
}
QString Storage::status(const Volume& v, bool is_raw) const {
    if (folder(v, is_raw, false).isEmpty()) return QStringLiteral("Unavailable / volume changed");
    const QStorageInfo s(v.path);
    return QStringLiteral("%1 GiB free · %2 · %3").arg(static_cast<double>(s.bytesAvailable()) / (1024.0*1024*1024), 0, 'f', 2).arg(QString::fromLocal8Bit(s.fileSystemType()), s.bytesAvailable() >= static_cast<qint64>(reserve_mib)*1024*1024 ? QStringLiteral("Ready") : QStringLiteral("Below reserve"));
}
QString Storage::folder(const Volume& v, bool is_raw, bool create) const {
    if (!configuration_ok_ || !available(v, 0)) return {};
    const auto dir = QDir(v.path).filePath(QStringLiteral("KnetSentry-") + namespace_ + (is_raw ? QStringLiteral("-raw") : QStringLiteral("-indexed")));
    QFileInfo info(dir);
    if (!info.exists() && create && !QDir(v.path).mkdir(QFileInfo(dir).fileName())) return {};
    info.refresh();
    if (!info.isDir() || info.isSymLink() || info.canonicalFilePath() != dir || !available(v, 0)) return {};
    if (create) QFile::setPermissions(dir, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
    return dir;
}
bool Storage::remove_expired_capture(const QFileInfo& file) {
    if(temporary_||portable_root_.isEmpty())return remove_capture(file);
    const auto name=file.fileName();
    std::string error;
    const auto path=audit_path();
    const auto pinned=path.isEmpty()?std::vector<std::string>{}:audit::protected_segments(path.toUtf8().toStdString(),error);
    std::string hold_error;
    const auto history=alert_history_path();
    // Any evidence association of an active incident naming this segment holds it; the
    // check fails closed when the history ledger is present but unreadable.
    const bool evidence_hold=!history.isEmpty()&&QFileInfo::exists(history)&&audit::segment_incident_hold(history.toUtf8().toStdString(),name.toStdString(),hold_error);
    const bool blocked=path.isEmpty()||!error.empty()||retention_held()||evidence_hold||
        std::find(pinned.begin(),pinned.end(),name.toStdString())!=pinned.end()||
        (evidence_job_.valid()&&evidence_request_.segment==name)||
        std::any_of(evidence_queue_.begin(),evidence_queue_.end(),[&](const auto& item){return item.segment==name;});
    if(blocked) {
        if(!retention_reported_)audit_event(audit::Kind::retention_refused);
        retention_reported_=true;retention_status_=QStringLiteral("Raw retention held: protected/pending/associated evidence, active incident or unavailable ledger");return false;
    }
    if(!remove_capture(file))return false;
    audit_event(audit::Kind::capture_removed);return true;
}
void Storage::prune(const Volume& v, const QString& dir) {
    if (raw_days <= 0 || !available(v, 0)) return;
    const auto cutoff = QDateTime::currentDateTimeUtc().addDays(-raw_days);
    const auto files = QDir(dir).entryInfoList({QStringLiteral("capture-*.pcap")}, QDir::Files | QDir::NoSymLinks, QDir::Time | QDir::Reversed);
    unsigned removed = 0, examined = 0;
    for (const auto& f : files) {
        if (removed >= 32 || examined++ >= 192) break;
        if (!QUuid(f.completeBaseName().mid(8)).isNull() && f.lastModified() < cutoff && available(v, 0) && f.canonicalPath() == dir && remove_expired_capture(f)) ++removed;
    }
}
void Storage::start_recording() {
    stop_recording(); missed = interrupted = written_packets = completed_segments = 0;
    last_capture_path_.clear(); last_monitor_rotation_ms_ = 0; recording_ = record && configuration_ok_; snaplen_ = full_packets ? 65535u : 96u;
    raw_state=StatusTone::notice; raw_status = recording_ ? QStringLiteral("Waiting for packets") : QStringLiteral("Recording disabled for this session");
    // Open a real PCAP header immediately, even before the first accepted frame.
    // An empty completed PCAP is valid and explicitly reported as zero packets.
    if (recording_) flush_batch(true);
}
QString Storage::recording_summary() const {
    return QStringLiteral("%1 · Flushed packets: %2 · Unsaved packets: %3 · Completed files: %4 · Partial segments: %5%6")
        .arg(raw_status.isEmpty() ? QStringLiteral("Not recording") : raw_status)
        .arg(written_packets).arg(missed).arg(completed_segments).arg(interrupted)
        .arg(last_capture_path_.isEmpty() ? QString{} : QStringLiteral("\nLast capture file: ") + last_capture_path_);
}
void Storage::packet(const QByteArray& data, quint32 wire, quint32 sec, quint32 usec) {
    if (!recording_ || data.isEmpty() || data.size() > static_cast<qsizetype>(snaplen_) || wire < static_cast<quint32>(data.size()) || usec >= 1000000) return;
    le(batch_, sec); le(batch_, usec); le(batch_, static_cast<quint32>(data.size())); le(batch_, wire); batch_.append(data); ++batch_packets_;
    if (batch_.size() >= 65536) flush();
}
void Storage::close_segment() {
    if (!file_.isOpen()) { current_.reset(); return; }
    const auto name = file_.fileName(); const bool ok = file_.flush(); file_.close();
    if (ok && current_ && available(*current_, 0) && !folder(*current_, true, false).isEmpty()) {
        if (!QFile::rename(name, name.chopped(8))) { ++interrupted; raw_state=StatusTone::error; raw_status = QStringLiteral("Capture retained as partial: final rename failed"); }
        else { ++completed_segments; last_capture_path_ = name.chopped(8); queue_evidence(QFileInfo(last_capture_path_).fileName(),true,false); if (completed_capture) completed_capture(last_capture_path_); }
    } else { ++interrupted; raw_state=StatusTone::error; raw_status = QStringLiteral("Capture retained as partial: volume unavailable or flush failed"); }
    current_.reset();
}
void Storage::flush() { flush_batch(false); }
void Storage::flush_monitoring(quint64 elapsed_ms) {
    flush();
    if (!recording_ || elapsed_ms < last_monitor_rotation_ms_ || elapsed_ms - last_monitor_rotation_ms_ < 60000) return;
    last_monitor_rotation_ms_ = elapsed_ms;
    // Never generate periodic empty files. The next accepted frame opens a new segment.
    if (!file_.isOpen() || file_.size() <= 24) return;
    const auto before = completed_segments;
    close_segment();
    if (completed_segments != before) {
        raw_state = StatusTone::notice;
        raw_status = QStringLiteral("Segment finalized; waiting for next packet");
    }
}
void Storage::flush_batch(bool open_empty) {
    if (batch_.isEmpty() && (!open_empty || file_.isOpen())) return;
    const qint64 needed = static_cast<qint64>(reserve_mib) * 1024 * 1024 + batch_.size() + 24;
    if (current_ && (!available(*current_, needed) || folder(*current_, true, false).isEmpty() || file_.size() + batch_.size() > segment_limit_ || raw.empty() || std::none_of(raw.begin(), raw.end(), [&](const Volume& v) { return v.path == current_->path; }) || (current_->path != raw.front().path && available(raw.front(), needed) && !folder(raw.front(), true, false).isEmpty()))) close_segment();
    if (file_.isOpen() && file_.write(batch_) == batch_.size() && file_.flush()) {
        written_packets += batch_packets_; batch_.clear(); batch_packets_ = 0; return;
    }
    QString failed;
    if (file_.isOpen()) { failed = current_->path; ++interrupted; file_.close(); current_.reset(); } // incomplete segment remains .partial
    for (int pass = 0; pass < (pressure_days > 0 && !batch_.isEmpty() ? 2 : 1); ++pass) for (const auto& v : raw) {
        if (v.path == failed) continue;
        const auto dir = folder(v, true, false); if (dir.isEmpty()) continue;
        prune(v, dir);
        if (pass == 1 && !available(v, needed)) {
            const auto cutoff = QDateTime::currentDateTimeUtc().addDays(-pressure_days);
            const auto files = QDir(dir).entryInfoList({QStringLiteral("capture-*.pcap")}, QDir::Files | QDir::NoSymLinks, QDir::Time | QDir::Reversed);
            unsigned removed = 0, examined = 0;
            for (const auto& f : files) {
                if (available(v, needed) || removed >= 16 || examined++ >= 192 || !available(v, 0)) break;
                if (!QUuid(f.completeBaseName().mid(8)).isNull() && f.lastModified() < cutoff && f.canonicalPath() == dir && remove_expired_capture(f)) ++removed;
            }
        }
        if (!available(v, needed)) continue;
        file_.setFileName(QDir(dir).filePath(QStringLiteral("capture-") + unique_name() + QStringLiteral(".pcap.partial")));
        if (!file_.open(QIODevice::WriteOnly | QIODevice::NewOnly)) continue;
        last_capture_path_ = file_.fileName();
        file_.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        const auto h = header(snaplen_);
        if (file_.write(h) == h.size() && (batch_.isEmpty() || file_.write(batch_) == batch_.size()) && file_.flush()) {
            current_ = v; raw_state=StatusTone::success; raw_status = QStringLiteral("Recording: ") + v.path; written_packets += batch_packets_; batch_.clear(); batch_packets_ = 0; return;
        }
        ++interrupted; file_.close();
    }
    missed += batch_packets_; batch_.clear(); batch_packets_ = 0; raw_state=StatusTone::warning; raw_status = QStringLiteral("Recording paused: no writable pool location; check volume status and reserve");
}
void Storage::stop_recording() { const bool was = recording_; flush(); close_segment(); recording_ = false; if (was && raw_state==StatusTone::success)raw_state=StatusTone::notice; if (was) raw_status = QStringLiteral("Stopped · ") + raw_status + (written_packets == 0 ? QStringLiteral(" · No packets written") : QString{}); }
void Storage::maintain() {
    retention_status_.clear();
    const auto log_path=local_log_path();
    if(!log_path.isEmpty()&&QFileInfo::exists(log_path)&&!logs::prune(log_path.toUtf8().toStdString(),QDateTime::currentMSecsSinceEpoch())) {
        index_tone=StatusTone::warning; index_status=QStringLiteral("Local log retention not completed");
    }
    const auto asset=asset_path();
    if(!asset.isEmpty()&&QFileInfo::exists(asset)) {
        std::string error;if(!assets::prune(asset.toUtf8().toStdString(),QDateTime::currentMSecsSinceEpoch(),error))asset_gap();
    }
    const auto provenance=capture_provenance_path();
    if (index_days>0 && !provenance.isEmpty() && QFileInfo(provenance).isFile() && !QFileInfo(provenance).isSymLink()) {
        std::string error;
        if (!prune_snapshots(provenance.toUtf8().toStdString(),QDateTime::currentMSecsSinceEpoch()-static_cast<qint64>(index_days)*86400000,error)) {
            index_tone=StatusTone::warning; index_status=QStringLiteral("Capture provenance retention not completed");
        }
    }
    if (raw_days > 0) for (const auto& v : raw) { const auto dir = folder(v, true, false); if (!dir.isEmpty()) prune(v, dir); }
    if (index_days > 0) for (const auto& v : indexed) {
        const auto dir = folder(v, false, false); if (dir.isEmpty()) continue;
        const auto history_path=software_path(dir);
        std::string history_error;
        if(QFileInfo(history_path).isFile()&&!QFileInfo(history_path).isSymLink()&&!prune_software(history_path.toUtf8().toStdString(),QDateTime::currentMSecsSinceEpoch()-static_cast<qint64>(index_days)*86400000,history_error)) {
            index_tone=StatusTone::warning; index_status=QStringLiteral("Software history retention not completed: ")+v.path;
        }
        const auto path = db_path(dir); if (!QFileInfo(path).isFile() || QFileInfo(path).isSymLink()) continue;
        std::string error;
        if (!prune_snapshots(path.toUtf8().toStdString(), QDateTime::currentMSecsSinceEpoch() - static_cast<qint64>(index_days)*86400000, error)) {
            index_tone=StatusTone::warning; index_status = QStringLiteral("Indexed retention not completed: ") + v.path;
        }
    }
    if(retention_status_.isEmpty())retention_reported_=false;
}
bool Storage::save(const QString& scope, const QByteArray& data) {
    const auto now = QDateTime::currentMSecsSinceEpoch(); std::string error;
    for (const auto& v : indexed) {
        if (!available(v, static_cast<qint64>(reserve_mib) * 1024 * 1024 + data.size() * 3 + 65536)) continue;
        const auto dir = folder(v, false, false); if (dir.isEmpty()) continue;
        const auto path = db_path(dir); if (QFileInfo(path).isSymLink()) continue;
        if (save_snapshot(path.toUtf8().toStdString(), scope.toUtf8().toStdString(), {now, data.toStdString()}, index_days ? now - static_cast<qint64>(index_days)*86400000 : 0, error)) {
            QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
            index_tone=StatusTone::success; index_status = QStringLiteral("Saved: ") + v.path; return true;
        }
    }
    index_tone=StatusTone::error; index_status = QStringLiteral("Inventory not saved: no writable location / SQLite error"); return false;
}
std::optional<Snapshot> Storage::load(const QString& scope) {
    std::optional<Snapshot> latest;
    for (const auto& v : indexed) {
        const auto dir = folder(v, false, false); if (dir.isEmpty()) continue;
        const auto path = db_path(dir); if (!QFileInfo(path).isFile() || QFileInfo(path).isSymLink()) continue;
        std::string error; auto row = load_snapshot(path.toUtf8().toStdString(), scope.toUtf8().toStdString(), error);
        if (row && index_days && row->time < QDateTime::currentMSecsSinceEpoch() - static_cast<qint64>(index_days)*86400000) continue;
        if (row && (!latest || row->time > latest->time)) latest = std::move(row);
    }
    return latest;
}
bool Storage::save_history(const QString& key,const std::vector<SoftwareRow>& rows,const QString& asset_scope) {
    if(key.isEmpty()||rows.empty())return false;
    for(const auto& v:indexed){
        if(!available(v,static_cast<qint64>(reserve_mib)*1024*1024+2*1024*1024))continue;
        const auto dir=folder(v,false,false);if(dir.isEmpty())continue;
        const auto path=software_path(dir);if(QFileInfo(path).isSymLink())continue;
        std::string error;
        if(save_software(path.toUtf8().toStdString(),key.toStdString(),rows,error)){
            QFile::setPermissions(path,QFileDevice::ReadOwner|QFileDevice::WriteOwner);
            if(asset_history_requested&&!asset_scope.isEmpty()) {
                std::vector<assets::Observation> references;
                for(const auto& row:rows) {
                    const auto ref=QJsonDocument(QJsonArray{path,QString::fromStdString(row.id),key}).toJson(QJsonDocument::Compact).toStdString();
                    references.push_back({asset_scope.toUtf8().toStdString(),row.address,{}, {},ref,assets::Kind::software,0,0,0,row.at,row.at,0,0});
                }
                save_assets(references);
            }
            return true;
        }
    }
    return false;
}
AssociationPage Storage::observation_history(const ObservationAnchor& anchor) {
    AssociationPage result;
    if(!supported_association(anchor)){result.error="Only untagged IPv4 observations with a known time support historical-address research";return result;}
    if(indexed.empty()){result.error="No indexed storage configured";return result;}
    const auto cutoff=index_days?std::max<qint64>(0,QDateTime::currentMSecsSinceEpoch()-static_cast<qint64>(index_days)*86400000):0;
    std::size_t examined=0;
    for(const auto& volume:indexed){
        if(examined++==association_volume_limit){result.partial=true;break;}
        const auto dir=folder(volume,false,false);
        if(dir.isEmpty()){result.partial=true;continue;}
        const auto path=software_path(dir);const QFileInfo info(path);
        if(info.isSymLink()||(info.exists()&&!info.isFile())){result.partial=true;continue;}
        if(!info.exists())continue;
        auto page=load_observation_candidates(path.toUtf8().toStdString(),anchor,cutoff);
        result.partial=result.partial||page.partial||!page.error.empty();
        // Preserve distinct scoped keys and storage origins; never collapse different device associations.
        for(auto& entry:page.rows)result.rows.push_back(std::move(entry));
    }
    std::sort(result.rows.begin(),result.rows.end(),[](const auto& a,const auto& b){
        return std::tie(a.row.at,a.row.id,a.scoped_key,a.location)>std::tie(b.row.at,b.row.id,b.scoped_key,b.location);
    });
    if(result.rows.size()>association_limit){result.partial=true;result.rows.resize(association_limit);}
    return result;
}
SoftwarePage Storage::history(const QString& key,const SoftwareCursor& before,const SoftwareFilter& filter) {
    SoftwarePage result;
    if(key.isEmpty()){result.error="No scoped MAC association";return result;}
    if(indexed.empty()){result.error="No indexed storage configured";return result;}
    const auto cutoff=index_days?QDateTime::currentMSecsSinceEpoch()-static_cast<qint64>(index_days)*86400000:0;
    for(const auto& v:indexed){
        const auto dir=folder(v,false,false);
        if(dir.isEmpty()){result.error="Some configured indexed locations are unavailable";continue;}
        const auto path=software_path(dir);const QFileInfo info(path);
        if(info.isSymLink()){result.error="Unsafe software history path";continue;}
        if(!info.exists())continue;
        if(!info.isFile()){result.error="Invalid software history path";continue;}
        auto page=load_software(path.toUtf8().toStdString(),key.toStdString(),before,cutoff,filter);
        if(!page.error.empty()){result.error="Some software history could not be read";continue;}
        result.more=result.more||page.more;
        for(auto& row:page.rows){
            if(std::none_of(result.rows.begin(),result.rows.end(),[&](const auto& other){return other.id==row.id;}))result.rows.push_back(std::move(row));
        }
        std::sort(result.rows.begin(),result.rows.end(),[](const auto& a,const auto& b){return a.at!=b.at?a.at>b.at:a.id>b.id;});
        if(result.rows.size()>software_page_size){result.more=true;result.rows.resize(software_page_size);}
    }
    return result;
}
QWidget* storage_panel(Storage& s, QWidget* parent, std::function<void()> changed) {
    auto* panel = new QWidget(parent); auto* layout = new QVBoxLayout(panel);
    auto* intro = new QLabel(QStringLiteral("Storage locations · Choose existing writable folders on mounted drives. Preferred primary is tried first; fallback locations are tried in order. Removing a location never deletes its files."), panel); intro->setWordWrap(true); layout->addWidget(intro);
    auto* config = new QLabel(panel); config->setTextFormat(Qt::PlainText); config->setWordWrap(true); config->setTextInteractionFlags(Qt::TextSelectableByMouse); layout->addWidget(config);
    auto config_status = [&s, config] { status_message(config,s.settings_status.isEmpty()?StatusTone::neutral:StatusTone::error,QStringLiteral("Running executable: %1\nPortable settings: %2 (schema v1)%3").arg(QCoreApplication::applicationFilePath(), s.settings_path(), s.settings_status.isEmpty() ? QString{} : QStringLiteral("\n") + s.settings_status)); };
    config_status();
    auto pool_ui = [&](const QString& title, std::vector<Volume>& pool) {
        auto* group = new QGroupBox(title, panel); auto* box = new QVBoxLayout(group);
        auto* list = new QListWidget(group); list->setViewMode(QListView::IconMode); list->setFlow(QListView::LeftToRight); list->setWrapping(true); list->setResizeMode(QListView::Adjust); list->setIconSize(QSize(36,36)); list->setMaximumHeight(115); box->addWidget(list);
        auto* detail = new QLabel(group); detail->setTextFormat(Qt::PlainText); detail->setWordWrap(true); detail->setTextInteractionFlags(Qt::TextSelectableByMouse); box->addWidget(detail);
        auto* buttons = new QHBoxLayout; auto* add = new QPushButton(QStringLiteral("+ Add location…"), group); auto* primary = new QPushButton(QStringLiteral("Make primary"), group); auto* remove = new QPushButton(QStringLiteral("Remove"), group); buttons->addWidget(add); buttons->addWidget(primary); buttons->addWidget(remove); auto* open = new QPushButton(QStringLiteral("Open data folder"), group); buttons->addWidget(open); buttons->addStretch(); box->addLayout(buttons);
        auto refresh = [&s, &pool, list, detail, primary, remove, open] {
            const int n = list->currentRow(); list->clear();
            for (std::size_t i = 0; i < pool.size(); ++i) { const auto& v = pool[i]; auto* item = new QListWidgetItem(list->style()->standardIcon(QStyle::SP_DriveHDIcon), QString::number(static_cast<qulonglong>(i)) + (i == 0 ? QStringLiteral(" · Primary") : QStringLiteral(" · Fallback")), list); item->setToolTip(v.path + '\n' + s.status(v, &pool == &s.raw)); }
            if (!pool.empty()) list->setCurrentRow(std::clamp(n, 0, static_cast<int>(pool.size())-1));
            else { status_message(detail,StatusTone::warning,QStringLiteral("No location configured")); primary->setEnabled(false); remove->setEnabled(false); open->setEnabled(false); }
        };
        QObject::connect(list, &QListWidget::currentRowChanged, group, [&s, &pool, detail, primary, remove, open](int n) {
            const bool valid = n >= 0 && static_cast<std::size_t>(n) < pool.size(); primary->setEnabled(valid && n != 0); remove->setEnabled(valid); open->setEnabled(false);
            if (valid) { const auto& v = pool[static_cast<std::size_t>(n)]; const auto path = s.output_path(v, &pool == &s.raw);
                status_message(detail,s.volume_tone(v,&pool==&s.raw),QStringLiteral("Location: %1\nData folder: %2\n%3").arg(v.path, path.isEmpty() ? QStringLiteral("Unavailable") : path, s.status(v, &pool == &s.raw))); open->setEnabled(!path.isEmpty()); }
        });
        QObject::connect(open, &QPushButton::clicked, group, [&s, &pool, list, group] {
            const int n = list->currentRow(); if (n < 0 || static_cast<std::size_t>(n) >= pool.size()) return;
            const auto path = s.output_path(pool[static_cast<std::size_t>(n)], &pool == &s.raw);
            if (path.isEmpty() || !QDesktopServices::openUrl(QUrl::fromLocalFile(path)))
                status_box(group,StatusTone::warning, QStringLiteral("Data folder unavailable"), QStringLiteral("The selected data folder could not be opened."));
        });
        QObject::connect(add, &QPushButton::clicked, group, [&s, &pool, group, refresh, changed] { const auto path = QFileDialog::getExistingDirectory(group, QStringLiteral("Choose storage folder")); if (path.isEmpty()) return; if (!s.add(pool, path)) { status_box(group,StatusTone::warning, QStringLiteral("Location unavailable"), QStringLiteral("Choose a distinct existing writable folder on a mounted drive.")); return; } s.persist(); changed(); refresh(); });
        QObject::connect(primary, &QPushButton::clicked, group, [&s, &pool, list, refresh, changed] { const int n = list->currentRow(); if (n <= 0 || static_cast<std::size_t>(n) >= pool.size()) return; std::rotate(pool.begin(), pool.begin()+n, pool.begin()+n+1); s.persist(); changed(); refresh(); list->setCurrentRow(0); });
        QObject::connect(remove, &QPushButton::clicked, group, [&s, &pool, list, refresh, changed] { const int n = list->currentRow(); if (n < 0 || static_cast<std::size_t>(n) >= pool.size()) return; pool.erase(pool.begin()+n); s.persist(); changed(); refresh(); });
        auto* refresh_button = new QPushButton(QStringLiteral("Refresh space / status"), group); box->addWidget(refresh_button); QObject::connect(refresh_button, &QPushButton::clicked, group, refresh); refresh(); layout->addWidget(group);
    };
    pool_ui(QStringLiteral("Raw packet captures"), s.raw); pool_ui(QStringLiteral("Processed / indexed SQLite storage"), s.indexed);
    auto* record = new QCheckBox(QStringLiteral("Save raw PCAP files (enable before starting capture)"), panel); record->setChecked(s.record); layout->addWidget(record);
    QObject::connect(record, &QCheckBox::toggled, panel, [&s, changed](bool value) { s.record = value; s.persist(); changed(); });
    auto* full = new QCheckBox(QStringLiteral("Save full captured frames (up to 65,535 bytes; more disk use and sensitive payloads)"), panel); full->setChecked(s.full_packets); layout->addWidget(full);
    QObject::connect(full, &QCheckBox::toggled, panel, [&s, changed](bool value) { s.full_packets = value; s.persist(); changed(); });
    auto spin = [&](const QString& title, int value, int min, int max) { auto* row = new QHBoxLayout; row->addWidget(new QLabel(title, panel)); auto* field = new QSpinBox(panel); field->setRange(min,max); field->setValue(value); row->addWidget(field); layout->addLayout(row); return field; };
    auto* raw_age = spin(QStringLiteral("Raw retention days (0 = keep)"), s.raw_days, 0, 3650);
    auto* index_age = spin(QStringLiteral("Indexed retention days (0 = keep)"), s.index_days, 0, 3650);
    auto* pressure = spin(QStringLiteral("Raw pressure minimum age (days; 0 = disabled)"), s.pressure_days, 0, 3650);
    auto* reserve = spin(QStringLiteral("Reserve free space (MiB)"), s.reserve_mib,16,65536);
    auto* apply = new QPushButton(QStringLiteral("Apply retention and space policy"), panel); layout->addWidget(apply);
    QObject::connect(apply, &QPushButton::clicked, panel, [&s, panel, raw_age, index_age, pressure, reserve, changed] {
        if ((raw_age->value() > 0 || index_age->value() > 0 || pressure->value() > 0) && QMessageBox::question(panel, QStringLiteral("Apply retention"), QStringLiteral("Enabled retention can permanently delete expired application captures, inventory snapshots or indexed packet rows. Apply these settings?"), QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) return;
        s.raw_days = raw_age->value(); s.index_days = index_age->value(); s.pressure_days = pressure->value(); s.reserve_mib = reserve->value(); s.persist(); s.maintain(); changed();
    });
    auto* live = new QLabel(panel); live->setTextFormat(Qt::PlainText); live->setWordWrap(true); layout->addWidget(live);
    auto* timer = new QTimer(panel); QObject::connect(timer, &QTimer::timeout, panel, [&s, live, config_status] { if (live->isVisible()) { config_status(); status_message(live,s.combined_tone(),QStringLiteral("Raw writer: %1\nSQLite writer: %2").arg(s.recording_summary(), s.index_status)); } }); timer->start(1000);
    auto* note = new QLabel(QStringLiteral("Recording uses rotated PCAP files (96-byte snapshots by default); even short snapshots can contain payload bytes. Age deletion is irreversible and applies only to completed captures in this installation’s own folder. Pressure reclamation, if enabled, deletes eligible oldest completed raw files only after trying all fallbacks. If all locations are unavailable, recording pauses; live monitoring continues. The Traffic page indexes completed captures into traffic.sqlite in the indexed pool; inventory.sqlite remains separate. Completed device inspections are stored in software.sqlite; indexed retention also expires software history."),panel); note->setWordWrap(true); layout->addWidget(note); layout->addStretch(); return panel;
}
}
