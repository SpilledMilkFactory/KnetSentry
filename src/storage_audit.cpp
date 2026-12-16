// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage.hpp"
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QStorageInfo>
#include <algorithm>
#include <chrono>
namespace ks {
QString Storage::local_log_path(bool write) const {
    if(temporary_||portable_root_.isEmpty()||!portable_ready()||!configuration_ok_)return {};
    const auto path=QDir(portable_root_).filePath(QStringLiteral("local_logs.sqlite"));
    for(const auto& suffix:{QString{},QStringLiteral("-journal"),QStringLiteral("-wal"),QStringLiteral("-shm")}) {
        const QFileInfo info(path+suffix);
        if(info.isSymLink()||(info.exists()&&!info.isFile()))return {};
    }
    if(write) {
        const QStorageInfo disk(portable_root_);
        if(!disk.isValid()||!disk.isReady()||disk.bytesAvailable()<static_cast<qint64>(reserve_mib)*1024*1024+8*1024*1024)return {};
        if(!QFileInfo::exists(path)) {
            QFile file(path);
            if(!file.open(QIODevice::WriteOnly|QIODevice::NewOnly)||!file.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner))return {};
        }
    }
    return path;
}
QString Storage::asset_path(bool write) const {
    if(temporary_||portable_root_.isEmpty()||!portable_ready()||!configuration_ok_)return {};
    const auto path=QDir(portable_root_).filePath(QStringLiteral("asset_history.sqlite"));
    for(const auto& suffix:{QString{},QStringLiteral("-journal"),QStringLiteral("-wal"),QStringLiteral("-shm")}) {
        const QFileInfo info(path+suffix);
        if(info.isSymLink()||(info.exists()&&!info.isFile()))return {};
    }
    if(write) {
        const QStorageInfo disk(portable_root_);
        if(!disk.isValid()||!disk.isReady()||disk.bytesAvailable()<static_cast<qint64>(reserve_mib)*1024*1024+4*1024*1024)return {};
        if(!QFileInfo::exists(path)) {
            QFile file(path);
            if(!file.open(QIODevice::WriteOnly|QIODevice::NewOnly)||!file.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner))return {};
        }
    }
    return path;
}
QString Storage::asset_status() const {
    return QStringLiteral("Asset history: %1 · 30 days / 4096 observations · incomplete/refused batches since launch %2")
        .arg(asset_history_requested?QStringLiteral("requested for next approval"):QStringLiteral("collection off"))
        .arg(static_cast<qulonglong>(asset_failures_));
}
bool Storage::save_assets(const std::vector<assets::Observation>& rows) {
    if(rows.empty())return true;
    if(!asset_history_requested||temporary_)return false;
    std::string error;
    if(!assets::append(asset_path(true).toUtf8().toStdString(),rows,QDateTime::currentMSecsSinceEpoch(),error)){asset_gap();return false;}
    return true;
}
bool Storage::clear_assets() {
    if(asset_history_requested)return false;
    const auto path=asset_path();if(path.isEmpty())return false;
    if(!QFileInfo::exists(path))return true;
    std::string error;
    if(asset_path(true).isEmpty()||!assets::clear(path.toUtf8().toStdString(),error)){asset_gap();return false;}
    return true;
}
assets::Page Storage::asset_page(const assets::Query& query) const {
    if(!assets::valid_query(query))return {{},false,"Invalid asset history filter or time"};
    const auto path=asset_path();
    if(path.isEmpty())return {{},false,"Asset history unavailable"};
    if(!QFileInfo::exists(path))return {};
    return assets::query(path.toUtf8().toStdString(),query);
}
QString Storage::audit_path(bool write) const {
    if(temporary_||portable_root_.isEmpty()||!portable_ready())return {};
    const auto path=QDir(portable_root_).filePath(QStringLiteral("operational_audit.sqlite"));
    for(const auto& suffix:{QString{},QStringLiteral("-journal"),QStringLiteral("-wal"),QStringLiteral("-shm")}) {
        const QFileInfo info(path+suffix);
        if(info.isSymLink()||(info.exists()&&!info.isFile()))return {};
    }
    if(write) {
        const QStorageInfo disk(portable_root_);
        if(!disk.isValid()||!disk.isReady()||disk.bytesAvailable()<static_cast<qint64>(reserve_mib)*1024*1024+1048576)return {};
        if(!QFileInfo::exists(path)) {
            QFile file(path);
            if(!file.open(QIODevice::WriteOnly|QIODevice::NewOnly)||!file.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner))return {};
        }
    }
    return path;
}
void Storage::audit_event(audit::Kind kind,std::int64_t detail) {
    if(notice)if(const auto category=notices::from_audit(kind))notice(*category,1);
    if(temporary_||portable_root_.isEmpty()||!configuration_ok_)return;
    std::string error;
    const auto path=audit_path(true);
    if(path.isEmpty()||!audit::append(path.toUtf8().toStdString(),kind,QDateTime::currentMSecsSinceEpoch(),detail,error)) {
        ++audit_failures_;if(audit_error_.isEmpty()&&notice)notice(notices::Kind::audit_fault,1);audit_error_=QStringLiteral("Journal write unavailable; operation may not be recorded");
    } else audit_error_.clear();
}
void Storage::audit_import(const audit::Receipt& receipt) {
    if(notice)notice(notices::Kind::catalog_completed,1);
    if(temporary_||portable_root_.isEmpty()||!configuration_ok_)return;
    std::string error;
    if(!audit::record_import(audit_path(true).toUtf8().toStdString(),receipt,error)) {
        ++audit_failures_;if(audit_error_.isEmpty()&&notice)notice(notices::Kind::audit_fault,1);audit_error_=QStringLiteral("Import committed but audit receipt unavailable");
    }
}
QString Storage::audit_status() const {
    return QStringLiteral("Operational journal: %1 · missed writes since launch %2 · fingerprint jobs %3 / 16 · refused %4. %5")
        .arg(audit_error_.isEmpty()?QStringLiteral("30 days / 4096 rows"):audit_error_).arg(static_cast<qulonglong>(audit_failures_))
        .arg(static_cast<qulonglong>(evidence_queue_.size()+(evidence_job_.valid()?1u:0u))).arg(static_cast<qulonglong>(evidence_refused_)).arg(evidence_status_+QStringLiteral(" ")+retention_status_);
}
QString Storage::find_evidence(const QString& segment,bool& unavailable) const {
    unavailable=false;
    if(!audit::valid_segment(segment.toStdString())){unavailable=true;return {};}
    QString found;
    if(raw.empty())unavailable=true;
    for(const auto& volume:raw) {
        const auto dir=folder(volume,true,false);
        if(dir.isEmpty()){unavailable=true;continue;}
        const auto path=QDir(dir).filePath(segment);
        const QFileInfo info(path);
        if(info.isSymLink()||(info.exists()&&(!info.isFile()||info.canonicalFilePath()!=path))){unavailable=true;continue;}
        if(!info.exists())continue;
        if(!found.isEmpty()&&found!=path){unavailable=true;return {};}
        found=path;
    }
    // Unavailable configured volumes may conceal a duplicate identity.
    return unavailable?QString{}:found;
}
void Storage::queue_evidence(const QString& segment,bool allow_new,bool legacy) {
    if(temporary_||portable_root_.isEmpty()||!configuration_ok_)return;
    if(!audit::valid_segment(segment.toStdString())||evidence_queue_.size()+(evidence_job_.valid()?1u:0u)>=16u) {
        ++evidence_refused_;evidence_status_=QStringLiteral("Fingerprint request refused: invalid ID or queue full");audit_event(audit::Kind::fingerprint_refused);return;
    }
    if((evidence_job_.valid()&&evidence_request_.segment==segment)||std::any_of(evidence_queue_.begin(),evidence_queue_.end(),[&](const auto& item){return item.segment==segment;}))return;
    evidence_queue_.push_back({segment,allow_new,legacy});
}
void Storage::poll_evidence() {
    if(evidence_job_.valid()) {
        if(evidence_job_.wait_for(std::chrono::seconds(0))!=std::future_status::ready)return;
        try {
            const auto result=evidence_job_.get();bool unavailable=false;
            const auto current=find_evidence(evidence_request_.segment,unavailable);
            if(result.error.isEmpty()&&!unavailable&&current==result.path&&QFileInfo(current).size()==result.value.bytes&&QFileInfo(current).lastModified().toMSecsSinceEpoch()==result.modified_ms) {
                std::string error;const auto outcome=audit::remember(audit_path(true).toUtf8().toStdString(),result.value,evidence_request_.allow_new,error);
                if(outcome==audit::Result::added)evidence_status_=QStringLiteral("Baseline recorded (not proof of original authenticity)");
                else if(outcome==audit::Result::match)evidence_status_=QStringLiteral("Fingerprint matched at check time");
                else if(outcome==audit::Result::modified)evidence_status_=QStringLiteral("Fingerprint mismatch; original baseline preserved");
                else {++evidence_refused_;evidence_status_=QStringLiteral("Fingerprint commit refused: ")+QString::fromStdString(error);audit_event(audit::Kind::fingerprint_refused);}
            } else {
                ++evidence_refused_;evidence_status_=result.error.isEmpty()?QStringLiteral("Evidence location changed during check"):result.error;
                std::string error;
                if(!audit::mark_unavailable(audit_path(true).toUtf8().toStdString(),evidence_request_.segment.toStdString(),current.isEmpty()&&!unavailable?audit::Check::missing:audit::Check::unavailable,QDateTime::currentMSecsSinceEpoch(),error))audit_event(audit::Kind::fingerprint_unavailable);
            }
        } catch(const std::exception&) {++evidence_refused_;evidence_status_=QStringLiteral("Fingerprint worker failed");audit_event(audit::Kind::fingerprint_refused);}
        evidence_stop_.reset();
    }
    if(evidence_queue_.empty())return;
    evidence_request_=evidence_queue_.front();evidence_queue_.pop_front();
    bool unavailable=false;const auto path=find_evidence(evidence_request_.segment,unavailable);
    if(path.isEmpty()) {
        evidence_status_=unavailable?QStringLiteral("Evidence location unavailable or ambiguous"):QStringLiteral("Evidence missing from configured raw locations");
        std::string error;
        if(!audit::mark_unavailable(audit_path(true).toUtf8().toStdString(),evidence_request_.segment.toStdString(),unavailable?audit::Check::unavailable:audit::Check::missing,QDateTime::currentMSecsSinceEpoch(),error))audit_event(audit::Kind::fingerprint_unavailable);
        return;
    }
    evidence_stop_=std::make_shared<std::atomic_bool>(false);
    try {evidence_job_=std::async(std::launch::async,[path,legacy=evidence_request_.legacy,stop=evidence_stop_]{return hash_capture(path,legacy,*stop);});}
    catch(const std::exception&) {++evidence_refused_;evidence_status_=QStringLiteral("Cannot start fingerprint worker");audit_event(audit::Kind::fingerprint_refused);}
}
void Storage::finish_evidence() {
    const auto pending=evidence_queue_.size()+(evidence_job_.valid()?1u:0u);
    evidence_queue_.clear();
    if(evidence_job_.valid()) {
        if(evidence_job_.wait_for(std::chrono::seconds(0))==std::future_status::ready) {
            poll_evidence();
            if(pending>1)audit_event(audit::Kind::hash_abandoned,static_cast<std::int64_t>(pending-1));
            return;
        }
        if(evidence_stop_)evidence_stop_->store(true);
        try {(void)evidence_job_.get();} catch(const std::exception&) {}
    }
    if(pending)audit_event(audit::Kind::hash_abandoned,static_cast<std::int64_t>(pending));
}
bool Storage::change_protection(const QString& segment,bool pin) {
    if(evidence_busy()){evidence_status_=QStringLiteral("Wait for current verification before changing protection");return false;}
    bool unavailable=false;
    if(pin&&find_evidence(segment,unavailable).isEmpty()){evidence_status_=QStringLiteral("Cannot protect missing or ambiguous evidence");return false;}
    std::string error;
    const bool ok=audit::protect(audit_path(true).toUtf8().toStdString(),segment.toStdString(),pin,QDateTime::currentMSecsSinceEpoch(),error);
    evidence_status_=ok?(pin?QStringLiteral("Raw automatic deletion protection enabled"):QStringLiteral("Protection released")):QString::fromStdString(error);
    return ok;
}
bool Storage::forget_fingerprint(const QString& segment) {
    if(evidence_busy()||retention_held()){evidence_status_=QStringLiteral("Cannot forget baseline while verification or incident hold is active");return false;}
    std::string error;const bool ok=audit::forget(audit_path(true).toUtf8().toStdString(),segment.toStdString(),QDateTime::currentMSecsSinceEpoch(),error);
    evidence_status_=ok?QStringLiteral("Baseline forgotten; source bytes unchanged"):QString::fromStdString(error);return ok;
}
bool Storage::retention_held() const {
    if(temporary_||portable_root_.isEmpty())return false;
    const auto history=alert_history_path();
    if(history.isEmpty())return true;
    if(!QFileInfo::exists(history))return false;
    // A zero-byte database may be left by a refused initial write; unknown is held.
    std::string error;return !audit::no_active_incidents(history.toUtf8().toStdString(),error);
}
}
