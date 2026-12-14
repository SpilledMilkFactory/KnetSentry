// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "evidence_integrity.hpp"
#include <QFile>
#include <QFileInfo>
#include <QDateTime>
#include <QCryptographicHash>
namespace ks {
namespace {
EvidenceHash hash_file(const QString& path,bool legacy,bool capture,const std::atomic_bool& stop) {
    EvidenceHash result;result.path=path;
    const QFileInfo before(path);
    const auto name=before.fileName().toStdString();
    const qint64 limit=capture?audit::artifact_bytes_limit:128LL*1024*1024;
    if((capture&&!audit::valid_segment(name))||!before.isFile()||before.isSymLink()||before.canonicalFilePath()!=path||before.size()<(capture?24:1)||before.size()>limit){result.error=QStringLiteral("Refused missing, redirected or out-of-bounds evidence file");return result;}
    QFile file(path);
    if(!file.open(QIODevice::ReadOnly)){result.error=QStringLiteral("Evidence could not be opened");return result;}
    QCryptographicHash hash(QCryptographicHash::Sha256);
    qint64 bytes=0;
    while(!stop.load()&&!file.atEnd()) {
        const auto chunk=file.read(65536);
        if(chunk.isEmpty()||file.error()!=QFileDevice::NoError||bytes>limit-chunk.size()){result.error=QStringLiteral("Evidence read failed or exceeded bound");return result;}
        bytes+=chunk.size();hash.addData(chunk);
    }
    const QFileInfo after(path);
    if(stop.load()||file.error()!=QFileDevice::NoError||bytes!=before.size()||file.size()!=bytes||after.size()!=bytes||after.isSymLink()||after.canonicalFilePath()!=path||after.lastModified()!=before.lastModified()){result.error=QStringLiteral("Evidence cancelled or changed during read");return result;}
    result.modified_ms=after.lastModified().toMSecsSinceEpoch();
    result.value={capture?name:std::string{},hash.result().toHex().toStdString(),bytes,QDateTime::currentMSecsSinceEpoch(),0,legacy,false,audit::Check::baseline};
    return result;
}
}
EvidenceHash hash_capture(const QString& path,bool legacy,const std::atomic_bool& stop) {return hash_file(path,legacy,true,stop);}
EvidenceHash hash_import_file(const QString& path,const std::atomic_bool& stop) {return hash_file(path,false,false,stop);}
}
