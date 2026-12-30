// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QString>
#include <QTemporaryFile>
#include <string>
namespace ks {
// All-or-nothing creation of two new unique private files (for example a JSON document
// and its Markdown rendering) in an explicitly operator-chosen directory. Callers must
// first obtain explicit operator consent. QTemporaryFile supplies exclusive unique
// creation; files receive owner-only permissions; invalid or symlinked directories are
// refused; any failure removes files already created so a partial export never remains.
struct PrivateFiles { QString first, second; };
inline PrivateFiles write_private_pair(const QString& directory,const QString& first_pattern,const std::string& first_text,const QString& second_pattern,const std::string& second_text) {
    PrivateFiles result;
    const QFileInfo info(directory);
    if(!info.isDir()||info.isSymLink())return result;
    const auto write_one=[&](const QString& pattern,const std::string& text,QString& path){
        QTemporaryFile file(QDir(directory).filePath(pattern));
        if(!file.open())return false;
        path=file.fileName();
        if(path.isEmpty()||!file.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner))return false;
        const QByteArray bytes(text.data(),static_cast<qsizetype>(text.size()));
        if(file.write(bytes)!=bytes.size()||!file.flush())return false;
        file.close();
        if(file.error()!=QFileDevice::NoError)return false;
        file.setAutoRemove(false);
        return true;
    };
    if(!write_one(first_pattern,first_text,result.first))return {};
    if(!write_one(second_pattern,second_text,result.second)){
        QFile::remove(result.first);
        return {};
    }
    return result;
}
}
