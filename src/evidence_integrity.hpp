// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "operational_audit.hpp"
#include <QString>
#include <QByteArray>
#include <atomic>
namespace ks {
struct EvidenceHash {
    QString path;
    audit::Fingerprint value;
    QString error;
    qint64 modified_ms{};
};
// Worker only reads one already-authorized finalized file. Never opens a DB.
EvidenceHash hash_import_file(const QString& path,const std::atomic_bool& stop);
EvidenceHash hash_capture(const QString& path,bool legacy,const std::atomic_bool& stop);
}
