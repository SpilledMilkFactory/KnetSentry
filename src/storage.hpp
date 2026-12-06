// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "storage_db.hpp"
#include <QFile>
#include <QSettings>
#include <QString>
#include <QByteArray>
#include <vector>
#include <optional>
#include <functional>
class QWidget;
namespace ks {
struct Volume { QString path, root; QByteArray device; };
class Storage {
public:
    // An explicit INI path lets tests exercise persistence without opening user settings.
    explicit Storage(bool temporary = false, qint64 segment_limit = 8 * 1024 * 1024,
                     const QString& settings_file = {});
    ~Storage();
    std::vector<Volume> raw, indexed;
    bool record{}, full_packets{};
    int raw_days{}, index_days{}, pressure_days{}, reserve_mib{128};
    QString raw_status, index_status;
    quint64 missed{}, interrupted{};
    void persist();
    bool add(std::vector<Volume>& pool, const QString& path);
    QString status(const Volume& volume, bool is_raw) const;
    void start_recording();
    void maintain();
    void stop_recording();
    void packet(const QByteArray& data, quint32 wire, quint32 sec, quint32 usec);
    void flush();
    bool recording() const { return recording_; }
    bool save(const QString& scope, const QByteArray& data);
    std::optional<Snapshot> load(const QString& scope);
private:
    QString folder(const Volume& v, bool is_raw, bool create) const;
    bool available(const Volume& v, qint64 needed) const;
    void prune(const Volume& v, const QString& dir);
    void close_segment();
    QSettings settings_;
    QString namespace_;
    bool temporary_{}, recording_{};
    quint32 snaplen_{96};
    qint64 segment_limit_;
    QFile file_;
    std::optional<Volume> current_;
    QByteArray batch_;
    quint64 batch_packets_{};
};
QWidget* storage_panel(Storage& storage, QWidget* parent, std::function<void()> changed);
}
