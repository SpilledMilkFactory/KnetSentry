// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "status_message.hpp"
#include "storage_db.hpp"
#include "software_history.hpp"
#include <QFile>
#include <QSettings>
#include <QString>
#include <QByteArray>
#include <vector>
#include <optional>
#include <functional>
class QWidget;
namespace ks {
enum class Theme { system, light, dark };
struct Volume { QString path, root; QByteArray device; bool portable_default{}; };
class Storage {
public:
    // Explicit settings files isolate fixtures; opt in to portable defaults for relocation tests.
    explicit Storage(bool temporary = false, qint64 segment_limit = 8 * 1024 * 1024,
                     const QString& settings_file = {}, bool portable_defaults = false);
    ~Storage();
    std::vector<Volume> raw, indexed;
    bool record{}, full_packets{}, auto_index{true};
    Theme theme{Theme::system};
    int ui_scale{100};
    bool colorblind{};
    QString settings_status;
    bool configuration_ok() const { return configuration_ok_; }
    QString settings_path() const { return settings_path_; }
    QString intelligence_path() const;
    QString cpe_path() const;
    QString match_path() const;
    QString attack_path() const;
    QString capture_provenance_path() const;
    QString alert_history_path(bool write=false) const;
    bool save_capture_provenance(const QString& key, const QByteArray& json);
    std::vector<Snapshot> capture_sessions(QString& error) const;
    QString output_path(const Volume& v, bool is_raw) const { return folder(v, is_raw, false); }
    int discovery_minutes{2};
    bool repeat_discovery{true};
    int raw_days{}, index_days{}, pressure_days{}, reserve_mib{128};
    QString raw_status, index_status;
    StatusTone raw_state{StatusTone::notice}, index_tone{StatusTone::notice};
    StatusTone raw_tone() const {return missed||interrupted?strongest_status(raw_state,StatusTone::warning):raw_state;}
    StatusTone combined_tone() const {return settings_status.isEmpty()?strongest_status(raw_tone(),index_tone):StatusTone::error;}
    quint64 missed{}, interrupted{}, written_packets{}, completed_segments{};
    QString recording_summary() const;
    std::function<void(const QString&)> completed_capture;
    void persist();
    QString device_alias(const QString& key) const;
    bool set_device_alias(const QString& key,const QString& alias);
    bool add(std::vector<Volume>& pool, const QString& path);
    QString status(const Volume& volume, bool is_raw) const;
    StatusTone volume_tone(const Volume& v,bool is_raw) const;
    void start_recording();
    void maintain();
    void stop_recording();
    void packet(const QByteArray& data, quint32 wire, quint32 sec, quint32 usec);
    void flush();
    // Monotonic capture-session elapsed time, supplied by the capture clock.
    // Finalize nonempty files periodically so indexing need not wait for Stop.
    void flush_monitoring(quint64 elapsed_ms);
    bool recording() const { return recording_; }
    bool save(const QString& scope, const QByteArray& data);
    std::optional<Snapshot> load(const QString& scope);
    bool save_history(const QString& key,const std::vector<SoftwareRow>& rows);
    AssociationPage observation_history(const ObservationAnchor& anchor);
    SoftwarePage history(const QString& key,const SoftwareCursor& before = {},const SoftwareFilter& filter = {});
private:
    QString folder(const Volume& v, bool is_raw, bool create) const;
    bool available(const Volume& v, qint64 needed) const;
    void prune(const Volume& v, const QString& dir);
    void close_segment();
    void flush_batch(bool open_empty);
    QString last_capture_path_;
    QString default_path(bool is_raw) const;
    bool portable_ready() const;
    QString portable_root_;
    QString settings_path_;
    std::optional<QSettings> settings_;
    QString namespace_;
    bool temporary_{}, recording_{}, configuration_ok_{true};
    quint32 snaplen_{96};
    qint64 segment_limit_;
    QFile file_;
    std::optional<Volume> current_;
    QByteArray batch_;
    quint64 batch_packets_{}, last_monitor_rotation_ms_{};
};
QWidget* storage_panel(Storage& storage, QWidget* parent, std::function<void()> changed);
}
