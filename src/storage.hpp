// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "workspace_model.hpp"
#include "status_message.hpp"
#include "rule_registry.hpp"
#include "risk_model.hpp"
#include "hunt_model.hpp"
#include "sigma_model.hpp"
#include "storage_db.hpp"
#include "evidence_integrity.hpp"
#include "notice_model.hpp"
#include <deque>
#include <future>
#include <memory>
#include "software_history.hpp"
#include "asset_history.hpp"
#include <QFile>
#include <QSettings>
#include <QString>
#include <QByteArray>
#include <vector>
#include <optional>
#include <functional>
class QWidget;
class QFileInfo;
namespace ks {
enum class Theme { system, light, dark };
enum class UiMode { advanced, simple };
struct Volume { QString path, root; QByteArray device; bool portable_default{}; };
class Storage {
public:
    RulePolicy rule_policy; // GUI-owned, deliberately reset on restart
    risk::Weights risk_weights; // GUI-owned, deliberately reset on restart
    std::vector<hunt::SavedSearch> saved_searches; // portable configuration, validated on load
    std::vector<hunt::Annotation> hunt_annotations; // portable configuration, validated on load
    std::vector<hunt::Hypothesis> hunt_hypotheses; // GUI-owned session-local, deliberately not persisted
    std::vector<sigma::Rule> imported_rules; // GUI-owned session-local custom rules (Sigma imports + analyst-authored), deliberately not persisted
    // Explicit settings files isolate fixtures; opt in to portable defaults for relocation tests.
    explicit Storage(bool temporary = false, qint64 segment_limit = 8 * 1024 * 1024,
                     const QString& settings_file = {}, bool portable_defaults = false);
    ~Storage();
    std::vector<Volume> raw, indexed;
    bool record{}, full_packets{}, auto_index{true};
    Theme theme{Theme::system};
    int ui_scale{100};
    bool colorblind{};
    UiMode ui_mode{UiMode::advanced};
    workspace::Layout workspace_layout;
    QString settings_status;
    bool configuration_ok() const { return configuration_ok_; }
    QString settings_path() const { return settings_path_; }
    QString intelligence_path() const;
    QString cpe_path() const;
    QString match_path() const;
    QString attack_path() const;
    QString capture_provenance_path() const;
    QString alert_history_path(bool write=false) const;
    QString audit_path(bool write=false) const;
    void audit_event(audit::Kind kind,std::int64_t detail=0);
    std::function<void(notices::Kind,std::int64_t)> notice;
    void audit_import(const audit::Receipt& receipt);
    QString audit_status() const;
    QString evidence_status() const { return evidence_status_; }
    void queue_evidence(const QString& segment,bool allow_new,bool legacy);
    void poll_evidence();
    void finish_evidence();
    bool evidence_busy() const { return evidence_job_.valid()||!evidence_queue_.empty(); }
    bool change_protection(const QString& segment,bool pin);
    bool forget_fingerprint(const QString& segment);
    QString find_evidence(const QString& segment,bool& unavailable) const;
    bool retention_held() const;
    bool save_capture_provenance(const QString& key, const QByteArray& json);
    std::vector<Snapshot> capture_sessions(QString& error) const;
    // Unique segment name whose retained provenance record claims the session, or empty.
    // A provenance claim is not verified identity; ambiguity is refused with an error.
    QString session_segment_suggestion(const QString& session_id, QString& error) const;
    QString output_path(const Volume& v, bool is_raw) const { return folder(v, is_raw, false); }
    int discovery_minutes{2};
    bool repeat_discovery{true};
    int raw_days{}, index_days{}, pressure_days{}, reserve_mib{128};
    bool response_actions_enabled{}; // default disabled; local evidence-preserving actions only, per-action approval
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
    bool save_history(const QString& key,const std::vector<SoftwareRow>& rows,const QString& asset_scope = {});
    bool asset_history_requested{}; // session-local, never stored in settings
    QString local_log_path(bool write=false) const;
    QString asset_path(bool write=false) const;
    QString asset_status() const;
    bool save_assets(const std::vector<assets::Observation>& rows);
    bool clear_assets();
    void asset_gap() { ++asset_failures_; }
    std::uint64_t asset_gaps() const { return asset_failures_; }
    assets::Page asset_page(const assets::Query& query) const;
    AssociationPage observation_history(const ObservationAnchor& anchor);
    SoftwarePage history(const QString& key,const SoftwareCursor& before = {},const SoftwareFilter& filter = {});
private:
    QString folder(const Volume& v, bool is_raw, bool create) const;
    bool available(const Volume& v, qint64 needed) const;
    void prune(const Volume& v, const QString& dir);
    bool remove_expired_capture(const QFileInfo& file);
    struct EvidenceRequest { QString segment; bool allow_new{}, legacy{}; };
    std::deque<EvidenceRequest> evidence_queue_;
    std::future<EvidenceHash> evidence_job_;
    std::shared_ptr<std::atomic_bool> evidence_stop_;
    EvidenceRequest evidence_request_;
    QString audit_error_, evidence_status_, retention_status_;
    std::uint64_t asset_failures_{};
    std::uint64_t audit_failures_{}, evidence_refused_{};
    bool retention_reported_{};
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
