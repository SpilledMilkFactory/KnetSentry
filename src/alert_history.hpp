// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "continuous_detection.hpp"
#include "response_actions.hpp"
namespace ks {
enum class IncidentState : int { unassigned, open, investigating, resolved };
enum class IncidentSeverity : int { low=0, medium=1, high=2, critical=3 };
enum class EvidenceKind : int { packet_record=1, segment_artifact=2 };
enum class TimelineKind : int { transition=1, note, evidence_association, case_fields_updated, playbook_started, playbook_step, response_action };
struct HistoryRow {
    std::int64_t key{}, started_ms{}, version{};
    std::string session, rule, source, destination, evidence;
    std::uint64_t alert_id{}, elapsed_ms{}, constituent_a{}, constituent_b{};
    unsigned vlan{}, transport{}, count{};
    IncidentState state{};
    IncidentSeverity severity{};
    std::string owner, description;
    std::int64_t updated_ms{};
};
struct IncidentEvent { std::int64_t sequence{}, at{}; IncidentState state{}; };
struct IncidentNote {
    std::int64_t incident_key{}, sequence{}, at_ms{};
    std::string author, body; // body is multi-line UTF-8; author is a single-line analyst claim
};
struct IncidentActivity {
    std::int64_t incident_key{}, sequence{}, at_ms{};
    int kind{}; // 1 = case fields updated
    std::string summary;
};
struct TimelineEntry {
    std::int64_t at_ms{}, sequence{}, ordinal{}, step{};
    TimelineKind kind{};
    IncidentState state{};        // transition entries
    EvidenceKind evidence_kind{}; // evidence association entries
    ResponseOutcome outcome{};    // response action entries
    std::string segment, author, body, summary, playbook, action, target, detail;
};
struct ResponseLogEntry {
    std::int64_t incident_key{}, sequence{}, at_ms{};
    std::string action, target, detail;
    ResponseOutcome outcome{};
};
struct IncidentPlaybook {
    std::int64_t incident_key{}, started_ms{};
    std::string playbook; // registry key
};
struct PlaybookProgress { std::size_t step{}; std::int64_t done_ms{}; };
struct IncidentEvidence {
    std::int64_t incident_key{}, ordinal{}, added_ms{}, bytes{};
    EvidenceKind kind{};
    std::string segment, digest;
    int check_state{}; // mirrors audit::Check; meaningful only when digest is non-empty
    bool pinned{};
};
struct HistoryPage { std::vector<HistoryRow> rows; bool more{}; std::string error; };
inline constexpr std::size_t history_row_limit=4096, history_page_limit=200, incident_event_limit=64;
inline constexpr std::size_t incident_owner_limit=64, incident_description_limit=200, incident_evidence_limit=64;
inline constexpr std::size_t incident_note_limit=128, incident_activity_limit=256,
    incident_note_body_limit=2048, incident_note_author_limit=64, incident_activity_summary_limit=512,
    incident_playbook_limit=8, incident_response_limit=1024, response_detail_limit=256;
// Mutations are GUI-thread-only and transactional; no payload or DNS names.
// read_alert_history owns a separate read-only connection and may run in a local worker.
// Schema user_version 2 adds severity/owner/description/updated_ms; version 3 adds the
// incident_evidence association table; version 4 adds incident_notes and incident_activity;
// version 5 adds incident_playbooks and incident_playbook_progress; version 6 adds
// incident_response_log. Older versions are read with defaults and empty newer tables,
// then migrated transactionally on the next write.
bool append_alert_history(const std::string& path,const std::vector<HistoryEvent>& batch,std::string& error);
HistoryPage read_alert_history(const std::string& path,std::int64_t before=0);
// Single-row read of the current retained state for report/export generation. Validation
// is identical to read_alert_history (fail closed); schema_version receives the store's
// user_version so generated reports can record the source schema honestly.
bool read_history_row(const std::string& path,std::int64_t key,HistoryRow& row,unsigned& schema_version,std::string& error);
std::vector<IncidentEvent> read_incident_events(const std::string& path,std::int64_t key,std::string& error);
bool transition_incident(const std::string& path,std::int64_t key,std::int64_t expected_version,IncidentState next,std::int64_t now,std::string& error);
bool update_incident_fields(const std::string& path,std::int64_t key,std::int64_t expected_version,IncidentSeverity severity,const std::string& owner,const std::string& description,std::int64_t now,std::string& error);
// Evidence associations retain provenance (segment, session-relative ordinal, UTC added)
// and an integrity snapshot taken at association time; an empty digest honestly records
// that no baseline was retained then. Associations never modify evidence bytes.
bool associate_incident_evidence(const std::string& path,std::int64_t key,EvidenceKind kind,const std::string& segment,std::int64_t ordinal,std::int64_t now,const std::string& digest,std::int64_t bytes,int check_state,bool pinned,std::string& error);
bool remove_incident_evidence(const std::string& path,std::int64_t key,EvidenceKind kind,const std::string& segment,std::int64_t ordinal,std::string& error);
std::vector<IncidentEvidence> read_incident_evidence(const std::string& path,std::int64_t key,std::string& error);
// Analyst notes are append + confirmed delete (never edited); automatic events are
// attributed by UTC and journal kind, note authors are analyst claims. Case-field edits
// record previous and new values in incident_activity from schema v4 forward.
bool add_incident_note(const std::string& path,std::int64_t key,const std::string& author,const std::string& body,std::int64_t now,std::string& error);
bool delete_incident_note(const std::string& path,std::int64_t key,std::int64_t sequence,std::string& error);
std::vector<IncidentNote> read_incident_notes(const std::string& path,std::int64_t key,std::string& error);
// Unified chronological feed: transitions (all versions), evidence associations (v3+),
// notes and case-edit activity (v4+), newest first, fail-closed validation.
std::vector<TimelineEntry> read_incident_timeline(const std::string& path,std::int64_t key,std::string& error);
const char* incident_timeline_kind_title(TimelineKind kind);
// Playbook checklists: starting a playbook or checking a step records analyst progress
// only and never initiates an action. Step indices are validated against the current
// registry on write; reads validate format so older definitions degrade honestly.
bool start_incident_playbook(const std::string& path,std::int64_t key,const std::string& playbook,std::int64_t now,std::string& error);
bool remove_incident_playbook(const std::string& path,std::int64_t key,const std::string& playbook,std::string& error);
bool set_incident_playbook_step(const std::string& path,std::int64_t key,const std::string& playbook,std::size_t step,bool checked,std::int64_t now,std::string& error);
std::vector<IncidentPlaybook> read_incident_playbooks(const std::string& path,std::int64_t key,std::string& error);
std::vector<PlaybookProgress> read_incident_playbook_progress(const std::string& path,std::int64_t key,const std::string& playbook,std::string& error);
// Response-action log: every request outcome (completed, failed, refused, deferred) is
// recorded with action, target and honest detail; the oldest entries prune beyond
// incident_response_limit like the activity history. Executed actions never modify
// evidence bytes; the log is audit data, not an action channel.
bool log_response_action(const std::string& path,std::int64_t key,const std::string& action,const std::string& target,ResponseOutcome outcome,const std::string& detail,std::int64_t now,std::string& error);
std::vector<ResponseLogEntry> read_response_log(const std::string& path,std::int64_t key,std::string& error);
bool delete_history_row(const std::string& path,std::int64_t key,std::int64_t expected_version,std::string& error);
bool prune_oldest_history(const std::string& path,std::size_t& removed,std::string& error);
const char* incident_state_title(IncidentState state);
const char* incident_severity_title(IncidentSeverity severity);
const char* incident_evidence_kind_title(EvidenceKind kind);
}
