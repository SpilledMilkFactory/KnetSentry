// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <string>
#include <vector>
namespace ks::audit {
// No free-form messages, network identifiers, payloads, credentials or paths.
enum class Kind : int { launch=1, shutdown, discovery_approved, discovery_stopped, scope_changed,
    capture_approved, capture_started, capture_stopped, capture_failed, recording_fault,
    index_completed, index_fault, history_fault, history_recovered, catalog_started,
    catalog_completed, catalog_fault, dhcp_approved, dhcp_completed, dhcp_fault,
    incident_open, incident_investigating, incident_resolved, history_deleted, history_pruned,
    settings_changed, fingerprint_added, fingerprint_match, fingerprint_modified, fingerprint_unavailable,
    fingerprint_refused, protection_added, protection_released, fingerprint_forgotten, retention_refused,
    capture_removed, hash_abandoned, local_log_retained, local_log_refused, local_log_cleared, incident_case_updated,
    evidence_associated, evidence_disassociated, incident_note_added, incident_note_deleted,
    playbook_started, playbook_step_checked, playbook_step_unchecked, playbook_removed, incident_report_exported, security_report_exported, last=security_report_exported };
const char* title(Kind kind);
inline constexpr std::int64_t journal_limit=4096, fingerprint_limit=4096, pin_limit=128;
inline constexpr std::int64_t pin_bytes_limit=512LL*1024*1024, artifact_bytes_limit=16LL*1024*1024;
inline constexpr std::int64_t journal_age_ms=30LL*86400000;
// Receipts cover explicitly imported catalog bytes; no source path is retained.
struct Receipt { std::int64_t id{}, at{}, bytes{}; int catalog{}; std::string digest; };
bool record_import(const std::string& path,const Receipt& receipt,std::string& error);
std::vector<Receipt> imports(const std::string& path,std::int64_t before,std::string& error);
struct Entry { std::int64_t id{}, at{}, detail{}; Kind kind{}; };
enum class Check : int { baseline=0, match, modified, missing, unavailable };
struct Fingerprint { std::string segment, digest; std::int64_t bytes{}, at{}, checked{}; bool legacy{}, pinned{}; Check check{}; };
enum class Result { added, match, modified, refused };
// Fail closed on invalid or unreadable existing history. Missing history handled by caller.
bool no_active_incidents(const std::string& path,std::string& error);
bool valid_segment(const std::string& name);
bool append(const std::string& path,Kind kind,std::int64_t at,std::int64_t detail,std::string& error);
std::vector<Entry> journal(const std::string& path,std::int64_t before,std::string& error);
std::vector<Fingerprint> fingerprints(const std::string& path,const std::string& after,std::string& error);
// Single-segment lookup for association integrity snapshots. False with an empty error
// means no baseline is retained for the segment; a non-empty error means failure.
bool fingerprint(const std::string& path,const std::string& segment,Fingerprint& out,std::string& error);
// True when an active incident's evidence association names this segment, holding it from
// automatic raw deletion. Unavailable or invalid history fails closed (held).
bool segment_incident_hold(const std::string& path,const std::string& segment,std::string& error);
// Never replace an existing baseline. Duplicate observations compare instead.
Result remember(const std::string& path,const Fingerprint& value,bool allow_new,std::string& error);
bool mark_unavailable(const std::string& path,const std::string& segment,Check state,std::int64_t at,std::string& error);
bool protect(const std::string& path,const std::string& segment,bool pin,std::int64_t at,std::string& error);
bool forget(const std::string& path,const std::string& segment,std::int64_t at,std::string& error);
// Read all protected IDs in one bounded operation. Failure is not an empty set.
std::vector<std::string> protected_segments(const std::string& path,std::string& error);
}
