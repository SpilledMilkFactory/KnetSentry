// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "continuous_detection.hpp"
namespace ks {
enum class IncidentState : int { unassigned, open, investigating, resolved };
enum class IncidentSeverity : int { low=0, medium=1, high=2, critical=3 };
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
struct HistoryPage { std::vector<HistoryRow> rows; bool more{}; std::string error; };
inline constexpr std::size_t history_row_limit=4096, history_page_limit=200, incident_event_limit=64;
inline constexpr std::size_t incident_owner_limit=64, incident_description_limit=200;
// Mutations are GUI-thread-only and transactional; no payload or DNS names.
// read_alert_history owns a separate read-only connection and may run in a local worker.
// Schema user_version 2 adds severity/owner/description/updated_ms; version 1 databases
// are read with defaults and migrated transactionally on the next write.
bool append_alert_history(const std::string& path,const std::vector<HistoryEvent>& batch,std::string& error);
HistoryPage read_alert_history(const std::string& path,std::int64_t before=0);
std::vector<IncidentEvent> read_incident_events(const std::string& path,std::int64_t key,std::string& error);
bool transition_incident(const std::string& path,std::int64_t key,std::int64_t expected_version,IncidentState next,std::int64_t now,std::string& error);
bool update_incident_fields(const std::string& path,std::int64_t key,std::int64_t expected_version,IncidentSeverity severity,const std::string& owner,const std::string& description,std::int64_t now,std::string& error);
bool delete_history_row(const std::string& path,std::int64_t key,std::int64_t expected_version,std::string& error);
bool prune_oldest_history(const std::string& path,std::size_t& removed,std::string& error);
const char* incident_state_title(IncidentState state);
const char* incident_severity_title(IncidentSeverity severity);
}
