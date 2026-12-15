// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "packet_index.hpp"
#include "flow_tracker.hpp"
#include "passive_metadata.hpp"
#include "findings.hpp"
#include "alert_history.hpp"
#include "software_history.hpp"
#include "local_log_store.hpp"
#include "asset_history.hpp"
#include "operational_audit.hpp"

namespace ks::events {
inline constexpr std::string_view schema_version="1.4.0";
inline constexpr unsigned mapping_revision=1;
enum class Source { saved_packet, live_packet, flow, application, saved_finding, live_alert, history, asset, software, incident, checkpoint, imported_finding, scoped_asset, imported_log, operational };
enum class TimeBasis { capture, reported, session_relative, derived_session, operator_clock, checkpoint, source_claim };
struct Origin { Source source; std::string scope, record; }; // tuple, never a global packet ID
struct Time { TimeBasis basis; std::optional<std::int64_t> epoch_ms; std::optional<std::int64_t> exact_us; std::optional<std::uint64_t> elapsed_ms; };
struct Network {
    Address a,b; unsigned protocol{},vlan{}; std::optional<unsigned> a_port,b_port;
    std::optional<Count> ab,ba;
    std::optional<unsigned> captured,wire,ab_flags,ba_flags;
    std::optional<std::uint64_t> first_elapsed;
    std::string segment; std::optional<std::int64_t> ordinal;
    std::string hint; std::optional<unsigned> dns_type, dns_rcode; std::optional<bool> dns_response;
};
struct FindingData {
    Address source; std::optional<Address> destination; unsigned vlan{},protocol{},count{};
    std::optional<unsigned> port; std::string rule, evidence;
    std::uint64_t first_ref{},last_ref{},constituent_a{},constituent_b{};
    std::optional<std::int64_t> first_us;
    std::optional<LiveEvidence> first_evidence,last_evidence;
    std::string rule_key; unsigned rule_revision{}, applied_threshold{};
};
struct AssetData { Address address; std::string mac, hostname, hostname_source, manufacturer; std::optional<std::int64_t> last_response_ms; bool ever_tcp{}; std::string acquisition_scope{}; };
struct SoftwareData { Address address; std::string scoped_key,source,outcome,protocol,vendor,product,version; std::optional<unsigned> port; };
struct IncidentData { std::string session; std::uint64_t alert_id{}; std::int64_t history_key{},sequence{}; IncidentState state{}; };
struct CheckpointData { std::string state; std::optional<std::uint64_t> accepted, dropped; bool provenance_gap{}; };
struct ImportedFindingData { std::string rule_key, source_label, sender, application, reported, record_digest, file_digest; std::int64_t row_id{}, import_ms{}, file_bytes{}; unsigned occurrence{}, line{}; logs::Kind kind{}; logs::Outcome outcome{}; };
struct ScopedAssetData { assets::Observation observation; };
struct ImportedLogData { logs::Stored row; };
struct OperationalData { audit::Entry row; };
using Payload=std::variant<Network,FindingData,AssetData,SoftwareData,IncidentData,CheckpointData,ImportedFindingData,ScopedAssetData,ImportedLogData,OperationalData>;
struct Event { Origin origin; Time time; unsigned category{},class_uid{},activity{},severity{},status{}; Payload payload; bool exportable() const; };
// All functions are lazy projections. The caller owns capture/retention authorization;
// session scopes must be actual session UUIDs, not guessed from addresses.
std::optional<Event> packet(const IndexedPacket&,std::string scope,bool live);
std::optional<Event> flow(const FlowRecord&,std::string session);
std::optional<Event> application(const ApplicationObservation&,std::string session,bool consent);
// Saved findings are computed views, not persistent event records. Rule title/transport
// are supplied by the existing finding registry to keep the core independent of SQLite.
std::optional<Event> finding(const Finding&,std::string index,std::string rule,unsigned protocol);
std::optional<Event> alert(const LiveAlert&,std::string session,std::int64_t started_ms,bool metadata_consent);
std::optional<Event> history(const HistoryRow&,std::string store);
std::optional<Event> asset(const AssetData&,std::string scope,std::int64_t snapshot_ms);
std::optional<Event> software(const SoftwareRow&,std::string scoped_key);
std::optional<Event> incident(const HistoryRow&,const IncidentEvent&,std::string store);
std::optional<Event> imported_finding(const logs::Stored&,std::string store,const RulePolicy&);
std::optional<Event> checkpoint(std::string session,std::int64_t at_ms,const CheckpointData&);
// KnetSentry JSON envelope, NOT a complete upstream OCSF event. Preview may be
// memory-only; export must separately check exportable() and obtain operator consent.
std::optional<Event> scoped_asset(const assets::Observation&,std::string store);
std::optional<Event> imported_log(const logs::Stored&,std::string store);
std::optional<Event> operational(const audit::Entry&,std::string store);
const char* source_name(Source);
const char* basis_name(TimeBasis);
std::string json(const Event&);
}
