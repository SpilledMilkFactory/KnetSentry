// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "alert_history.hpp"
#include "asset_history.hpp"
#include "software_history.hpp"
#include "local_log_store.hpp"
#include "packet_index.hpp"
#include "dashboard_model.hpp"
#include "cve_db.hpp"
#include "cpe_db.hpp"
#include "cpe_match.hpp"
#include "attack_db.hpp"
#include "operational_audit.hpp"
#include "rule_registry.hpp"
#include "incident_report.hpp"
#include <array>
#include <atomic>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>
namespace ks::secreport {
// Operational security reporting: metrics for detection coverage, monitored assets,
// security trends, event volumes and incident activity, derived only from retained
// stored data. Every source is read through its existing fail-closed validated API and
// recorded with an honest availability state and limitation label: missing or
// unreadable sources are labeled unavailable and absent data is never rendered as
// zero. Session-local state (live capture, discovery, custom Sigma/authored rules)
// is deliberately not persisted and is excluded from these metrics. Generation
// performs no writes; export authorization, file creation and journaling belong to
// the GUI layer (reports_page.hpp). All functions are Qt-free so the storage test
// binary can exercise them directly. JSON building blocks (utc_text, quote, Object,
// Array) are shared with the incident report (incident_report.hpp).
inline constexpr unsigned format_version=1;
// Paths originate only in already configured/validated storage selections. Software
// inventory stores are per indexed volume, hence the vector.
struct Paths {
    std::string alert_history, packet_index, audit, asset, local_log,
                intelligence, cpe, match, attack;
    std::vector<std::string> software;
};
struct RuleRow {
    std::string key, title, technique, level;
    unsigned threshold{};
    std::uint64_t fired{}; // retained firings within the examined history page
};
struct CatalogRow {
    std::string name;
    bool available{};
    std::int64_t count{};
    std::string version; // ATT&CK catalog version; empty means the domain is not imported
    std::int64_t last_import_ms{}, last_import_bytes{};
    std::string limitation;
};
struct Report {
    std::int64_t generated_ms{};
    // Detection coverage.
    std::vector<RuleRow> rules;
    std::uint64_t history_unmatched{}; // examined rows whose rule matches no current registry entry
    bool history_available{};
    std::size_t history_examined{};
    bool history_partial{};
    std::string history_limitation;
    std::vector<CatalogRow> catalogs;
    // Monitored assets.
    bool asset_available{};
    std::size_t asset_examined{};
    bool asset_partial{};
    std::uint64_t asset_distinct{};
    std::array<std::uint64_t,6> asset_kinds{}; // indexed by assets::Kind-1 (neighbor..software)
    std::string asset_limitation;
    bool software_available{};
    std::size_t software_examined{};
    bool software_partial{};
    std::string software_limitation;
    // Security trends (retained alert rows bucketed by session-start UTC day).
    std::vector<std::pair<std::string,std::uint64_t>> alert_days;
    // Event volumes.
    bool packet_available{};
    std::size_t packet_examined{};
    std::array<std::uint64_t,4> packet_protocols{}; // dashboard::protocol_bin: TCP/UDP/ICMP/other
    std::string packet_limitation;
    bool log_available{};
    std::size_t log_examined{};
    bool log_partial{};
    std::string log_limitation;
    // Incident activity (cross-incident, over the examined history page).
    std::array<std::uint64_t,4> incidents_by_state{};    // IncidentState 0..3
    std::array<std::uint64_t,4> incidents_by_severity{}; // IncidentSeverity 0..3
    std::uint64_t transitions{}, notes{}, evidence_associations{}, case_edits{},
                 playbooks_started{}, playbook_steps{}, responses{};
    std::size_t timelines_examined{}, timelines_unreadable{};
};
// Per-source fail-soft gather: each source records its own availability and limitation;
// error is set only for invalid arguments. now_ms is the report clock (also used for
// the asset 30-day window and log retention reads).
inline bool gather(const Paths& paths,std::int64_t now_ms,Report& out,std::string& error) {
    error.clear();out=Report{};
    if(now_ms<=0){error="Invalid report clock";return false;}
    out.generated_ms=now_ms;
    // Detection coverage: registry inventory with retained firing counts.
    for(const auto& definition:rule_registry)
        out.rules.push_back(RuleRow{definition.key,definition.title,definition.attack,definition.level,definition.threshold,0});
    if(!paths.alert_history.empty()){
        const auto page=read_alert_history(paths.alert_history,0);
        if(page.error.empty()){
            out.history_available=true;
            out.history_examined=page.rows.size();
            out.history_partial=page.more;
            out.history_limitation=page.more
                ?"Newest 200 retained alert rows (store cap 4096 with pruning); not lifetime totals"
                :"All retained alert rows (store cap 4096 with pruning); not lifetime totals";
            std::map<std::string,std::uint64_t> days;
            for(const auto& row:page.rows){
                ++out.incidents_by_state[static_cast<std::size_t>(row.state)];
                ++out.incidents_by_severity[static_cast<std::size_t>(row.severity)];
                const auto day=report::utc_text(row.started_ms).substr(0,10);
                if(!day.empty())++days[day];
                bool matched=false;
                for(auto& rule:out.rules)if(row.rule==rule.key||row.rule==rule.title){++rule.fired;matched=true;break;}
                if(!matched)++out.history_unmatched;
                std::string timeline_error;
                const auto timeline=read_incident_timeline(paths.alert_history,row.key,timeline_error);
                if(!timeline_error.empty()){++out.timelines_unreadable;continue;}
                ++out.timelines_examined;
                for(const auto& entry:timeline)switch(entry.kind){
                    case TimelineKind::transition:++out.transitions;break;
                    case TimelineKind::note:++out.notes;break;
                    case TimelineKind::evidence_association:++out.evidence_associations;break;
                    case TimelineKind::case_fields_updated:++out.case_edits;break;
                    case TimelineKind::playbook_started:++out.playbooks_started;break;
                    case TimelineKind::playbook_step:++out.playbook_steps;break;
                    case TimelineKind::response_action:++out.responses;break;
                }
            }
            for(const auto& [day,count]:days)out.alert_days.emplace_back(day,count);
        }else{
            out.history_limitation="Unavailable / unreadable: ";
            out.history_limitation+=page.error;
        }
    }else out.history_limitation="No available retained alert store";
    // Event volumes: packet index sample.
    if(!paths.packet_index.empty()){
        PacketQuery query;std::string packet_error;
        const auto rows=query_packets(paths.packet_index,query,packet_error);
        if(rows){
            out.packet_available=true;
            out.packet_examined=rows->size();
            for(const auto& row:*rows)++out.packet_protocols[dashboard::protocol_bin(row.protocol)];
            out.packet_limitation=rows->size()>=200
                ?"Newest 200 inserted rows of the selected packet index; not lifetime totals"
                :"Retained rows of the selected packet index (bounded page); not lifetime totals";
        }else{
            out.packet_limitation="Unavailable / unreadable: ";
            out.packet_limitation+=packet_error;
        }
    }else out.packet_limitation="No available selected packet index";
    // Event volumes: retained imported-log records.
    if(!paths.local_log.empty()){
        const auto page=logs::read(paths.local_log,0,now_ms);
        if(page.error.empty()){
            out.log_available=true;
            out.log_examined=page.rows.size();
            out.log_partial=page.more;
            out.log_limitation=page.more
                ?"Newest 200 retained imported-log records within retention; deduplicated claims"
                :"Retained imported-log records within retention; deduplicated claims";
        }else{
            out.log_limitation="Unavailable / unreadable: ";
            out.log_limitation+=page.error;
        }
    }else out.log_limitation="No available imported-log store";
    // Monitored assets: scoped observations (30-day window, newest page).
    if(!paths.asset.empty()){
        assets::Query query{};query.at=now_ms;query.now=now_ms;
        const auto page=assets::query(paths.asset,query);
        if(page.error.empty()){
            out.asset_available=true;
            out.asset_examined=page.rows.size();
            out.asset_partial=page.more;
            std::set<std::string> addresses;
            for(const auto& row:page.rows){
                addresses.insert(row.address);
                ++out.asset_kinds[static_cast<std::size_t>(row.kind)-1];
            }
            out.asset_distinct=addresses.size();
            out.asset_limitation=page.more
                ?"Newest 200 observations last seen within 30 days of report time; scoped claims, not verified identity or a complete inventory"
                :"Observations last seen within 30 days of report time (bounded page); scoped claims, not verified identity or a complete inventory";
        }else{
            out.asset_limitation="Unavailable / unreadable: ";
            out.asset_limitation+=page.error;
        }
    }else out.asset_limitation="No available scoped asset history";
    // Monitored assets: retained software inventory rows across indexed volumes.
    if(!paths.software.empty()){
        std::atomic_bool stop{false};
        std::size_t unreadable=0;std::string first_error;
        for(const auto& path:paths.software){
            const auto page=explore_software(path,0,std::numeric_limits<std::int64_t>::max(),stop);
            if(!page.error.empty()){++unreadable;if(first_error.empty())first_error=page.error;continue;}
            out.software_available=true;
            out.software_examined+=page.rows.size();
            out.software_partial=out.software_partial||page.more;
        }
        if(out.software_available){
            out.software_limitation="Retained inventory rows across ";
            out.software_limitation+=std::to_string(paths.software.size());
            out.software_limitation+=" indexed location(s) (bounded page each); session-scoped claims, not verified software identity";
            if(out.software_partial){out.software_limitation+="; partial page";}
            if(unreadable>0){out.software_limitation+="; ";out.software_limitation+=std::to_string(unreadable);out.software_limitation+=" location(s) unreadable and excluded";}
        }else if(unreadable>0){out.software_limitation="Unavailable / unreadable: ";out.software_limitation+=first_error;}
        else out.software_limitation="No available software inventory store";
    }else out.software_limitation="No available software inventory store";
    // Detection coverage: intelligence catalog sizes with latest import receipts.
    std::array<std::int64_t,4> receipt_at{};std::array<std::int64_t,4> receipt_bytes{};
    if(!paths.audit.empty()){
        std::string receipt_error;
        const auto receipts=audit::imports(paths.audit,0,receipt_error);
        if(receipt_error.empty())for(const auto& receipt:receipts)
            if(receipt.catalog>=1&&receipt.catalog<=4){
                const auto index=static_cast<std::size_t>(receipt.catalog-1);
                if(receipt.at>receipt_at[index]){receipt_at[index]=receipt.at;receipt_bytes[index]=receipt.bytes;}
            }
    }
    const auto catalog=[&](const std::string& name,const cve::Search& result,int receipt_index,const std::string& limitation){
        CatalogRow row;row.name=name;
        if(result.error.empty()){row.available=true;row.count=result.count;}
        else{row.limitation="Unavailable / unreadable: ";row.limitation+=result.error;}
        if(row.available){row.limitation=limitation;row.last_import_ms=receipt_at[static_cast<std::size_t>(receipt_index)];row.last_import_bytes=receipt_bytes[static_cast<std::size_t>(receipt_index)];}
        out.catalogs.push_back(std::move(row));
    };
    if(!paths.intelligence.empty())catalog("CVE (NVD local cache)",cve::search(paths.intelligence,""),0,"Retained local cache count; not upstream coverage, completeness or applicability");
    else out.catalogs.push_back(CatalogRow{"CVE (NVD local cache)",false,0,"",0,0,"No available intelligence store"});
    if(!paths.cpe.empty())catalog("CPE (NVD dictionary)",cpe::search(paths.cpe,""),1,"Retained local dictionary count; not upstream coverage or applicability");
    else out.catalogs.push_back(CatalogRow{"CPE (NVD dictionary)",false,0,"",0,0,"No available CPE store"});
    if(!paths.match.empty())catalog("Match criteria (NVD)",cpe_match::search(paths.match,""),2,"Retained local match-criteria count; not upstream coverage or applicability");
    else out.catalogs.push_back(CatalogRow{"Match criteria (NVD)",false,0,"",0,0,"No available match-criteria store"});
    static constexpr const char* domains[]={"enterprise-attack","mobile-attack","ics-attack"};
    static constexpr const char* domain_names[]={"ATT&CK Enterprise","ATT&CK Mobile","ATT&CK ICS"};
    for(std::size_t i=0;i<3;++i){
        CatalogRow row;row.name=domain_names[i];
        if(!paths.attack.empty()){
            const auto result=attack::search(paths.attack,domains[i],"","",false,"");
            if(result.error.empty()){
                row.available=true;row.count=result.count;row.version=result.version;
                row.last_import_ms=receipt_at[3];row.last_import_bytes=receipt_bytes[3];
                row.limitation=result.version.empty()
                    ?"Domain not imported; no retained objects"
                    :"Retained local STIX cache count for this domain; not upstream coverage";
            }else{
                row.limitation="Unavailable / unreadable: ";
                row.limitation+=result.error;
            }
        }else row.limitation="No available ATT&CK store";
        out.catalogs.push_back(std::move(row));
    }
    return true;
}
// Deterministic JSON rendering: identical Report produces byte-identical output.
inline std::string json(const Report& in) {
    using report::Object;using report::Array;
    Object top;
    top.text("format","knetsentry-security-report");
    top.number("format_version",format_version);
    top.number("generated_at_ms",in.generated_ms);
    top.text("generated_at_utc",report::utc_text(in.generated_ms));
    {
        Array notices;
        notices.text("Metrics are derived from retained stored data only; session-local state (live capture, discovery, custom Sigma or authored rules) is never persisted and is excluded.");
        notices.text("Missing or unreadable sources are labeled unavailable; absent data is never rendered as zero.");
        notices.text("Counts are bounded samples with the stated limits, not lifetime totals; no causation, coverage or identity guarantee is implied.");
        top.field("notices",notices.finish());
    }
    {
        Object coverage;
        {
            Object history;
            history.flag("available",in.history_available);
            history.number("examined_rows",in.history_examined);
            history.flag("partial",in.history_partial);
            history.number("unmatched_rule_rows",in.history_unmatched);
            history.text("limitation",in.history_limitation);
            coverage.field("alert_history",history.finish());
        }
        {
            Array rules;
            for(const auto& rule:in.rules){
                Object o;
                o.text("key",rule.key);o.text("title",rule.title);
                o.text("technique",rule.technique);o.text("level",rule.level);
                o.number("threshold",rule.threshold);
                o.number("fired_retained",rule.fired);
                rules.field(o.finish());
            }
            coverage.field("rules",rules.finish());
        }
        {
            Array catalogs;
            for(const auto& row:in.catalogs){
                Object o;
                o.text("name",row.name);
                o.flag("available",row.available);
                if(row.available){
                    o.number("retained_count",row.count);
                    if(!row.version.empty())o.text("version",row.version);
                    if(row.last_import_ms>0){o.number("last_import_ms",row.last_import_ms);o.text("last_import_utc",report::utc_text(row.last_import_ms));o.number("last_import_bytes",row.last_import_bytes);}
                }
                o.text("limitation",row.limitation);
                catalogs.field(o.finish());
            }
            coverage.field("catalogs",catalogs.finish());
        }
        top.field("detection_coverage",coverage.finish());
    }
    {
        Object assets;
        {
            Object observations;
            observations.flag("available",in.asset_available);
            if(in.asset_available){
                observations.number("examined_rows",in.asset_examined);
                observations.flag("partial",in.asset_partial);
                observations.number("distinct_addresses",in.asset_distinct);
                Object kinds;
                kinds.number("neighbor",in.asset_kinds[0]);
                kinds.number("local_os",in.asset_kinds[1]);
                kinds.number("dhcp",in.asset_kinds[2]);
                kinds.number("tcp_response",in.asset_kinds[3]);
                kinds.number("flow",in.asset_kinds[4]);
                kinds.number("software",in.asset_kinds[5]);
                observations.field("kinds",kinds.finish());
            }
            observations.text("limitation",in.asset_limitation);
            assets.field("observations",observations.finish());
        }
        {
            Object software;
            software.flag("available",in.software_available);
            if(in.software_available){software.number("examined_rows",in.software_examined);software.flag("partial",in.software_partial);}
            software.text("limitation",in.software_limitation);
            assets.field("software_inventory",software.finish());
        }
        top.field("monitored_assets",assets.finish());
    }
    {
        Object trends;
        Array days;
        for(const auto& [day,count]:in.alert_days){Object o;o.text("day_utc",day);o.number("retained_alerts",count);days.field(o.finish());}
        trends.field("alert_days",days.finish());
        trends.text("limitation","Retained alert rows bucketed by session-start UTC day; bounded by the examined history page, not lifetime trends");
        top.field("security_trends",trends.finish());
    }
    {
        Object volumes;
        {
            Object history;
            history.flag("available",in.history_available);
            if(in.history_available){history.number("examined_rows",in.history_examined);history.flag("partial",in.history_partial);}
            history.text("limitation",in.history_limitation);
            volumes.field("alert_history",history.finish());
        }
        {
            Object packets;
            packets.flag("available",in.packet_available);
            if(in.packet_available){
                packets.number("examined_rows",in.packet_examined);
                Object protocols;
                protocols.number("tcp",in.packet_protocols[0]);
                protocols.number("udp",in.packet_protocols[1]);
                protocols.number("icmp",in.packet_protocols[2]);
                protocols.number("other",in.packet_protocols[3]);
                packets.field("protocols",protocols.finish());
            }
            packets.text("limitation",in.packet_limitation);
            volumes.field("packet_index",packets.finish());
        }
        {
            Object logs;
            logs.flag("available",in.log_available);
            if(in.log_available){logs.number("examined_rows",in.log_examined);logs.flag("partial",in.log_partial);}
            logs.text("limitation",in.log_limitation);
            volumes.field("imported_logs",logs.finish());
        }
        top.field("event_volumes",volumes.finish());
    }
    {
        Object activity;
        {
            Object states;
            states.number("alert_only",in.incidents_by_state[0]);
            states.number("open",in.incidents_by_state[1]);
            states.number("investigating",in.incidents_by_state[2]);
            states.number("resolved",in.incidents_by_state[3]);
            activity.field("by_state",states.finish());
        }
        {
            Object severities;
            severities.number("low",in.incidents_by_severity[0]);
            severities.number("medium",in.incidents_by_severity[1]);
            severities.number("high",in.incidents_by_severity[2]);
            severities.number("critical",in.incidents_by_severity[3]);
            activity.field("by_severity",severities.finish());
        }
        {
            Object counts;
            counts.number("transitions",in.transitions);
            counts.number("notes",in.notes);
            counts.number("evidence_associations",in.evidence_associations);
            counts.number("case_edits",in.case_edits);
            counts.number("playbooks_started",in.playbooks_started);
            counts.number("playbook_steps",in.playbook_steps);
            counts.number("response_actions",in.responses);
            activity.field("activity_counts",counts.finish());
        }
        {
            Object timelines;
            timelines.number("examined",in.timelines_examined);
            timelines.number("unreadable",in.timelines_unreadable);
            activity.field("timelines",timelines.finish());
        }
        std::string limitation="Aggregated over the examined history page (newest 200 retained rows); per-incident retention limits apply";
        if(in.timelines_unreadable>0){limitation+="; ";limitation+=std::to_string(in.timelines_unreadable);limitation+=" incident timelines unreadable and excluded";}
        activity.text("limitation",limitation);
        top.field("incident_activity",activity.finish());
    }
    return top.finish();
}
// Human-readable Markdown rendering of the same Report. Deterministic like json().
inline std::string markdown(const Report& in) {
    std::string out;
    const auto line=[&](std::string_view text){out+=text;out+='\n';};
    const auto heading=[&](std::string_view text){out+="\n## ";out+=text;out+="\n\n";};
    out+="# KnetSentry operational security report\n\n";
    std::string generated="- Generated: ";
    generated+=report::utc_text(in.generated_ms);
    line(generated);
    line("- Format: knetsentry-security-report v1");
    line("- Metrics are derived from retained stored data only; session-local state (live capture, discovery, custom Sigma or authored rules) is never persisted and is excluded.");
    line("- Missing or unreadable sources are labeled unavailable; absent data is never rendered as zero.");
    line("- Counts are bounded samples with the stated limits, not lifetime totals; no causation, coverage or identity guarantee is implied.");
    heading("Detection coverage");
    std::string history="- Alert history: ";
    history+=in.history_available?"available":"unavailable";
    history+=", ";
    history+=std::to_string(in.history_examined);
    history+=" examined rows";
    if(in.history_partial)history+=" (partial page)";
    line(history);
    line(in.history_limitation);
    if(in.history_unmatched>0){std::string unmatched="- Examined rows matching no current registry rule: ";unmatched+=std::to_string(in.history_unmatched);line(unmatched);}
    line("");
    line("| Rule | Title | Technique | Level | Threshold | Firings (retained) |");
    line("| --- | --- | --- | --- | --- | --- |");
    for(const auto& rule:in.rules){
        std::string text="| ";
        text+=rule.key;
        text+=" | ";
        text+=rule.title;
        text+=" | ";
        text+=rule.technique.empty()?"—":rule.technique;
        text+=" | ";
        text+=rule.level;
        text+=" | ";
        text+=std::to_string(rule.threshold);
        text+=" | ";
        text+=std::to_string(rule.fired);
        text+=" |";
        line(text);
    }
    line("");
    line("| Catalog | Status | Retained count | Version | Last import UTC | Limitation |");
    line("| --- | --- | --- | --- | --- | --- |");
    for(const auto& row:in.catalogs){
        std::string text="| ";
        text+=row.name;
        text+=" | ";
        text+=row.available?"available":"unavailable";
        text+=" | ";
        if(row.available)text+=std::to_string(row.count);else text+="—";
        text+=" | ";
        text+=row.version.empty()?"—":row.version;
        text+=" | ";
        text+=row.last_import_ms>0?report::utc_text(row.last_import_ms):"—";
        text+=" | ";
        text+=row.limitation;
        text+=" |";
        line(text);
    }
    heading("Monitored assets");
    std::string assets="- Scoped observations: ";
    assets+=in.asset_available?"available":"unavailable";
    line(assets);
    if(in.asset_available){
        std::string detail="  examined ";
        detail+=std::to_string(in.asset_examined);
        detail+=in.asset_partial?" (partial page)":"";
        detail+=", distinct addresses ";
        detail+=std::to_string(in.asset_distinct);
        detail+=", kinds: neighbor ";
        detail+=std::to_string(in.asset_kinds[0]);
        detail+=", local_os ";
        detail+=std::to_string(in.asset_kinds[1]);
        detail+=", dhcp ";
        detail+=std::to_string(in.asset_kinds[2]);
        detail+=", tcp_response ";
        detail+=std::to_string(in.asset_kinds[3]);
        detail+=", flow ";
        detail+=std::to_string(in.asset_kinds[4]);
        detail+=", software ";
        detail+=std::to_string(in.asset_kinds[5]);
        line(detail);
    }
    line(in.asset_limitation);
    std::string software="- Software inventory: ";
    software+=in.software_available?"available":"unavailable";
    line(software);
    if(in.software_available){std::string detail="  examined ";detail+=std::to_string(in.software_examined);detail+=in.software_partial?" (partial page)":"";line(detail);}
    line(in.software_limitation);
    heading("Security trends");
    if(in.alert_days.empty())line("No retained alert rows to bucket.");
    else{
        line("| UTC day | Retained alerts |");
        line("| --- | --- |");
        for(const auto& [day,count]:in.alert_days){std::string text="| ";text+=day;text+=" | ";text+=std::to_string(count);text+=" |";line(text);}
    }
    line("Retained alert rows bucketed by session-start UTC day; bounded by the examined history page, not lifetime trends.");
    heading("Event volumes");
    line("| Source | Status | Examined rows | Detail | Limitation |");
    line("| --- | --- | --- | --- | --- |");
    const auto volume=[&](const char* name,bool available,std::size_t examined,const std::string& detail,const std::string& limitation){
        std::string text="| ";
        text+=name;
        text+=" | ";
        text+=available?"available":"unavailable";
        text+=" | ";
        if(available)text+=std::to_string(examined);else text+="—";
        text+=" | ";
        text+=detail.empty()?"—":detail;
        text+=" | ";
        text+=limitation;
        text+=" |";
        line(text);
    };
    {
        std::string detail;
        if(in.history_available){detail=in.history_partial?"partial page":"full retained page";}
        volume("Alert history",in.history_available,in.history_examined,detail,in.history_limitation);
    }
    {
        std::string detail;
        if(in.packet_available){
            detail="TCP ";
            detail+=std::to_string(in.packet_protocols[0]);
            detail+=", UDP ";
            detail+=std::to_string(in.packet_protocols[1]);
            detail+=", ICMP ";
            detail+=std::to_string(in.packet_protocols[2]);
            detail+=", other ";
            detail+=std::to_string(in.packet_protocols[3]);
        }
        volume("Packet index",in.packet_available,in.packet_examined,detail,in.packet_limitation);
    }
    {
        std::string detail;
        if(in.log_available)detail=in.log_partial?"partial page":"full retained page";
        volume("Imported logs",in.log_available,in.log_examined,detail,in.log_limitation);
    }
    heading("Incident activity");
    line("| Metric | Count |");
    line("| --- | --- |");
    const auto metric=[&](const char* name,std::uint64_t value){std::string text="| ";text+=name;text+=" | ";text+=std::to_string(value);text+=" |";line(text);};
    metric("Alert-only rows",in.incidents_by_state[0]);
    metric("Open incidents",in.incidents_by_state[1]);
    metric("Investigating incidents",in.incidents_by_state[2]);
    metric("Resolved incidents",in.incidents_by_state[3]);
    metric("Severity low",in.incidents_by_severity[0]);
    metric("Severity medium",in.incidents_by_severity[1]);
    metric("Severity high",in.incidents_by_severity[2]);
    metric("Severity critical",in.incidents_by_severity[3]);
    metric("Lifecycle transitions",in.transitions);
    metric("Analyst notes",in.notes);
    metric("Evidence associations",in.evidence_associations);
    metric("Case-field edits",in.case_edits);
    metric("Playbooks started",in.playbooks_started);
    metric("Playbook steps checked",in.playbook_steps);
    metric("Response actions",in.responses);
    line("");
    std::string limitation="Aggregated over the examined history page (newest 200 retained rows); per-incident retention limits apply. Timelines examined: ";
    limitation+=std::to_string(in.timelines_examined);
    limitation+=", unreadable: ";
    limitation+=std::to_string(in.timelines_unreadable);
    limitation+=" (unreadable timelines are excluded from activity counts).";
    line(limitation);
    return out;
}
}
