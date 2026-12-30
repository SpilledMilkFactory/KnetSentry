// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "alert_history.hpp"
#include "playbook_registry.hpp"
#include "response_actions.hpp"
#include "operational_audit.hpp"
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>
namespace ks::report {
// Incident report generation: a deterministic, read-only rendering of everything retained
// for one incident (case fields, original alert, transitions, evidence associations with
// their association-time integrity snapshots, analyst notes, playbook progress, response
// history and the unified timeline). Two renderings of the same Input are produced:
// a machine-readable JSON document and a human-readable Markdown document. Generation
// performs no writes; export authorization, file creation and journaling belong to the
// GUI layer (incident_report_dialog.hpp). All functions are Qt-free so the storage test
// binary can exercise them directly.
inline constexpr unsigned format_version=1;
struct PlaybookReport {
    IncidentPlaybook instance;
    std::vector<PlaybookProgress> progress;
};
struct Input {
    HistoryRow row{};
    unsigned schema_version{};
    std::int64_t generated_ms{};
    std::vector<IncidentEvent> transitions;   // newest first, as read
    std::vector<IncidentEvidence> evidence;    // newest first, as read
    std::vector<IncidentNote> notes;           // newest first, as read
    std::vector<PlaybookReport> playbooks;     // newest first, as read
    std::vector<ResponseLogEntry> responses;   // newest first, as read
    std::vector<TimelineEntry> timeline;       // newest first, as read
};
// Fail-closed gather of every retained section for one incident. Any read error aborts
// the whole report; partial reports are never produced.
inline bool gather(const std::string& path,std::int64_t key,Input& out,std::string& error) {
    error.clear();out=Input{};
    if(key<=0||path.empty()){error="Invalid incident report query";return false;}
    if(!read_history_row(path,key,out.row,out.schema_version,error))return false;
    out.transitions=read_incident_events(path,key,error);if(!error.empty()){out=Input{};return false;}
    out.evidence=read_incident_evidence(path,key,error);if(!error.empty()){out=Input{};return false;}
    out.notes=read_incident_notes(path,key,error);if(!error.empty()){out=Input{};return false;}
    out.responses=read_response_log(path,key,error);if(!error.empty()){out=Input{};return false;}
    out.timeline=read_incident_timeline(path,key,error);if(!error.empty()){out=Input{};return false;}
    const auto instances=read_incident_playbooks(path,key,error);if(!error.empty()){out=Input{};return false;}
    for(const auto& instance:instances){
        PlaybookReport entry;entry.instance=instance;
        entry.progress=read_incident_playbook_progress(path,key,instance.playbook,error);
        if(!error.empty()){out=Input{};return false;}
        out.playbooks.push_back(std::move(entry));
    }
    return true;
}
// UTC rendering of a validated positive epoch-ms clock. civil_from_days algorithm
// (Howard Hinnant, public domain). Empty for non-positive input; callers omit the field.
// Shared with the operational security report (security_report.hpp).
inline std::string utc_text(std::int64_t ms) {
    if(ms<=0)return {};
    const std::int64_t days=ms/86400000;
    const std::int64_t rem=ms%86400000;
    const int hour=static_cast<int>(rem/3600000);
    const int minute=static_cast<int>((rem%3600000)/60000);
    const int second=static_cast<int>((rem%60000)/1000);
    const int millis=static_cast<int>(rem%1000);
    const std::int64_t z=days+719468;
    const std::int64_t era=(z>=0?z:z-146096)/146097;
    const unsigned doe=static_cast<unsigned>(z-era*146097);
    const unsigned yoe=(doe-doe/1460+doe/36524-doe/146096)/365;
    const std::int64_t y=static_cast<std::int64_t>(yoe)+era*400;
    const unsigned doy=doe-(365*yoe+yoe/4-yoe/100);
    const unsigned mp=(5*doy+2)/153;
    const unsigned day=doy-(153*mp+2)/5+1;
    const int month=static_cast<int>(mp)+(mp<10?3:-9);
    const int year=static_cast<int>(y+(month<=2?1:0));
    char buffer[40];
    std::snprintf(buffer,sizeof buffer,"%04d-%02d-%02uT%02d:%02d:%02d.%03dZ",year,month,day,hour,minute,second,millis);
    return buffer;
}
// Same escaping conventions as the normalized event projection. Shared with security_report.hpp.
inline std::string quote(std::string_view s){std::string out="\"";constexpr char hex[]="0123456789abcdef";for(unsigned char c:s){if(c=='"'||c=='\\'){out+='\\';out+=static_cast<char>(c);}else if(c<32u){out+="\\u00";out+=hex[c>>4];out+=hex[c&15u];}else out+=static_cast<char>(c);}out+='"';return out;}
struct Object {
    std::string value="{";
    void field(std::string_view key,std::string val){if(value.size()>1)value+=',';value+=quote(key);value+=':';value+=val;}
    void text(std::string_view key,std::string_view val){field(key,quote(val));}
    template<class T> void number(std::string_view key,T val){field(key,std::to_string(val));}
    void flag(std::string_view key,bool val){field(key,val?"true":"false");}
    std::string finish(){return value+'}';}
};
struct Array {
    std::string value="[";
    void field(std::string val){if(value.size()>1)value+=',';value+=val;}
    void text(std::string_view val){field(quote(val));}
    std::string finish(){return value+']';}
};
namespace {
inline const char* check_state_name(audit::Check check) {
    switch(check) {
    case audit::Check::baseline:return "baseline";
    case audit::Check::match:return "match";
    case audit::Check::modified:return "modified";
    case audit::Check::missing:return "missing";
    case audit::Check::unavailable:return "unavailable";
    }
    return "unknown";
}
inline const char* check_state_text(audit::Check check) {
    switch(check) {
    case audit::Check::baseline:return "Baseline only";
    case audit::Check::match:return "Matched at last check";
    case audit::Check::modified:return "Mismatch at last check";
    case audit::Check::missing:return "Missing at last check";
    case audit::Check::unavailable:return "Unavailable at last check";
    }
    return "Unknown";
}
// Markdown table-cell sanitizer: free text never breaks the table structure.
inline std::string md_cell(std::string_view text) {
    std::string out;
    for(const char ch:text){if(ch=='|')out+='/';else if(ch=='\n'||ch=='\r')out+=' ';else out+=ch;}
    return out;
}
void timeline_json(Object& o,const TimelineEntry& entry) {
    o.text("kind",incident_timeline_kind_title(entry.kind));
    o.number("kind_id",static_cast<int>(entry.kind));
    o.number("at_ms",entry.at_ms);
    o.text("at_utc",utc_text(entry.at_ms));
    o.number("sequence",entry.sequence);
    switch(entry.kind) {
    case TimelineKind::transition:o.text("state",incident_state_title(entry.state));break;
    case TimelineKind::note:o.text("author",entry.author);o.text("body",entry.body);break;
    case TimelineKind::evidence_association:o.text("evidence_kind",incident_evidence_kind_title(entry.evidence_kind));o.text("segment",entry.segment);o.number("ordinal",entry.ordinal);break;
    case TimelineKind::case_fields_updated:o.text("summary",entry.summary);break;
    case TimelineKind::playbook_started:o.text("playbook",entry.playbook);break;
    case TimelineKind::playbook_step:o.text("playbook",entry.playbook);o.number("step",entry.step);break;
    case TimelineKind::response_action:o.text("action",entry.action);o.text("target",entry.target);o.text("outcome",response_outcome_title(entry.outcome));o.number("outcome_id",static_cast<int>(entry.outcome));o.text("detail",entry.detail);break;
    }
}
void evidence_json(Object& o,const IncidentEvidence& entry) {
    o.number("ordinal",entry.ordinal);
    o.text("kind",incident_evidence_kind_title(entry.kind));
    o.number("kind_id",static_cast<int>(entry.kind));
    o.text("segment",entry.segment);
    o.number("added_ms",entry.added_ms);
    o.text("added_utc",utc_text(entry.added_ms));
    if(entry.digest.empty())o.text("integrity","no_baseline_retained_at_association");
    else{
        o.text("integrity","snapshot_at_association");
        o.text("sha256",entry.digest);
        o.number("bytes",entry.bytes);
        o.text("check_state",check_state_name(static_cast<audit::Check>(entry.check_state)));
        o.number("check_state_id",entry.check_state);
        o.flag("pinned",entry.pinned);
    }
}
void playbook_json(Object& o,const PlaybookReport& report) {
    o.text("key",report.instance.playbook);
    const auto* definition=find_playbook(report.instance.playbook);
    o.text("title",definition?definition->title:"Not in current registry");
    o.flag("definition_current",definition!=nullptr);
    o.number("started_ms",report.instance.started_ms);
    o.text("started_utc",utc_text(report.instance.started_ms));
    Array steps;
    if(definition){
        for(std::size_t i=0;i<definition->step_count;++i){
            Object step;
            step.number("step",i);
            step.text("phase",playbook_phase_title(definition->steps[i].phase));
            step.text("instruction",definition->steps[i].text);
            const PlaybookProgress* done=nullptr;
            for(const auto& row:report.progress)if(row.step==i){done=&row;break;}
            step.flag("checked",done!=nullptr);
            if(done){step.number("done_ms",done->done_ms);step.text("done_utc",utc_text(done->done_ms));}
            steps.field(step.finish());
        }
        for(const auto& row:report.progress)if(row.step>=definition->step_count){
            Object step;
            step.number("step",row.step);
            step.text("phase","Not in current definition");
            step.text("instruction","Retained progress for a step no longer present in the registry definition.");
            step.flag("checked",true);
            step.number("done_ms",row.done_ms);
            step.text("done_utc",utc_text(row.done_ms));
            steps.field(step.finish());
        }
    } else {
        for(const auto& row:report.progress){
            Object step;
            step.number("step",row.step);
            step.text("phase","Unknown");
            step.text("instruction","Retained progress; the playbook definition is not in the current registry.");
            step.flag("checked",true);
            step.number("done_ms",row.done_ms);
            step.text("done_utc",utc_text(row.done_ms));
            steps.field(step.finish());
        }
    }
    o.field("steps",steps.finish());
}
void coverage_section(Object& coverage,std::string_view name,std::size_t retained,std::size_t limit) {
    Object o;o.number("retained",retained);o.number("limit",limit);coverage.field(name,o.finish());
}
}
// Deterministic JSON rendering: identical Input produces byte-identical output.
inline std::string json(const Input& in) {
    Object top;
    top.text("format","knetsentry-incident-report");
    top.number("format_version",format_version);
    top.number("generated_at_ms",in.generated_ms);
    top.text("generated_at_utc",utc_text(in.generated_ms));
    {
        Object source;
        source.text("store","alert_history");
        source.number("schema_version",in.schema_version);
        top.field("source",source.finish());
    }
    {
        Array notices;
        notices.text("Operator case decisions, analyst claims and retained records; not proof of compromise or verified identity.");
        notices.text("Retained entries only; older entries may have been pruned at the per-section limits recorded under coverage.");
        notices.text("Evidence integrity values are snapshots taken at association time, not live rechecks.");
        notices.text("Timestamps are the recorded clocks of each entry; no causation is inferred.");
        top.field("notices",notices.finish());
    }
    {
        Object incident;
        incident.number("key",in.row.key);
        incident.number("alert_id",in.row.alert_id);
        incident.text("state",incident_state_title(in.row.state));
        incident.number("state_id",static_cast<int>(in.row.state));
        incident.text("severity",incident_severity_title(in.row.severity));
        incident.number("severity_id",static_cast<int>(in.row.severity));
        incident.text("owner",in.row.owner);
        incident.text("description",in.row.description);
        incident.number("case_revision",in.row.version);
        incident.number("case_updated_ms",in.row.updated_ms);
        if(in.row.updated_ms>0)incident.text("case_updated_utc",utc_text(in.row.updated_ms));
        incident.text("rule",in.row.rule);
        incident.text("source_ip",in.row.source);
        incident.text("destination_ip",in.row.destination);
        incident.number("vlan",in.row.vlan);
        incident.number("transport",in.row.transport);
        incident.number("threshold_count",in.row.count);
        incident.number("started_ms",in.row.started_ms);
        incident.text("started_utc",utc_text(in.row.started_ms));
        incident.number("elapsed_ms",in.row.elapsed_ms);
        incident.text("session",in.row.session);
        incident.text("evidence_reference",in.row.evidence);
        incident.number("constituent_a",in.row.constituent_a);
        incident.number("constituent_b",in.row.constituent_b);
        top.field("incident",incident.finish());
    }
    {
        Array items;
        for(auto it=in.transitions.rbegin();it!=in.transitions.rend();++it){
            Object o;
            o.number("sequence",it->sequence);
            o.number("at_ms",it->at);
            o.text("at_utc",utc_text(it->at));
            o.text("state",incident_state_title(it->state));
            items.field(o.finish());
        }
        top.field("transitions",items.finish());
    }
    {
        Array items;
        for(auto it=in.evidence.rbegin();it!=in.evidence.rend();++it){Object o;evidence_json(o,*it);items.field(o.finish());}
        top.field("evidence",items.finish());
    }
    {
        Array items;
        for(auto it=in.notes.rbegin();it!=in.notes.rend();++it){
            Object o;
            o.number("sequence",it->sequence);
            o.number("at_ms",it->at_ms);
            o.text("at_utc",utc_text(it->at_ms));
            o.text("author",it->author);
            o.text("body",it->body);
            items.field(o.finish());
        }
        top.field("notes",items.finish());
    }
    {
        Array items;
        for(auto it=in.playbooks.rbegin();it!=in.playbooks.rend();++it){Object o;playbook_json(o,*it);items.field(o.finish());}
        top.field("playbooks",items.finish());
    }
    {
        Array items;
        for(auto it=in.responses.rbegin();it!=in.responses.rend();++it){
            Object o;
            o.number("sequence",it->sequence);
            o.number("at_ms",it->at_ms);
            o.text("at_utc",utc_text(it->at_ms));
            o.text("action",it->action);
            const auto* definition=find_response_action(it->action);
            o.text("action_title",definition?definition->title:"Unknown action");
            o.text("target",it->target);
            o.text("outcome",response_outcome_title(it->outcome));
            o.number("outcome_id",static_cast<int>(it->outcome));
            o.text("detail",it->detail);
            items.field(o.finish());
        }
        top.field("response_log",items.finish());
    }
    {
        Array items;
        for(auto it=in.timeline.rbegin();it!=in.timeline.rend();++it){Object o;timeline_json(o,*it);items.field(o.finish());}
        top.field("timeline",items.finish());
    }
    {
        Object coverage;
        std::size_t activity=0;
        for(const auto& entry:in.timeline)if(entry.kind==TimelineKind::case_fields_updated)++activity;
        std::size_t progress=0;
        for(const auto& playbook:in.playbooks)progress+=playbook.progress.size();
        coverage_section(coverage,"transitions",in.transitions.size(),incident_event_limit);
        coverage_section(coverage,"evidence",in.evidence.size(),incident_evidence_limit);
        coverage_section(coverage,"notes",in.notes.size(),incident_note_limit);
        coverage_section(coverage,"case_activity",activity,incident_activity_limit);
        coverage_section(coverage,"playbooks",in.playbooks.size(),incident_playbook_limit);
        coverage_section(coverage,"playbook_progress",progress,incident_playbook_limit*playbook_step_limit);
        coverage_section(coverage,"response_log",in.responses.size(),incident_response_limit);
        coverage_section(coverage,"timeline",in.timeline.size(),incident_event_limit+incident_evidence_limit+incident_note_limit+incident_activity_limit+incident_playbook_limit+incident_playbook_limit*playbook_step_limit+incident_response_limit);
        top.field("coverage",coverage.finish());
    }
    return top.finish();
}
// Human-readable Markdown rendering of the same Input. Deterministic like json().
inline std::string markdown(const Input& in) {
    std::string out;
    const auto line=[&](std::string_view text){out+=text;out+='\n';};
    const auto heading=[&](std::string_view text){out+="\n## ";out+=text;out+="\n\n";};
    out+="# KnetSentry incident report — incident #";
    out+=std::to_string(in.row.key);
    out+="\n\n";
    std::string format="- Format: knetsentry-incident-report v";
    format+=std::to_string(format_version);
    line(format);
    std::string generated="- Generated: ";
    generated+=utc_text(in.generated_ms);
    generated+=" (";
    generated+=std::to_string(in.generated_ms);
    generated+=" ms)";
    line(generated);
    std::string source="- Source: alert_history store, schema v";
    source+=std::to_string(in.schema_version);
    line(source);
    line("- Content: operator case decisions, analyst claims and retained records; not proof of compromise or verified identity.");
    line("- Retained entries only; older entries may have been pruned at the per-section limits listed under Coverage.");
    line("- Evidence integrity values are snapshots taken at association time, not live rechecks; timestamps are recorded clocks and imply no causation.");
    heading("Case");
    line("| Field | Value |");
    line("| --- | --- |");
    const auto row=[&](std::string_view field,std::string value){std::string text="| ";text+=field;text+=" | ";text+=md_cell(value);text+=" |";line(text);};
    row("State",incident_state_title(in.row.state));
    row("Severity",incident_severity_title(in.row.severity));
    row("Owner",in.row.owner.empty()?"unassigned":in.row.owner);
    row("Description",in.row.description);
    row("Case revision",std::to_string(in.row.version));
    row("Case fields updated",in.row.updated_ms>0?utc_text(in.row.updated_ms):"never");
    row("Rule",in.row.rule);
    row("Source IP",in.row.source);
    row("Destination IP",in.row.destination);
    row("VLAN",in.row.vlan?std::to_string(in.row.vlan):"untagged");
    row("Transport",in.row.transport==6u?"TCP":"UDP");
    row("Threshold count",std::to_string(in.row.count));
    row("Session started",utc_text(in.row.started_ms));
    row("Elapsed ms",std::to_string(in.row.elapsed_ms));
    row("Session",in.row.session);
    row("Alert ID",std::to_string(in.row.alert_id));
    row("Evidence reference",in.row.evidence);
    std::string constituents=std::to_string(in.row.constituent_a);
    constituents+=" / ";
    constituents+=std::to_string(in.row.constituent_b);
    row("Constituent alert IDs",constituents);
    heading("Lifecycle transitions (chronological)");
    if(in.transitions.empty())line("None retained.");
    else{
        line("| # | UTC | State |");
        line("| --- | --- | --- |");
        for(auto it=in.transitions.rbegin();it!=in.transitions.rend();++it){
            std::string text="| ";
            text+=std::to_string(it->sequence);
            text+=" | ";
            text+=utc_text(it->at);
            text+=" | ";
            text+=incident_state_title(it->state);
            text+=" |";
            line(text);
        }
    }
    heading("Evidence associations (chronological)");
    if(in.evidence.empty())line("None retained.");
    else{
        line("| Kind | Segment | Ordinal | Added UTC | Integrity snapshot at association |");
        line("| --- | --- | --- | --- | --- |");
        for(auto it=in.evidence.rbegin();it!=in.evidence.rend();++it){
            std::string integrity;
            if(it->digest.empty())integrity="No baseline retained at association";
            else{
                integrity="SHA-256 ";
                integrity+=it->digest;
                integrity+=" · ";
                integrity+=std::to_string(it->bytes);
                integrity+=" B · ";
                integrity+=check_state_text(static_cast<audit::Check>(it->check_state));
                integrity+=it->pinned?" · protected":" · not protected";
            }
            std::string text="| ";
            text+=incident_evidence_kind_title(it->kind);
            text+=" | ";
            text+=md_cell(it->segment);
            text+=" | ";
            text+=std::to_string(it->ordinal);
            text+=" | ";
            text+=utc_text(it->added_ms);
            text+=" | ";
            text+=md_cell(integrity);
            text+=" |";
            line(text);
        }
    }
    heading("Analyst notes (chronological)");
    if(in.notes.empty())line("None retained.");
    for(auto it=in.notes.rbegin();it!=in.notes.rend();++it){
        std::string head="### Note #";
        head+=std::to_string(it->sequence);
        head+=" · ";
        head+=utc_text(it->at_ms);
        head+=" · author claim: ";
        head+=it->author.empty()?"unattributed":it->author;
        line(head);
        line("");
        std::string body=it->body;
        std::size_t start=0;
        for(;;){
            const auto newline=body.find('\n',start);
            std::string part="    ";
            part+=body.substr(start,newline==std::string::npos?newline:newline-start);
            line(part);
            if(newline==std::string::npos)break;
            start=newline+1;
        }
        line("");
    }
    heading("Response playbooks");
    if(in.playbooks.empty())line("None started.");
    for(auto it=in.playbooks.rbegin();it!=in.playbooks.rend();++it){
        const auto& report=*it;
        const auto* definition=find_playbook(report.instance.playbook);
        std::string head="### ";
        head+=definition?definition->title:report.instance.playbook;
        head+=" (`";
        head+=report.instance.playbook;
        head+="`) · started ";
        head+=utc_text(report.instance.started_ms);
        if(!definition)head+=" · definition not in current registry; retained progress shown without instructions";
        line(head);
        line("");
        if(definition){
            line("| # | Phase | Instruction | Status |");
            line("| --- | --- | --- | --- |");
            for(std::size_t i=0;i<definition->step_count;++i){
                const PlaybookProgress* done=nullptr;
                for(const auto& progress:report.progress)if(progress.step==i){done=&progress;break;}
                std::string status=done?"Done · ":"—";
                if(done)status+=utc_text(done->done_ms);
                std::string text="| ";
                text+=std::to_string(i+1);
                text+=" | ";
                text+=playbook_phase_title(definition->steps[i].phase);
                text+=" | ";
                text+=md_cell(definition->steps[i].text);
                text+=" | ";
                text+=md_cell(status);
                text+=" |";
                line(text);
            }
            for(const auto& progress:report.progress)if(progress.step>=definition->step_count){
                std::string text="| ";
                text+=std::to_string(progress.step+1);
                text+=" | Not in current definition | Retained progress for a removed step | Done · ";
                text+=utc_text(progress.done_ms);
                text+=" |";
                line(text);
            }
        } else {
            for(const auto& progress:report.progress){
                std::string text="- Step ";
                text+=std::to_string(progress.step+1);
                text+=": done ";
                text+=utc_text(progress.done_ms);
                text+=" (instruction unavailable; definition not in current registry)";
                line(text);
            }
            if(report.progress.empty())line("No retained step progress.");
        }
        line("");
    }
    heading("Response action history (chronological)");
    if(in.responses.empty())line("None retained.");
    else{
        line("| # | UTC | Action | Target | Outcome | Detail |");
        line("| --- | --- | --- | --- | --- | --- |");
        for(auto it=in.responses.rbegin();it!=in.responses.rend();++it){
            const auto* definition=find_response_action(it->action);
            std::string text="| ";
            text+=std::to_string(it->sequence);
            text+=" | ";
            text+=utc_text(it->at_ms);
            text+=" | ";
            text+=md_cell(definition?definition->title:it->action);
            text+=" | ";
            text+=md_cell(it->target);
            text+=" | ";
            text+=response_outcome_title(it->outcome);
            text+=" | ";
            text+=md_cell(it->detail);
            text+=" |";
            line(text);
        }
    }
    heading("Unified timeline (chronological)");
    if(in.timeline.empty())line("None retained.");
    for(auto it=in.timeline.rbegin();it!=in.timeline.rend();++it){
        std::string text="- ";
        text+=utc_text(it->at_ms);
        text+=" · ";
        text+=incident_timeline_kind_title(it->kind);
        switch(it->kind) {
        case TimelineKind::transition:text+=": ";text+=incident_state_title(it->state);break;
        case TimelineKind::note:text+=" #";text+=std::to_string(it->sequence);text+=" by ";text+=it->author.empty()?"unattributed":it->author;break;
        case TimelineKind::evidence_association:text+=": ";text+=incident_evidence_kind_title(it->evidence_kind);text+=" ";text+=it->segment;text+=" ordinal ";text+=std::to_string(it->ordinal);break;
        case TimelineKind::case_fields_updated:text+=": ";text+=it->summary;break;
        case TimelineKind::playbook_started:text+=": ";text+=it->playbook;break;
        case TimelineKind::playbook_step:text+=": ";text+=it->playbook;text+=" step ";text+=std::to_string(it->step+1);break;
        case TimelineKind::response_action:text+=": ";text+=it->action;text+=" → ";text+=response_outcome_title(it->outcome);break;
        }
        line(text);
    }
    heading("Coverage");
    std::size_t activity=0;
    for(const auto& entry:in.timeline)if(entry.kind==TimelineKind::case_fields_updated)++activity;
    std::size_t progress=0;
    for(const auto& playbook:in.playbooks)progress+=playbook.progress.size();
    const auto retained=[&](std::string_view name,std::size_t count,std::size_t limit){
        std::string text="- ";
        text+=name;
        text+=": ";
        text+=std::to_string(count);
        text+=" retained (limit ";
        text+=std::to_string(limit);
        text+=")";
        line(text);
    };
    retained("Lifecycle transitions",in.transitions.size(),incident_event_limit);
    retained("Evidence associations",in.evidence.size(),incident_evidence_limit);
    retained("Analyst notes",in.notes.size(),incident_note_limit);
    retained("Case-field activity",activity,incident_activity_limit);
    retained("Playbooks",in.playbooks.size(),incident_playbook_limit);
    retained("Playbook step progress",progress,incident_playbook_limit*playbook_step_limit);
    retained("Response log",in.responses.size(),incident_response_limit);
    retained("Unified timeline",in.timeline.size(),incident_event_limit+incident_evidence_limit+incident_note_limit+incident_activity_limit+incident_playbook_limit+incident_playbook_limit*playbook_step_limit+incident_response_limit);
    return out;
}
}
