// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <string>
#include <string_view>
namespace ks {
// Built-in response playbook registry: curated, code-reviewed procedures covering the
// incident lifecycle. Definitions are compiled in and versioned like the rule registry;
// analyst authoring is a planned later increment. Playbook steps are documentation only:
// starting a playbook or checking a step records analyst progress and never initiates
// any action. Containment, remediation and recovery changes are recorded as analyst
// notes; executing them requires the separate approval-gated response workflow.
enum class PlaybookPhase : int { investigation=0, containment_planning, remediation, recovery, lessons_learned, count };
inline constexpr std::size_t playbook_step_limit=64, playbook_key_limit=64, playbook_step_text_limit=256;
inline constexpr unsigned playbook_registry_version=1;
struct PlaybookStep { PlaybookPhase phase; const char* text; };
struct PlaybookDefinition {
    const char* key;
    const char* title;
    const char* summary;
    const PlaybookStep* steps;
    std::size_t step_count;
};
inline const char* playbook_phase_title(PlaybookPhase phase) {
    switch(phase) {
    case PlaybookPhase::investigation:return "Investigation";
    case PlaybookPhase::containment_planning:return "Containment planning";
    case PlaybookPhase::remediation:return "Remediation";
    case PlaybookPhase::recovery:return "Recovery";
    case PlaybookPhase::lessons_learned:return "Lessons learned";
    case PlaybookPhase::count:break;
    }
    return "Unknown";
}
inline bool valid_playbook_key(std::string_view key) {
    if(key.empty()||key.size()>playbook_key_limit) return false;
    for(const char ch:key) if(!((ch>='a'&&ch<='z')||(ch>='0'&&ch<='9')||ch=='-')) return false;
    return true;
}
inline constexpr PlaybookStep port_scan_triage_steps[]={
    {PlaybookPhase::investigation,"Confirm the alert source and destination against retained asset history and identity claims; ambiguous claims stay ambiguous."},
    {PlaybookPhase::investigation,"Review temporal correlation groups and cross-asset associations covering the same window."},
    {PlaybookPhase::investigation,"Check retained endpoint log records for the source address."},
    {PlaybookPhase::containment_planning,"Identify which configured monitor prefixes cover the source address."},
    {PlaybookPhase::containment_planning,"Associate the capture segments holding the original packet records as incident evidence."},
    {PlaybookPhase::remediation,"Document planned firewall or segmentation changes as analyst notes; this application never executes them."},
    {PlaybookPhase::recovery,"Confirm expected traffic resumes in later capture windows and findings analysis."},
    {PlaybookPhase::lessons_learned,"Add a closing note describing detection gaps and tuning ideas."}
};
inline constexpr PlaybookStep legacy_service_exposure_steps[]={
    {PlaybookPhase::investigation,"Verify the destination port and service against the retained software inventory."},
    {PlaybookPhase::investigation,"Review the alert evidence ordinals against the originating capture session."},
    {PlaybookPhase::containment_planning,"Record the affected scope prefix and associate the relevant capture segments."},
    {PlaybookPhase::remediation,"Document planned service removal or isolation as analyst notes; no changes are executed here."},
    {PlaybookPhase::recovery,"Confirm the legacy port no longer appears in later findings analysis."},
    {PlaybookPhase::lessons_learned,"Add a closing note with inventory or monitoring gaps observed."}
};
inline constexpr PlaybookStep auth_failure_review_steps[]={
    {PlaybookPhase::investigation,"Review retained endpoint records with kind authentication and outcome failure."},
    {PlaybookPhase::investigation,"Correlate sender claims with asset identity labels; conflicting claims remain ambiguous."},
    {PlaybookPhase::investigation,"Check hunt-session annotations and saved searches for related records."},
    {PlaybookPhase::containment_planning,"Identify affected accounts or hosts from retained claims only; unverified identity is never assumed."},
    {PlaybookPhase::remediation,"Document planned credential or access changes as analyst notes; nothing is executed."},
    {PlaybookPhase::recovery,"Confirm failure records stop appearing in later retained imports."},
    {PlaybookPhase::lessons_learned,"Add a closing note describing log coverage gaps."}
};
inline constexpr std::array<PlaybookDefinition,3> playbook_registry{{
    {"port-scan-triage","Port scan triage","Structured review for many-destination-port alerts.",port_scan_triage_steps,sizeof(port_scan_triage_steps)/sizeof(port_scan_triage_steps[0])},
    {"legacy-service-exposure","Legacy service-port exposure","Structured review for legacy service-port traffic alerts.",legacy_service_exposure_steps,sizeof(legacy_service_exposure_steps)/sizeof(legacy_service_exposure_steps[0])},
    {"auth-failure-review","Authentication failure review","Structured review for retained authentication-failure records.",auth_failure_review_steps,sizeof(auth_failure_review_steps)/sizeof(auth_failure_review_steps[0])}
}};
inline const PlaybookDefinition* find_playbook(std::string_view key) {
    for(const auto& definition:playbook_registry) if(key==definition.key) return &definition;
    return nullptr;
}
}
