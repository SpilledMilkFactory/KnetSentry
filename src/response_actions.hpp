// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <string_view>
namespace ks {
// Response-action registry: explicitly authorized, narrowly scoped, local and
// evidence-preserving operations only. The framework is disabled by default
// (portable setting responseActions), every execution requires its own explicit
// operator approval, and every request outcome is recorded in the incident
// response log. No action performs automated containment, changes configuration,
// or takes any action against monitored endpoints. Actions target only capture
// segments already associated with the incident (M11.2 evidence associations).
enum class ResponseAction : int { protect_segment=1, verify_segment };
enum class ResponseOutcome : int { completed=1, failed, refused_disabled, refused_invalid, refused_cancelled, refused_unauthorized, deferred };
struct ResponseActionDefinition {
    ResponseAction id;
    const char* key;
    const char* title;
    const char* effect; // exact, honest description shown in the approval dialog
};
inline constexpr std::array<ResponseActionDefinition,2> response_action_registry{{
    {ResponseAction::protect_segment,"protect-segment","Protect evidence segment",
     "Pin this capture segment against automatic raw deletion within the existing protection budget. Reversible: protection can be released in the operational audit dialog. No file content changes."},
    {ResponseAction::verify_segment,"verify-segment","Verify evidence segment",
     "Queue an asynchronous SHA-256 recheck of this segment against its retained baseline. The result arrives through the existing evidence fingerprint journal entries. Read-only; no file content changes."}
}};
inline const ResponseActionDefinition* find_response_action(std::string_view key) {
    for(const auto& definition:response_action_registry) if(key==definition.key) return &definition;
    return nullptr;
}
inline bool valid_response_key(std::string_view key) {
    if(key.empty()||key.size()>64) return false;
    for(const char ch:key) if(!((ch>='a'&&ch<='z')||(ch>='0'&&ch<='9')||ch=='-')) return false;
    return true;
}
inline const char* response_outcome_title(ResponseOutcome outcome) {
    switch(outcome) {
    case ResponseOutcome::completed:return "Completed";
    case ResponseOutcome::failed:return "Failed";
    case ResponseOutcome::refused_disabled:return "Refused: framework disabled";
    case ResponseOutcome::refused_invalid:return "Refused: invalid request";
    case ResponseOutcome::refused_cancelled:return "Refused: operator cancelled";
    case ResponseOutcome::refused_unauthorized:return "Refused: target not associated with incident";
    case ResponseOutcome::deferred:return "Deferred to evidence pipeline";
    }
    return "Unknown";
}
}
