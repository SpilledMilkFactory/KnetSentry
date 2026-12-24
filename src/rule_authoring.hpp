// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "sigma_model.hpp"
#include <optional>
#include <string>
#include <vector>

namespace ks::authoring {
// Bounded analyst-authored detection rules over the same endpoint-log
// exact-match subset as the Sigma subset importer (subset v1): optional
// kind/outcome/sender/application conjunctive matchers evaluated only over
// retained endpoint-format records. Authored rules are session-local
// (GUI-owned, never persisted), content-addressed for deterministic
// identity, and participate in the existing imported-evidence review
// alongside Sigma-imported rules. This is a bounded authoring subset, not a
// general detection-rule compiler.
//
// String building uses member appends only: GCC 12 -O3 emits a -Wrestrict
// false positive on free operator+ string concatenation chains.

struct Draft {
    std::string title;
    std::optional<logs::Kind> kind;
    std::optional<logs::Outcome> outcome;
    std::string sender, application; // empty means "any"
    std::string level;               // "Review" or "Information"
    std::string attack;              // empty, or 'T' plus four digits
};

// Returns an empty string when the draft is valid, else an explicit reason.
inline std::string validate(const Draft& draft){
    if(!sigma::valid_text(draft.title,sigma::max_title))return "title must be single-line UTF-8, 1-200 characters, no control characters";
    if(!draft.kind&&!draft.outcome&&draft.sender.empty()&&draft.application.empty())
        return "at least one matcher (kind, outcome, sender or application) is required";
    if(!draft.sender.empty()&&(draft.sender=="-"||!logs::label_ok(draft.sender)))
        return "sender must be a valid label (1-64 characters: a-z A-Z 0-9 . _ - :), not '-'";
    if(!draft.application.empty()&&(draft.application=="-"||!logs::label_ok(draft.application)))
        return "application must be a valid label (1-64 characters: a-z A-Z 0-9 . _ - :), not '-'";
    if(draft.level!="Review"&&draft.level!="Information")return "level must be Review or Information";
    if(!draft.attack.empty()){
        if(draft.attack.size()!=5u||draft.attack.front()!='T')return "ATT&CK must be T followed by four digits (for example T1110), or empty";
        for(std::size_t i=1;i<5u;++i)if(draft.attack[i]<'0'||draft.attack[i]>'9')
            return "ATT&CK must be T followed by four digits (for example T1110), or empty";
    }
    return "";
}

// Fixed-order canonical serialization; identical drafts always produce
// identical bytes, so the content-addressed key is deterministic.
inline std::string canonical(const Draft& draft){
    std::string out="title=";
    out+=draft.title;
    out+="\nkind=";
    out+=(draft.kind?sigma::kind_name(*draft.kind):"any");
    out+="\noutcome=";
    out+=(draft.outcome?sigma::outcome_name(*draft.outcome):"any");
    out+="\nsender=";
    out+=(draft.sender.empty()?"any":draft.sender);
    out+="\napplication=";
    out+=(draft.application.empty()?"any":draft.application);
    out+="\nlevel=";
    out+=draft.level;
    out+="\nattack=";
    out+=(draft.attack.empty()?"none":draft.attack);
    return out;
}

// Builds a registry-compatible rule from a valid draft; nullopt when invalid.
inline std::optional<sigma::Rule> build(const Draft& draft){
    if(!validate(draft).empty())return {};
    sigma::Rule rule;
    rule.title=draft.title;
    rule.kind=draft.kind;
    rule.outcome=draft.outcome;
    if(!draft.sender.empty())rule.sender=draft.sender;
    if(!draft.application.empty())rule.application=draft.application;
    rule.level=draft.level;
    rule.attack=draft.attack;
    rule.license="Original analyst-authored rule";
    rule.source="analyst-authored (GUI editor)";
    rule.digest=sigma::sha256_hex(canonical(draft));
    rule.key=sigma::cat("custom.authored.",std::string_view(rule.digest).substr(0,12));
    std::string match_text;
    const auto add=[&](const char* field,const std::string& value){
        if(!match_text.empty())match_text+="; ";
        match_text+=field;match_text+="=";match_text+=value;
    };
    if(draft.kind)add("kind",sigma::kind_name(*draft.kind));
    if(draft.outcome)add("outcome",sigma::outcome_name(*draft.outcome));
    if(!draft.sender.empty())add("sender",draft.sender);
    if(!draft.application.empty())add("application",draft.application);
    std::string evidence="Retained endpoint TSV claim (imported-evidence boundary); exact conjunctive matches: ";
    evidence+=match_text;
    evidence+=". Analyst-authored in the rule editor (session-local, never persisted); subset v1 exact-match semantics. Revision 1; content digest sha256:";
    evidence+=rule.digest;
    evidence+=".";
    if(evidence.size()>sigma::max_evidence)return {};
    rule.evidence=std::move(evidence);
    return rule;
}

// Synthetic valid endpoint records covering the kind/outcome matrix, used for
// sample-event evaluation inside the editor. Every fixture passes logs::valid.
inline std::vector<logs::Record> fixtures(){
    const auto make=[](logs::Kind kind,logs::Outcome outcome,const char* sender,const char* application,
                       const char* reported,std::int64_t event_ms,std::size_t line){
        logs::Record record{};
        record.format=logs::Format::endpoint;
        record.kind=kind;
        record.outcome=outcome;
        record.priority=-1;
        record.reported=reported;
        record.sender=sender;
        record.application=application;
        record.event_ms=event_ms;
        record.line=line;
        return record;
    };
    return {
        make(logs::Kind::authentication,logs::Outcome::failure,"host-a.example","sshd","2026-01-01T00:00:00Z",1767225600000,1),
        make(logs::Kind::authentication,logs::Outcome::success,"host-b.example","sshd","2026-01-01T00:05:00Z",1767225900000,2),
        make(logs::Kind::privilege,logs::Outcome::success,"host-a.example","sudo","2026-01-01T00:10:00Z",1767226200000,3),
        make(logs::Kind::privilege,logs::Outcome::failure,"host-c.example","su","2026-01-01T00:15:00Z",1767226500000,4),
        make(logs::Kind::integrity,logs::Outcome::changed,"host-a.example","aide","2026-01-01T00:20:00Z",1767226800000,5),
        make(logs::Kind::integrity,logs::Outcome::unchanged,"host-d.example","aide","2026-01-01T00:25:00Z",1767227100000,6)
    };
}

struct TestResult {
    std::size_t examined{}, matched{};
    std::vector<std::size_t> matched_indices;
};
// Exact conjunctive evaluation over the given records (endpoint-format only,
// per sigma::matches). Used for fixture and retained-record test feedback.
inline TestResult evaluate(const sigma::Rule& rule,const std::vector<logs::Record>& records){
    TestResult result;
    result.examined=records.size();
    for(std::size_t i=0;i<records.size();++i)
        if(sigma::matches(rule,records[i])){++result.matched;result.matched_indices.push_back(i);}
    return result;
}
}
