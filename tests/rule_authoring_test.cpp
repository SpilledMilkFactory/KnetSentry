// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "rule_authoring.hpp"
#include <cstdlib>
#include <iostream>
#include <string>
using namespace ks;
static void check(bool ok,int line){if(!ok){std::cerr<<"rule authoring regression failed at line "<<line<<"\n";std::exit(1);}}
#define check(value) check((value),__LINE__)
static authoring::Draft valid_draft(){
    authoring::Draft draft;
    draft.title="Authored authentication failure watch";
    draft.kind=logs::Kind::authentication;
    draft.outcome=logs::Outcome::failure;
    draft.level="Review";
    return draft;
}
int main(){
    // Validation: title required, single-line, bounded.
    authoring::Draft draft;
    check(!authoring::validate(draft).empty());
    draft.title="Titled but no matchers";
    check(!authoring::validate(draft).empty()); // at least one matcher required
    check(authoring::validate(draft).find("at least one matcher")!=std::string::npos);
    draft.kind=logs::Kind::authentication;
    draft.level="Review";
    check(authoring::validate(draft).empty());
    // Overlong and control-character titles refused.
    auto bad=valid_draft();
    bad.title=std::string(201,'x');
    check(!authoring::validate(bad).empty());
    bad=valid_draft();
    bad.title="line\nbreak";
    check(!authoring::validate(bad).empty());
    bad=valid_draft();
    bad.title="";
    check(!authoring::validate(bad).empty());
    // Sender/application labels: '-' and invalid characters refused.
    bad=valid_draft();
    bad.sender="-";
    check(!authoring::validate(bad).empty());
    bad=valid_draft();
    bad.sender="host name";
    check(!authoring::validate(bad).empty());
    bad=valid_draft();
    bad.sender=std::string(65,'a');
    check(!authoring::validate(bad).empty());
    bad=valid_draft();
    bad.application="-";
    check(!authoring::validate(bad).empty());
    bad=valid_draft();
    bad.application="app/name";
    check(!authoring::validate(bad).empty());
    auto good=valid_draft();
    good.sender="host-a.example";
    good.application="svc_app-1:x";
    check(authoring::validate(good).empty());
    // Level restricted to the two registry levels.
    bad=valid_draft();
    bad.level="High";
    check(!authoring::validate(bad).empty());
    bad=valid_draft();
    bad.level="";
    check(!authoring::validate(bad).empty());
    good=valid_draft();
    good.level="Information";
    check(authoring::validate(good).empty());
    // ATT&CK: empty or T plus exactly four digits.
    bad=valid_draft();
    bad.attack="T111";
    check(!authoring::validate(bad).empty());
    bad.attack="1110";
    check(!authoring::validate(bad).empty());
    bad.attack="T11a0";
    check(!authoring::validate(bad).empty());
    bad.attack="T11100";
    check(!authoring::validate(bad).empty());
    good=valid_draft();
    good.attack="T1110";
    good.level="Information";
    good.sender="host-a.example";
    good.application="svc_app-1:x";
    check(authoring::validate(good).empty());
    // build() refuses invalid drafts.
    check(!authoring::build(bad).has_value());
    authoring::Draft empty_draft;
    check(!authoring::build(empty_draft).has_value());
    // build() produces a registry-compatible rule with expected fields.
    const auto built=authoring::build(good);
    check(built.has_value());
    const auto& rule=*built;
    check(rule.key.rfind("custom.authored.",0)==0&&rule.key.size()==16u+12u);
    check(rule.digest==sigma::sha256_hex(authoring::canonical(good)));
    check(rule.key==sigma::cat("custom.authored.",std::string_view(rule.digest).substr(0,12)));
    check(rule.title==good.title);
    check(rule.revision==1u);
    check(rule.level=="Information");
    check(rule.attack=="T1110");
    check(rule.license=="Original analyst-authored rule");
    check(rule.source=="analyst-authored (GUI editor)");
    check(rule.kind==logs::Kind::authentication&&rule.outcome==logs::Outcome::failure);
    check(rule.sender&&*rule.sender=="host-a.example");
    check(rule.application&&*rule.application=="svc_app-1:x");
    check(rule.logsource.empty());
    check(rule.evidence.find("kind=authentication")!=std::string::npos);
    check(rule.evidence.find("outcome=failure")!=std::string::npos);
    check(rule.evidence.find("sender=host-a.example")!=std::string::npos);
    check(rule.evidence.find("sha256:")!=std::string::npos);
    check(rule.evidence.size()<=sigma::max_evidence);
    // Deterministic identity: identical drafts produce identical keys;
    // any field change produces a different key.
    const auto again=authoring::build(good);
    check(again.has_value()&&again->key==rule.key&&again->digest==rule.digest);
    auto changed=good;
    changed.title+=" extended";
    const auto changed_title=authoring::build(changed);
    check(changed_title.has_value()&&changed_title->key!=rule.key);
    changed=good;
    changed.outcome=logs::Outcome::success;
    const auto changed_outcome=authoring::build(changed);
    check(changed_outcome.has_value()&&changed_outcome->key!=rule.key);
    changed=good;
    changed.sender="host-b.example";
    const auto changed_sender=authoring::build(changed);
    check(changed_sender.has_value()&&changed_sender->key!=rule.key);
    changed=good;
    changed.attack.clear();
    const auto changed_attack=authoring::build(changed);
    check(changed_attack.has_value()&&changed_attack->key!=rule.key);
    // Optional matchers omitted from the rule when unset.
    const auto minimal=authoring::build(valid_draft());
    check(minimal.has_value());
    check(!minimal->sender&&!minimal->application&&minimal->attack.empty());
    check(minimal->level=="Review");
    check(minimal->evidence.find("sender=")==std::string::npos);
    // Sender-only and application-only drafts are valid (single matcher).
    authoring::Draft single;
    single.title="Sender only";
    single.sender="host-a.example";
    single.level="Review";
    check(authoring::validate(single).empty());
    check(authoring::build(single).has_value());
    // Fixtures: six valid endpoint records covering the kind/outcome matrix.
    const auto fixtures=authoring::fixtures();
    check(fixtures.size()==6u);
    for(const auto& record:fixtures)check(logs::valid(record));
    check(fixtures[0].kind==logs::Kind::authentication&&fixtures[0].outcome==logs::Outcome::failure);
    check(fixtures[1].kind==logs::Kind::authentication&&fixtures[1].outcome==logs::Outcome::success);
    check(fixtures[2].kind==logs::Kind::privilege&&fixtures[2].outcome==logs::Outcome::success);
    check(fixtures[3].kind==logs::Kind::privilege&&fixtures[3].outcome==logs::Outcome::failure);
    check(fixtures[4].kind==logs::Kind::integrity&&fixtures[4].outcome==logs::Outcome::changed);
    check(fixtures[5].kind==logs::Kind::integrity&&fixtures[5].outcome==logs::Outcome::unchanged);
    // evaluate(): exact conjunctive semantics over the fixture set.
    const auto auth_failure=authoring::build(valid_draft());
    const auto result=authoring::evaluate(*auth_failure,fixtures);
    check(result.examined==6u&&result.matched==1u&&result.matched_indices.size()==1u&&result.matched_indices[0]==0u);
    // Sender-only rule matches every fixture from that sender (0, 2, 4).
    const auto sender_rule=authoring::build(single);
    const auto sender_result=authoring::evaluate(*sender_rule,fixtures);
    check(sender_result.examined==6u&&sender_result.matched==3u);
    check(sender_result.matched_indices[0]==0u&&sender_result.matched_indices[1]==2u&&sender_result.matched_indices[2]==4u);
    // Kind-only integrity rule matches fixtures 4 and 5.
    authoring::Draft integrity_draft;
    integrity_draft.title="Integrity watch";
    integrity_draft.kind=logs::Kind::integrity;
    integrity_draft.level="Review";
    const auto integrity_rule=authoring::build(integrity_draft);
    const auto integrity_result=authoring::evaluate(*integrity_rule,fixtures);
    check(integrity_result.matched==2u&&integrity_result.matched_indices[0]==4u&&integrity_result.matched_indices[1]==5u);
    // A kind that no valid endpoint record can carry matches nothing.
    authoring::Draft syslog_draft;
    syslog_draft.title="Syslog kind watch";
    syslog_draft.kind=logs::Kind::syslog;
    syslog_draft.level="Review";
    const auto syslog_rule=authoring::build(syslog_draft);
    check(syslog_rule.has_value());
    check(authoring::evaluate(*syslog_rule,fixtures).matched==0u);
    // Non-endpoint records never match, even when every matcher fits.
    auto syslog_record=fixtures[0];
    syslog_record.format=logs::Format::syslog5424;
    check(!sigma::matches(*auth_failure,syslog_record));
    check(authoring::evaluate(*auth_failure,{syslog_record}).matched==0u);
    // Empty record set evaluates cleanly.
    const auto none=authoring::evaluate(*auth_failure,{});
    check(none.examined==0u&&none.matched==0u&&none.matched_indices.empty());
    // Maximal-size valid draft still builds within the evidence bound.
    authoring::Draft maximal;
    maximal.title=std::string(200,'t');
    maximal.kind=logs::Kind::authentication;
    maximal.outcome=logs::Outcome::unchanged;
    maximal.sender=std::string(64,'s');
    maximal.application=std::string(64,'a');
    maximal.level="Information";
    maximal.attack="T1046";
    check(authoring::validate(maximal).empty());
    const auto maximal_rule=authoring::build(maximal);
    check(maximal_rule.has_value()&&maximal_rule->evidence.size()<=sigma::max_evidence);
    std::cout<<"rule authoring regressions passed\n";
    return 0;
}
