// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "sigma_model.hpp"
#include <cstdlib>
#include <iostream>
#include <string>
using namespace ks;
static void check(bool ok,int line){if(!ok){std::cerr<<"sigma regression failed at line "<<line<<"\n";std::exit(1);}}
#define check(value) check((value),__LINE__)
static std::string rule_text(const std::string& extra_detection="",const std::string& extra_top=""){
    std::string out="title: Test rule\n";
    out+="logsource:\n  product: windows\n  service: security\n";
    out+="detection:\n  selection:\n    kind: authentication\n    outcome: failure\n  condition: selection\n";
    out+=extra_detection;
    out+=extra_top;
    return out;
}
int main(){
    // SHA-256 known-answer vectors (FIPS 180-4 / NIST).
    check(sigma::sha256_hex("")=="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check(sigma::sha256_hex("abc")=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check(sigma::sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")=="248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    // Text validation.
    check(sigma::valid_text("plain",64)&&!sigma::valid_text("",64)&&!sigma::valid_text("a\nb",64)&&sigma::valid_text("",64,true));
    // Minimal valid rule converts deterministically.
    const auto minimal=rule_text();
    const auto first=sigma::convert(minimal,"rule.yml");
    check(first.rule.has_value()&&first.error.empty());
    const auto& rule=*first.rule;
    check(rule.title=="Test rule");
    check(rule.key.rfind("sigma.imported.",0)==0&&rule.key.size()==12+15);
    check(rule.digest==sigma::sha256_hex(minimal));
    check(rule.key==sigma::cat("sigma.imported.",std::string_view(rule.digest).substr(0,12)));
    check(rule.revision==1u&&rule.level=="Review"&&rule.attack.empty());
    check(rule.kind==logs::Kind::authentication&&rule.outcome==logs::Outcome::failure);
    check(!rule.sender&&!rule.application);
    check(rule.license.empty()&&rule.source=="rule.yml");
    check(rule.logsource=="product=windows, service=security");
    check(rule.evidence.find("kind=authentication")!=std::string::npos&&rule.evidence.find("outcome=failure")!=std::string::npos);
    check(rule.evidence.find("sha256:")!=std::string::npos);
    // Conversion is deterministic.
    const auto second=sigma::convert(minimal,"rule.yml");
    check(second.rule.has_value()&&second.rule->key==rule.key&&second.rule->digest==rule.digest);
    // Full rule: quoted values, sender/application, tags, level, license, comments.
    std::string full="title: \"Quoted title\"\n";
    full+="# a comment line\n";
    full+="id: 3fa4a5f4-1dd7-4f4d-b1f4-0123456789ab\n";
    full+="license: MIT-0\n";
    full+="level: low\n";
    full+="tags:\n  - attack.t1046\n";
    full+="logsource:\n  category: account_management\n  product: windows\n";
    full+="detection:\n  selection:\n    kind: Privilege\n    outcome: SUCCESS\n    sender: \"host-1.example\"\n    application: svc_app # trailing comment\n  condition: selection\n";
    full+="reference:\n  - https://example.invalid/ref\n";
    full+="description: single line description\n";
    const auto full_result=sigma::convert(full,"full.yml");
    check(full_result.rule.has_value()&&full_result.error.empty());
    const auto& full_rule=*full_result.rule;
    check(full_rule.title=="Quoted title");
    check(full_rule.level=="Information");
    check(full_rule.attack=="T1046");
    check(full_rule.license=="MIT-0");
    check(full_rule.kind==logs::Kind::privilege&&full_rule.outcome==logs::Outcome::success);
    check(full_rule.sender&&*full_rule.sender=="host-1.example");
    check(full_rule.application&&*full_rule.application=="svc_app");
    check(full_rule.logsource=="category=account_management, product=windows");
    // Matching: endpoint records only, exact conjunctive semantics.
    logs::Record record{};
    record.format=logs::Format::endpoint;record.kind=logs::Kind::privilege;record.outcome=logs::Outcome::success;
    record.sender="host-1.example";record.application="svc_app";record.reported="2026-01-01T00:00:00Z";record.event_ms=1767225600000;record.line=1;
    check(sigma::matches(full_rule,record));
    auto wrong=record;wrong.kind=logs::Kind::authentication;
    check(!sigma::matches(full_rule,wrong));
    wrong=record;wrong.sender="other-host";
    check(!sigma::matches(full_rule,wrong));
    wrong=record;wrong.format=logs::Format::syslog5424;
    check(!sigma::matches(full_rule,wrong));
    // A rule with only some matchers ignores the others.
    const auto partial=sigma::convert(rule_text("", "level: high\n"),"partial.yml");
    check(partial.rule.has_value());
    check(sigma::matches(*partial.rule,record)==false); // kind/authentication vs privilege record
    auto auth_record=record;auth_record.kind=logs::Kind::authentication;auth_record.outcome=logs::Outcome::failure;
    check(sigma::matches(*partial.rule,auth_record));
    // Rejections: every unsupported construct is refused with an explicit reason.
    const auto rejects=[&](const std::string& text,const char* label){
        const auto result=sigma::convert(text,"bad.yml");
        check(!result.rule.has_value()&&!result.error.empty());
        std::cerr<<"rejected ["<<label<<"]: "<<result.error<<"\n";
    };
    rejects("","empty file");
    rejects("title: x\n","missing logsource/detection");
    rejects("logsource:\n  product: windows\ndetection:\n  selection:\n    kind: authentication\n  condition: selection\n","missing title");
    rejects(rule_text("", "unknown_key: value\n"),"unknown top-level key");
    rejects(rule_text("", "title: duplicate\n"),"duplicate key");
    rejects("title: x\nlogsource:\n  product: windows\n  unknown: y\ndetection:\n  selection:\n    kind: authentication\n  condition: selection\n","unknown logsource key");
    rejects("title: x\nlogsource: windows\ndetection:\n  selection:\n    kind: authentication\n  condition: selection\n","logsource not a mapping");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    kind: authentication\n","missing condition");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    kind: authentication\n  condition: selection and other\n","condition with operator");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    kind: authentication\n  other:\n    kind: privilege\n  condition: selection\n","two selections");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    kind: authentication\n  condition: other\n","condition names wrong selection");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Image: cmd.exe\n  condition: selection\n","unsupported field");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    sender|contains: host\n  condition: selection\n","value modifier");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    sender: host*\n  condition: selection\n","wildcard");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    kind: bogus\n  condition: selection\n","bad kind value");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    outcome: maybe\n  condition: selection\n","bad outcome value");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    sender: \"-\"\n  condition: selection\n","nil sender");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    sender: \"bad label!\"\n  condition: selection\n","bad label");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    sender: 'quoted'\n  condition: selection\n","single quotes");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    sender:\n      - a\n      - b\n  condition: selection\n","list value");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n  condition: selection\n","empty selection");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    kind: authentication\n  condition: selection\nlevel: extreme\n","bad level");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    kind: authentication\n  condition: selection\ntags:\n  - attack.t1046\n  - attack.t1059\n","two tags");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    kind: authentication\n  condition: selection\ntags:\n  - cve.2026-0001\n","bad tag");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    kind: authentication\n  condition: selection\ndescription: |\n  multi\n  line\n","block scalar");
    rejects("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    kind: authentication\n  condition: selection\nfields: [a, b]\n","flow collection");
    rejects(std::string("title: x\n\tlogsource:\n  product: windows\n"),"tab indentation");
    rejects(std::string("title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    kind: authentication\n  condition: selection\n")+std::string(1,'\0'),"NUL byte");
    rejects(std::string(70*1024,'a'),"oversized file");
    // CRLF line endings are accepted (carriage returns stripped).
    const auto crlf=sigma::convert("title: x\r\nlogsource:\r\n  product: windows\r\ndetection:\r\n  selection:\r\n    kind: authentication\r\n  condition: selection\r\n","crlf.yml");
    check(crlf.rule.has_value()&&crlf.rule->title=="x");
    std::cout<<"PASS: sigma subset importer validation, conversion, licensing metadata and endpoint matching\n";
}
