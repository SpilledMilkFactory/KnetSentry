// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "local_log.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ks::sigma {
// Documented, bounded Sigma subset importer (subset v1) for the imported
// endpoint-log evidence boundary. This is a subset importer, NOT a general
// Sigma compiler: every unsupported construct is rejected with an explicit
// reason, never silently reinterpreted.
//
// Supported subset (documented in the import UI):
// - Line-based YAML subset, UTF-8, <= max_rule_bytes, no tabs, no NUL or
//   control bytes other than newline/carriage return.
// - Top-level keys (each at most once): required title, logsource, detection;
//   optional scalars id/level/license/author/date/status/modified; optional
//   scalar-or-list reference/references/falsepositives/fields (shape-checked,
//   informational only); description as scalar only. Unknown keys rejected.
// - logsource: mapping with optional category/product/service scalars
//   (preserved as a claim; matching is bounded to endpoint-format records).
// - detection: exactly one named selection mapping plus condition, where
//   condition must be the bare selection name (operators/and/or/not/parens/
//   aggregations rejected). Selection: 1..max_selection_entries exact
//   field: value pairs over kind/outcome/sender/application only. Value
//   modifiers (| contains, | re, ...), wildcards, lists, nested maps, null,
//   single quotes, block scalars and flow collections are rejected.
// - kind values: syslog|authentication|privilege|integrity (case-insensitive).
// - outcome values: unknown|success|failure|changed|unchanged (case-insensitive).
// - sender/application values: exact labels passing logs::label_ok, not "-".
// - tags: optional list with at most one attack.tNNNN item (mapped to the
//   registry ATT&CK field); anything else rejected.
// - level: informational|low -> Information; medium|high|critical -> Review;
//   absent -> Review; anything else rejected.
// Conversion is deterministic: key = sigma.imported.<first 12 hex of the
// SHA-256 of the exact file bytes>, revision 1, evidence text documents the
// exact conjunctive matchers and the logsource claim. Licensing: the file
// license claim is preserved; the import UI requires a license claim and
// explicit analyst acknowledgment before import. Imported rules are
// session-local (GUI-owned, never persisted) and match only retained
// endpoint-format records inside the existing imported-evidence review.
//
// String building uses member appends only: GCC 12 -O3 emits a -Wrestrict
// false positive on free operator+ string concatenation chains.
inline constexpr std::size_t max_rule_bytes=64*1024, max_imported_rules=32, max_license=200,
    max_title=200, max_scalar=200, max_logsource_value=100, max_selection_entries=8, max_evidence=512;

// Single-line bounded UTF-8 text (no control characters), same strictness as
// the hunt model; used for titles, licenses and scalar claims.
inline bool valid_text(const std::string& text,std::size_t maximum,bool allow_empty=false){
    if(text.size()>maximum||(!allow_empty&&text.empty()))return false;
    for(std::size_t i=0;i<text.size();){
        const auto c=static_cast<unsigned char>(text[i++]);
        if(c<0x20||c==0x7f)return false;
        if(c<0x80)continue;
        unsigned n=0,cp=0,min=0;
        if(c>=0xc2&&c<=0xdf){n=1;cp=c&31u;min=0x80;}
        else if(c>=0xe0&&c<=0xef){n=2;cp=c&15u;min=0x800;}
        else if(c>=0xf0&&c<=0xf4){n=3;cp=c&7u;min=0x10000;}
        else return false;
        if(n>text.size()-i)return false;
        for(unsigned j=0;j<n;++j){const auto b=static_cast<unsigned char>(text[i++]);if((b&0xc0u)!=0x80u)return false;cp=(cp<<6)|(b&63u);}
        if(cp<min||cp>0x10ffffu||(cp>=0xd800u&&cp<=0xdfffu))return false;
    }
    return true;
}
// Multi-line bounded UTF-8 text: newlines allowed, every other control character
// rejected (carriage returns included; callers normalize line endings first).
inline bool valid_multiline_text(const std::string& text,std::size_t maximum,bool allow_empty=false){
    if(text.size()>maximum||(!allow_empty&&text.empty()))return false;
    for(std::size_t i=0;i<text.size();){
        const auto c=static_cast<unsigned char>(text[i++]);
        if(c==0x0a)continue;
        if(c<0x20||c==0x7f)return false;
        if(c<0x80)continue;
        unsigned n=0,cp=0,min=0;
        if(c>=0xc2&&c<=0xdf){n=1;cp=c&31u;min=0x80;}
        else if(c>=0xe0&&c<=0xef){n=2;cp=c&15u;min=0x800;}
        else if(c>=0xf0&&c<=0xf4){n=3;cp=c&7u;min=0x10000;}
        else return false;
        if(n>text.size()-i)return false;
        for(unsigned j=0;j<n;++j){const auto b=static_cast<unsigned char>(text[i++]);if((b&0xc0u)!=0x80u)return false;cp=(cp<<6)|(b&63u);}
        if(cp<min||cp>0x10ffffu||(cp>=0xd800u&&cp<=0xdfffu))return false;
    }
    return true;
}
// UTF-8 validity for whole files (newlines allowed).
inline bool valid_utf8(std::string_view text){
    for(std::size_t i=0;i<text.size();){
        const auto c=static_cast<unsigned char>(text[i++]);
        if(c<0x80)continue;
        unsigned n=0,cp=0,min=0;
        if(c>=0xc2&&c<=0xdf){n=1;cp=c&31u;min=0x80;}
        else if(c>=0xe0&&c<=0xef){n=2;cp=c&15u;min=0x800;}
        else if(c>=0xf0&&c<=0xf4){n=3;cp=c&7u;min=0x10000;}
        else return false;
        if(n>text.size()-i)return false;
        for(unsigned j=0;j<n;++j){const auto b=static_cast<unsigned char>(text[i++]);if((b&0xc0u)!=0x80u)return false;cp=(cp<<6)|(b&63u);}
        if(cp<min||cp>0x10ffffu||(cp>=0xd800u&&cp<=0xdfffu))return false;
    }
    return true;
}
// Append-only string concatenation (avoids free operator+ entirely).
template<class... Parts>
inline std::string cat(const Parts&... parts){
    std::string out;
    ((out+=std::string_view(parts)),...);
    return out;
}
// Compact SHA-256 (FIPS 180-4) for content-addressed rule keys and digests.
inline std::uint32_t rotr(std::uint32_t x,unsigned n){return (x>>n)|(x<<(32-n));}
inline std::string sha256_hex(std::string_view data){
    static constexpr std::array<std::uint32_t,64> K{
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u};
    std::uint32_t h[8]={0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
    std::vector<std::uint8_t> msg(data.begin(),data.end());
    const auto bitlen=static_cast<std::uint64_t>(msg.size())*8u;
    msg.push_back(0x80u);
    while(msg.size()%64!=56)msg.push_back(0u);
    for(int i=7;i>=0;--i)msg.push_back(static_cast<std::uint8_t>(bitlen>>(i*8)));
    for(std::size_t chunk=0;chunk<msg.size();chunk+=64){
        std::uint32_t w[64];
        for(std::size_t i=0;i<16;++i)
            w[i]=(static_cast<std::uint32_t>(msg[chunk+4*i])<<24)|(static_cast<std::uint32_t>(msg[chunk+4*i+1])<<16)|
                 (static_cast<std::uint32_t>(msg[chunk+4*i+2])<<8)|static_cast<std::uint32_t>(msg[chunk+4*i+3]);
        for(std::size_t i=16;i<64;++i){
            const auto s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
            const auto s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
            w[i]=w[i-16]+s0+w[i-7]+s1;
        }
        std::uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(std::size_t i=0;i<64;++i){
            const auto S1=rotr(e,6)^rotr(e,11)^rotr(e,25);
            const auto ch=(e&f)^((~e)&g);
            const auto t1=hh+S1+ch+K[i]+w[i];
            const auto S0=rotr(a,2)^rotr(a,13)^rotr(a,22);
            const auto maj=(a&b)^(a&c)^(b&c);
            const auto t2=S0+maj;
            hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    static constexpr char hex[]="0123456789abcdef";
    std::string out;
    for(const auto word:h)for(int shift=28;shift>=0;shift-=4)out+=hex[(word>>shift)&0xfu];
    return out;
}
inline std::string trim(std::string_view text){
    std::size_t begin=0,end=text.size();
    while(begin<end&&text[begin]==' ')++begin;
    while(end>begin&&text[end-1]==' ')--end;
    return std::string(text.substr(begin,end-begin));
}
inline std::optional<logs::Kind> kind_from(std::string value){
    for(auto& c:value)if(c>='A'&&c<='Z')c=static_cast<char>(c-'A'+'a');
    if(value=="syslog")return logs::Kind::syslog;
    if(value=="authentication")return logs::Kind::authentication;
    if(value=="privilege")return logs::Kind::privilege;
    if(value=="integrity")return logs::Kind::integrity;
    return {};
}
inline std::optional<logs::Outcome> outcome_from(std::string value){
    for(auto& c:value)if(c>='A'&&c<='Z')c=static_cast<char>(c-'A'+'a');
    if(value=="unknown")return logs::Outcome::unknown;
    if(value=="success")return logs::Outcome::success;
    if(value=="failure")return logs::Outcome::failure;
    if(value=="changed")return logs::Outcome::changed;
    if(value=="unchanged")return logs::Outcome::unchanged;
    return {};
}
inline const char* kind_name(logs::Kind kind){
    switch(kind){case logs::Kind::syslog:return "syslog";case logs::Kind::authentication:return "authentication";
        case logs::Kind::privilege:return "privilege";case logs::Kind::integrity:return "integrity";}
    return "unknown";
}
inline const char* outcome_name(logs::Outcome outcome){
    switch(outcome){case logs::Outcome::unknown:return "unknown";case logs::Outcome::success:return "success";
        case logs::Outcome::failure:return "failure";case logs::Outcome::changed:return "changed";
        case logs::Outcome::unchanged:return "unchanged";}
    return "unknown";
}
struct Rule {
    std::string key, title, evidence, attack, level, license, source, logsource, digest;
    unsigned revision{1};
    std::optional<logs::Kind> kind;
    std::optional<logs::Outcome> outcome;
    std::optional<std::string> sender, application;
};
struct ConvertResult { std::optional<Rule> rule; std::string error; };
// Exact conjunctive matching over retained endpoint-format records only.
inline bool matches(const Rule& rule,const logs::Record& record){
    if(record.format!=logs::Format::endpoint)return false;
    if(rule.kind&&*rule.kind!=record.kind)return false;
    if(rule.outcome&&*rule.outcome!=record.outcome)return false;
    if(rule.sender&&*rule.sender!=record.sender)return false;
    if(rule.application&&*rule.application!=record.application)return false;
    return true;
}
namespace detail {
struct Line { std::size_t indent; std::string text; };
struct Entry {
    std::string key, value;
    bool has_value{}, is_list{};
    std::vector<Entry> children;
    std::vector<std::string> items;
};
inline std::string strip_comment(const std::string& text){
    bool quoted=false;
    for(std::size_t i=0;i<text.size();++i){
        const char c=text[i];
        if(c=='"')quoted=!quoted;
        else if(c=='#'&&!quoted&&(i==0||text[i-1]==' '))return text.substr(0,i);
    }
    return text;
}
inline std::optional<std::string> scalar(const std::string& raw,std::string& error){
    if(raw.empty()){error="empty scalar value";return {};}
    if(raw.front()=='"'){
        if(raw.size()<2||raw.back()!='"'){error="unterminated double-quoted scalar";return {};}
        const auto inner=raw.substr(1,raw.size()-2);
        if(inner.find('"')!=std::string::npos||inner.find('\\')!=std::string::npos){error="escapes and inner quotes unsupported in scalars";return {};}
        return inner;
    }
    if(raw.front()=='\''){error="single-quoted scalars unsupported";return {};}
    if(raw.front()=='|'||raw.front()=='>'){error="block scalars unsupported";return {};}
    if(raw.front()=='['||raw.front()=='{'){error="flow collections unsupported";return {};}
    if(raw=="null"||raw=="~"){error="null values unsupported";return {};}
    if(raw.find(": ")!=std::string::npos){error="nested mapping in scalar position";return {};}
    return raw;
}
inline bool parse_entries(const std::vector<Line>& lines,std::size_t& pos,std::size_t indent,std::vector<Entry>& out,std::string& error){
    while(pos<lines.size()){
        const auto& line=lines[pos];
        if(line.indent<indent)break;
        if(line.indent>indent){error="unexpected indentation";return false;}
        if(line.text.rfind("- ",0)==0){error="unexpected list item";return false;}
        const auto colon=line.text.find(':');
        if(colon==std::string::npos){error="expected 'key: value' line";return false;}
        Entry entry;
        entry.key=trim(std::string_view(line.text).substr(0,colon));
        if(entry.key.empty()){error="empty mapping key";return false;}
        const auto rest=trim(std::string_view(line.text).substr(colon+1));
        ++pos;
        if(!rest.empty()){entry.value=rest;entry.has_value=true;out.push_back(std::move(entry));continue;}
        if(pos<lines.size()&&lines[pos].indent>indent){
            const auto child=lines[pos].indent;
            if(lines[pos].text.rfind("- ",0)==0){
                entry.is_list=true;
                while(pos<lines.size()&&lines[pos].indent==child&&lines[pos].text.rfind("- ",0)==0){
                    std::string item_error;
                    const auto item=scalar(trim(std::string_view(lines[pos].text).substr(2)),item_error);
                    if(!item){error=item_error;return false;}
                    entry.items.push_back(*item);
                    ++pos;
                }
            }else if(!parse_entries(lines,pos,child,entry.children,error))return false;
        }
        out.push_back(std::move(entry));
    }
    return true;
}
inline bool duplicate_keys(const std::vector<Entry>& entries,std::string& error){
    for(std::size_t i=0;i<entries.size();++i)for(std::size_t j=i+1;j<entries.size();++j)
        if(entries[i].key==entries[j].key){
            error=cat("duplicate key '",entries[i].key,"'");
            return true;
        }
    return false;
}
}
inline ConvertResult convert(std::string_view bytes,const std::string& source){
    using namespace detail;
    ConvertResult result;
    const auto reject=[&](const std::string& reason){result.error=reason;return result;};
    if(bytes.empty())return reject("empty rule file");
    if(bytes.size()>max_rule_bytes)return reject("rule file exceeds the 64 KiB bound");
    if(!valid_utf8(bytes))return reject("rule file is not valid UTF-8");
    for(const char c:bytes){
        if(c=='\t')return reject("tab characters unsupported (use spaces)");
        if(c=='\0')return reject("NUL byte in rule file");
        if(static_cast<unsigned char>(c)<0x20&&c!='\n'&&c!='\r')return reject("control byte in rule file");
    }
    // Preprocess lines: indentation, comment stripping, blank skipping.
    std::vector<Line> lines;
    std::size_t start=0;
    while(start<=bytes.size()){
        const auto end=bytes.find('\n',start);
        const auto stop=end==std::string_view::npos?bytes.size():end;
        auto raw=std::string(bytes.substr(start,stop-start));
        if(!raw.empty()&&raw.back()=='\r')raw.pop_back();
        std::size_t indent=0;
        while(indent<raw.size()&&raw[indent]==' ')++indent;
        auto text=trim(strip_comment(raw.substr(indent)));
        if(!text.empty())lines.push_back(Line{indent,std::move(text)});
        if(end==std::string_view::npos)break;
        start=end+1;
    }
    if(lines.empty())return reject("no content lines");
    if(lines.front().indent!=0)return reject("top-level keys must start at indentation 0");
    std::vector<Entry> top;
    std::size_t pos=0;
    std::string error;
    if(!parse_entries(lines,pos,0,top,error))return reject(error);
    if(pos!=lines.size())return reject("unparsed content remains");
    if(duplicate_keys(top,error))return reject(error);
    Rule rule;
    rule.source=source;
    rule.digest=sha256_hex(bytes);
    rule.key=cat("sigma.imported.",std::string_view(rule.digest).substr(0,12));
    bool have_title=false,have_logsource=false,have_detection=false;
    std::string level_value,license_value,logsource_claim;
    std::optional<logs::Kind> kind;
    std::optional<logs::Outcome> outcome;
    std::optional<std::string> sender,application;
    std::string match_text;
    for(const auto& entry:top){
        const auto& key=entry.key;
        if(key=="title"){
            if(!entry.has_value||entry.is_list||!entry.children.empty())return reject("title must be a scalar");
            std::string scalar_error;
            const auto value=scalar(entry.value,scalar_error);
            if(!value)return reject(cat("title: ",scalar_error));
            if(!valid_text(*value,max_title))return reject("title must be single-line UTF-8 up to 200 characters");
            rule.title=*value;have_title=true;
        }else if(key=="id"||key=="author"||key=="date"||key=="status"||key=="modified"){
            if(entry.has_value){std::string scalar_error;if(!scalar(entry.value,scalar_error))return reject(cat(key,": ",scalar_error));}
            else if(entry.is_list||!entry.children.empty())return reject(cat(key," must be a scalar"));
        }else if(key=="license"){
            if(!entry.has_value||entry.is_list||!entry.children.empty())return reject("license must be a scalar");
            std::string scalar_error;
            const auto value=scalar(entry.value,scalar_error);
            if(!value)return reject(cat("license: ",scalar_error));
            if(!valid_text(*value,max_license,true))return reject("license must be single-line UTF-8 up to 200 characters");
            license_value=*value;
        }else if(key=="level"){
            if(!entry.has_value||entry.is_list||!entry.children.empty())return reject("level must be a scalar");
            std::string scalar_error;
            const auto value=scalar(entry.value,scalar_error);
            if(!value)return reject(cat("level: ",scalar_error));
            level_value=*value;
        }else if(key=="reference"||key=="references"||key=="falsepositives"||key=="fields"){
            if(entry.has_value){std::string scalar_error;if(!scalar(entry.value,scalar_error))return reject(cat(key,": ",scalar_error));}
            else if(!entry.is_list&&!entry.children.empty())return reject(cat(key," must be a scalar or list"));
            for(const auto& item:entry.items){std::string item_error;if(!scalar(item,item_error))return reject(cat(key,": ",item_error));}
        }else if(key=="description"){
            if(!entry.has_value||entry.is_list||!entry.children.empty())return reject("description must be a single-line scalar (block scalars unsupported)");
            std::string scalar_error;
            if(!scalar(entry.value,scalar_error))return reject(cat("description: ",scalar_error));
        }else if(key=="logsource"){
            if(entry.has_value||entry.is_list||entry.children.empty())return reject("logsource must be a mapping with category/product/service");
            if(duplicate_keys(entry.children,error))return reject(error);
            std::string claim;
            for(const auto& child:entry.children){
                if(child.key!="category"&&child.key!="product"&&child.key!="service")return reject(cat("unsupported logsource key '",child.key,"'"));
                if(!child.has_value||child.is_list||!child.children.empty())return reject(cat("logsource ",child.key," must be a scalar"));
                std::string scalar_error;
                const auto value=scalar(child.value,scalar_error);
                if(!value)return reject(cat("logsource ",child.key,": ",scalar_error));
                if(!valid_text(*value,max_logsource_value))return reject(cat("logsource ",child.key," value must be single-line UTF-8 up to 100 characters"));
                if(!claim.empty())claim+=", ";
                claim+=child.key;
                claim+="=";
                claim+=*value;
            }
            logsource_claim=claim;have_logsource=true;
        }else if(key=="tags"){
            if(!entry.is_list||entry.items.empty())return reject("tags must be a non-empty list of attack.tNNNN items");
            if(entry.items.size()>1)return reject("at most one attack tag is supported");
            const auto& tag=entry.items.front();
            if(tag.size()!=12||tag.rfind("attack.t",0)!=0)return reject(cat("unsupported tag '",tag,"' (only attack.tNNNN)"));
            for(std::size_t i=8;i<12;++i)if(tag[i]<'0'||tag[i]>'9')return reject(cat("unsupported tag '",tag,"' (only attack.tNNNN)"));
            rule.attack="T";
            rule.attack+=std::string_view(tag).substr(8);
        }else if(key=="detection"){
            if(entry.has_value||entry.is_list||entry.children.empty())return reject("detection must be a mapping with one selection and condition");
            if(duplicate_keys(entry.children,error))return reject(error);
            const Entry* condition=nullptr;
            const Entry* selection=nullptr;
            for(const auto& child:entry.children){
                if(child.key=="condition"){
                    if(condition)return reject("duplicate condition");
                    condition=&child;
                }else{
                    if(selection)return reject("exactly one selection mapping is supported");
                    selection=&child;
                }
            }
            if(!condition||!selection)return reject("detection requires exactly one selection and one condition");
            if(!condition->has_value||condition->is_list||!condition->children.empty())return reject("condition must be a scalar naming the selection");
            std::string scalar_error;
            const auto condition_name=scalar(condition->value,scalar_error);
            if(!condition_name)return reject(cat("condition: ",scalar_error));
            if(*condition_name!=selection->key)return reject(cat("condition must be the bare selection name '",selection->key,"' (operators unsupported)"));
            if(selection->has_value||selection->is_list||selection->children.empty())return reject("selection must be a mapping of field: value pairs");
            if(duplicate_keys(selection->children,error))return reject(error);
            if(selection->children.empty()||selection->children.size()>max_selection_entries)return reject("selection must have 1-8 field entries");
            for(const auto& field:selection->children){
                if(!field.has_value||field.is_list||!field.children.empty())return reject(cat("selection field '",field.key,"' must have a scalar value"));
                if(field.key.find('|')!=std::string::npos)return reject(cat("value modifiers (|) unsupported in field '",field.key,"'"));
                std::string field_error;
                const auto value=scalar(field.value,field_error);
                if(!value)return reject(cat("selection field '",field.key,"': ",field_error));
                if(value->find('*')!=std::string::npos||value->find('?')!=std::string::npos)return reject(cat("wildcards unsupported in field '",field.key,"'"));
                if(!match_text.empty())match_text+="; ";
                if(field.key=="kind"){
                    const auto parsed=kind_from(*value);
                    if(!parsed)return reject(cat("unsupported kind value '",*value,"'"));
                    kind=*parsed;
                    match_text+="kind=";
                    match_text+=*value;
                }else if(field.key=="outcome"){
                    const auto parsed=outcome_from(*value);
                    if(!parsed)return reject(cat("unsupported outcome value '",*value,"'"));
                    outcome=*parsed;
                    match_text+="outcome=";
                    match_text+=*value;
                }else if(field.key=="sender"||field.key=="application"){
                    if(*value=="-"||!logs::label_ok(*value))return reject(cat("field '",field.key,"' value must be a valid label (not '-')"));
                    if(field.key=="sender")sender=*value;else application=*value;
                    match_text+=field.key;
                    match_text+="=";
                    match_text+=*value;
                }else return reject(cat("unsupported detection field '",field.key,"' (supported: kind, outcome, sender, application)"));
            }
            have_detection=true;
        }else return reject(cat("unsupported top-level key '",key,"'"));
    }
    if(!have_title)return reject("missing required title");
    if(!have_logsource)return reject("missing required logsource");
    if(!have_detection)return reject("missing required detection");
    // Level mapping (documented): informational/low -> Information, medium/high/critical -> Review, absent -> Review.
    rule.level="Review";
    if(!level_value.empty()){
        auto lowered=level_value;
        for(auto& c:lowered)if(c>='A'&&c<='Z')c=static_cast<char>(c-'A'+'a');
        if(lowered=="informational"||lowered=="low")rule.level="Information";
        else if(lowered=="medium"||lowered=="high"||lowered=="critical")rule.level="Review";
        else return reject(cat("unsupported level '",level_value,"'"));
    }
    rule.kind=kind;rule.outcome=outcome;rule.sender=sender;rule.application=application;
    rule.license=license_value;
    rule.logsource=logsource_claim;
    // Evidence documents the exact conversion semantics (member appends only).
    std::string evidence="Retained endpoint TSV claim (imported-evidence boundary); exact conjunctive matches: ";
    evidence+=match_text;
    evidence+=". Sigma subset v1; condition is the bare selection name; logsource claim: ";
    evidence+=logsource_claim;
    evidence+=". Revision 1; content digest sha256:";
    evidence+=rule.digest;
    evidence+=".";
    if(evidence.size()>max_evidence)return reject("converted evidence text exceeds the bound");
    rule.evidence=evidence;
    result.rule=std::move(rule);
    return result;
}
}
