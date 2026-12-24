// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ks::hunt {
// Hunt-session review documentation model: saved searches, event annotations
// and session-local hypotheses. Pure std types only (no Qt, no events) so the
// portable-configuration layer stays light; conversion to/from explorer
// filters lives in hunt_explorer.hpp. All persisted text is single-line,
// bounded and control-character-free so documents stay well-formed.
//
// Consent boundaries: saved searches and annotations are persisted only through
// Storage::persist() (validated portable INI, owner-only, no-op when
// configuration is not OK or in temporary mode). Hypotheses are session-local
// and deliberately never persisted. Nothing here performs acquisition, egress
// or retention; loading a saved search only fills the explorer form.
inline constexpr std::size_t max_saved_searches=16, max_annotations=64, max_hypotheses=8;
inline constexpr std::size_t max_name=80, max_annotation_text=512, max_hypothesis_text=256;
enum class Field : std::size_t { source, from, to, address, family, vlan, protocol, port, severity, mac, rule, scope, reference, level, count };
inline constexpr std::array<const char*,static_cast<std::size_t>(Field::count)> field_names{
    "source","from","to","address","family","vlan","protocol","port","severity","mac","rule","scope","reference","level"};
inline constexpr std::array<std::size_t,static_cast<std::size_t>(Field::count)> field_limits{
    32,20,20,45,10,10,10,10,10,32,80,512,1024,16};
inline constexpr std::size_t field_index(Field field){return static_cast<std::size_t>(field);}
struct SearchFields {
    std::array<std::string,static_cast<std::size_t>(Field::count)> values;
    const std::string& get(Field field) const {return values[field_index(field)];}
    void set(Field field,std::string value){values[field_index(field)]=std::move(value);}
};
struct SavedSearch { std::string name; SearchFields fields; };
struct Annotation {
    std::string source, scope, record, text; // event key tuple + review note
    std::int64_t time_ms{};
    bool has_time{};
};
struct Hypothesis { std::string text; std::int64_t at_ms{}; };
// Single-line bounded text: no control characters, strict UTF-8 (same rules as
// normalized event text, plus control-character rejection for document safety).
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
// UTC formatting for documents (non-negative epoch ms; civil-from-days).
inline std::string utc_text(std::int64_t ms){
    if(ms<0)ms=0;
    const auto days=ms/86400000, rem=ms%86400000;
    const auto hour=rem/3600000, minute=(rem%3600000)/60000, second=(rem%60000)/1000, millis=rem%1000;
    const auto z=days+719468;
    const auto era=z/146097, doe=z-era*146097;
    const auto yoe=(doe-doe/1460+doe/36524-doe/146096)/365;
    auto year=yoe+era*400;
    const auto doy=doe-(365*yoe+yoe/4-yoe/100);
    const auto mp=(5*doy+2)/153;
    const auto day=doy-(153*mp+2)/5+1;
    const auto month=mp+(mp<10?3:-9);
    if(month<=2)++year;
    if(year<0)year=0;else if(year>9999)year=9999; // app times are bounded by assets::max_time (9999-12-31)
    const auto pad=[](long long value,std::size_t width){
        auto text=std::to_string(value);
        if(text.size()<width)text.insert(0,width-text.size(),'0');
        return text;
    };
    // Member appends only: GCC 12 -O3 emits a -Wrestrict false positive on
    // free operator+(const char*, std::string&&) concatenation chains.
    std::string out=pad(year,4);
    out+="-";out+=pad(month,2);out+="-";out+=pad(day,2);out+="T";
    out+=pad(hour,2);out+=":";out+=pad(minute,2);out+=":";out+=pad(second,2);
    out+=".";out+=pad(millis,3);out+="Z";
    return out;
}
// Plain-text hunt session record: hypotheses, annotations and saved searches so
// an analyst can reproduce and document the session. Contains no packet data.
inline std::string document(const std::vector<Hypothesis>& hypotheses,const std::vector<Annotation>& annotations,const std::vector<SavedSearch>& searches,std::int64_t generated_ms){
    std::string out="KnetSentry hunt session record\n";
    out+="Generated: ";
    out+=utc_text(generated_ms);
    out+="\n";
    out+="Review documentation only: no packet data, no verified identity, no compromise verdict, no automatic acquisition.\n\n";
    out+="Hypotheses (session-local, not persisted):\n";
    if(hypotheses.empty())out+="  (none)\n";
    for(std::size_t i=0;i<hypotheses.size();++i){
        out+="  ";
        out+=std::to_string(i+1);
        out+=". ";
        out+=hypotheses[i].text;
        out+=" (recorded ";
        out+=utc_text(hypotheses[i].at_ms);
        out+=")\n";
    }
    out+="\nAnnotations (portable configuration):\n";
    if(annotations.empty())out+="  (none)\n";
    for(std::size_t i=0;i<annotations.size();++i){
        const auto& annotation=annotations[i];
        out+="  ";
        out+=std::to_string(i+1);
        out+=". event ";
        out+=annotation.source;
        out+=" / ";
        out+=annotation.scope;
        out+=" / ";
        out+=annotation.record;
        if(annotation.has_time){
            out+=" @ ";
            out+=utc_text(annotation.time_ms);
        }else out+=" @ unknown time";
        out+=": ";
        out+=annotation.text;
        out+="\n";
    }
    out+="\nSaved searches (portable configuration; load in the event explorer and press Search / refresh to reproduce):\n";
    if(searches.empty())out+="  (none)\n";
    for(std::size_t i=0;i<searches.size();++i){
        const auto& search=searches[i];
        out+="  ";
        out+=std::to_string(i+1);
        out+=". ";
        out+=search.name;
        out+=":";
        for(std::size_t f=0;f<field_names.size();++f)if(!search.fields.values[f].empty()){
            out+=" ";
            out+=field_names[f];
            out+="=";
            out+=search.fields.values[f];
        }
        out+="\n";
    }
    out+="\nReproduction: open the unified event explorer, apply each saved search, and press Search / refresh. This record triggers no capture, egress or retention.\n";
    return out;
}
}
