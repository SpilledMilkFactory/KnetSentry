// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "hunt_model.hpp"
#include "event_explorer.hpp"
#include <charconv>
#include <optional>

namespace ks::hunt {
// Conversion between explorer filters / event keys and the persisted hunt
// model. Strict parsing: malformed or out-of-range saved fields are refused,
// never clamped or guessed. Qt-free so regressions run in the core test target.
inline std::optional<SearchFields> fields_from(const explorer::Filter& filter){
    SearchFields out;
    const auto set=[&](Field field,const std::string& value){
        if(value.size()>field_limits[field_index(field)])return false;
        out.set(field,value);return true;
    };
    if(filter.source&&!set(Field::source,events::source_name(*filter.source)))return {};
    if(filter.from&&!set(Field::from,std::to_string(*filter.from)))return {};
    if(filter.to&&!set(Field::to,std::to_string(*filter.to)))return {};
    if(filter.address&&!set(Field::address,address_text(*filter.address)))return {};
    if(filter.family&&!set(Field::family,std::to_string(*filter.family)))return {};
    if(filter.vlan&&!set(Field::vlan,std::to_string(*filter.vlan)))return {};
    if(filter.protocol&&!set(Field::protocol,std::to_string(*filter.protocol)))return {};
    if(filter.port&&!set(Field::port,std::to_string(*filter.port)))return {};
    if(filter.severity&&!set(Field::severity,std::to_string(*filter.severity)))return {};
    if(!set(Field::mac,filter.mac)||!set(Field::rule,filter.rule)||!set(Field::scope,filter.scope)||
       !set(Field::reference,filter.reference)||!set(Field::level,filter.level))return {};
    return out;
}
inline std::optional<explorer::Filter> filter_from(const SearchFields& fields){
    for(std::size_t i=0;i<field_names.size();++i)if(fields.values[i].size()>field_limits[i])return {};
    explorer::Filter out;
    bool ok=true;
    const auto integer=[&](Field field,std::int64_t maximum)->std::optional<std::int64_t>{
        const auto& text=fields.get(field);
        if(text.empty())return {};
        std::int64_t value{};
        const auto* begin=text.data();const auto* end=begin+text.size();
        const auto parsed=std::from_chars(begin,end,value);
        if(parsed.ec!=std::errc{}||parsed.ptr!=end||value<0||value>maximum){ok=false;return {};}
        return value;
    };
    if(!fields.get(Field::source).empty()){
        bool found=false;
        for(int i=0;i<=static_cast<int>(events::Source::operational);++i)
            if(fields.get(Field::source)==events::source_name(static_cast<events::Source>(i))){out.source=static_cast<events::Source>(i);found=true;break;}
        if(!found)return {};
    }
    out.from=integer(Field::from,assets::max_time);if(!ok)return {};
    out.to=integer(Field::to,assets::max_time);if(!ok)return {};
    const auto unsign=[&](Field field,unsigned maximum)->std::optional<unsigned>{
        const auto value=integer(field,static_cast<std::int64_t>(maximum));
        if(!value)return {};
        return static_cast<unsigned>(*value);
    };
    out.family=unsign(Field::family,6);if(!ok)return {};
    out.vlan=unsign(Field::vlan,4094);if(!ok)return {};
    out.protocol=unsign(Field::protocol,255);if(!ok)return {};
    out.port=unsign(Field::port,65535);if(!ok)return {};
    out.severity=unsign(Field::severity,6);if(!ok)return {};
    if(!fields.get(Field::address).empty()){
        const auto address=parse_address(fields.get(Field::address));
        if(!address)return {};
        out.address=*address;
    }
    if(!fields.get(Field::mac).empty()){
        const auto mac=normalize_mac(fields.get(Field::mac));
        if(!mac)return {};
        out.mac=*mac;
    }
    out.rule=fields.get(Field::rule);
    out.scope=fields.get(Field::scope);
    out.reference=fields.get(Field::reference);
    const auto& level=fields.get(Field::level);
    if(!level.empty()&&level!="Review"&&level!="Information")return {};
    out.level=level;
    if(!explorer::valid(out))return {};
    return out;
}
inline Annotation annotation_from(const explorer::Key& key,const std::string& text){
    Annotation out;
    out.source=events::source_name(key.source);
    out.scope=key.scope;out.record=key.record;out.text=text;
    if(key.time){out.has_time=true;out.time_ms=*key.time;}
    return out;
}
inline bool matches(const Annotation& annotation,const explorer::Key& key){
    if(annotation.source!=events::source_name(key.source)||annotation.scope!=key.scope||annotation.record!=key.record)return false;
    if(annotation.has_time)return key.time&&*key.time==annotation.time_ms;
    return !key.time;
}
// Pivot address for investigative workflows: the event's primary observed
// address (fields a), falling back to the peer (fields b) when the primary is
// absent or unparseable. No identity inference; the analyst chooses to pivot.
inline std::optional<Address> pivot_address(const events::Event& event){
    const auto f=explorer::fields(event);
    if(f.a)return f.a;
    return f.b;
}
}
