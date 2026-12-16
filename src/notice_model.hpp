// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "operational_audit.hpp"
#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>
#include <vector>
namespace ks::notices {
enum class Kind : int { capture_started=1, capture_stopped, capture_failed, recording_fault,
    index_completed, index_fault, history_fault, history_recovered, catalog_completed, catalog_fault,
    retention_blocked, audit_fault, live_review, committed_review, last=committed_review };
inline constexpr std::size_t capacity=256;
inline constexpr std::int64_t age_ms=audit::journal_age_ms, repeat_ms=30000, attention_ms=5000;
inline bool valid(Kind k){return k>=Kind::capture_started&&k<=Kind::last;}
inline bool durable(Kind k){return valid(k)&&k!=Kind::live_review;}
inline bool warning(Kind k){return k==Kind::capture_failed||k==Kind::recording_fault||k==Kind::index_fault||k==Kind::history_fault||k==Kind::catalog_fault||k==Kind::retention_blocked||k==Kind::audit_fault;}
inline const char* title(Kind k){switch(k){
    case Kind::capture_started:return "Capture started";case Kind::capture_stopped:return "Capture stopped";case Kind::capture_failed:return "Capture failed";
    case Kind::recording_fault:return "Recording fault";case Kind::index_completed:return "Index pass completed";case Kind::index_fault:return "Index pass incomplete";
    case Kind::history_fault:return "Alert history write fault";case Kind::history_recovered:return "Alert history write recovered";
    case Kind::catalog_completed:return "Catalog operation completed";case Kind::catalog_fault:return "Catalog operation incomplete";
    case Kind::retention_blocked:return "Automatic retention blocked";case Kind::audit_fault:return "Operational journal write unavailable";
    case Kind::live_review:return "Live transport review alert (temporary)";case Kind::committed_review:return "Authorized transport review history committed";
    }return "Unknown notice";}
inline std::optional<Kind> from_audit(audit::Kind k){using A=audit::Kind;switch(k){
    case A::capture_started:return Kind::capture_started;case A::capture_stopped:return Kind::capture_stopped;case A::capture_failed:return Kind::capture_failed;
    case A::recording_fault:return Kind::recording_fault;case A::index_completed:return Kind::index_completed;case A::index_fault:return Kind::index_fault;
    case A::history_fault:return Kind::history_fault;case A::history_recovered:return Kind::history_recovered;case A::catalog_completed:return Kind::catalog_completed;case A::catalog_fault:return Kind::catalog_fault;case A::retention_refused:return Kind::retention_blocked;
    default:return {};}}
struct Row {std::int64_t id{}, first{}, last{}, count{};Kind kind{};bool read{}, acknowledged{};};
inline bool valid(const Row& r){return r.id>0&&r.first>0&&r.last>=r.first&&r.count>0&&valid(r.kind)&&(!r.acknowledged||r.read);}
struct Change {Row row;bool inserted{}, attention{};};
class Model {
public:
    bool restore(const std::vector<Row>& rows,std::int64_t high_water=0){
        if(rows.size()>capacity)return false;
        std::int64_t high=0;
        for(const auto& r:rows){if(!valid(r)||!durable(r.kind)||r.id<=high)return false;high=r.id;}
        retained_=rows;temporary_.clear();next_=std::max(high,high_water);last_attention_.reset();last_occurrence_.clear();suppressed_=0;return true;
    }
    std::optional<Change> publish(Kind kind,std::int64_t utc,std::int64_t mono,std::int64_t count=1){
        if(!valid(kind)||utc<=0||mono<0||count<=0)return {};
        auto& rows=durable(kind)?retained_:temporary_;
        auto found=std::find_if(rows.rbegin(),rows.rend(),[&](const Row& r){return r.kind==kind;});
        const auto previous=std::find_if(last_occurrence_.begin(),last_occurrence_.end(),[&](const auto& p){return p.kind==kind;});
        const bool merge=found!=rows.rend()&&previous!=last_occurrence_.end()&&previous->id==found->id&&mono>=previous->mono&&mono-previous->mono<repeat_ms;
        if(!merge&&next_==std::numeric_limits<std::int64_t>::max())return {};
        Row* row;
        if(merge){row=&*found;row->last=std::max(row->last,utc);row->count+=std::min(count,std::numeric_limits<std::int64_t>::max()-row->count);row->read=false;row->acknowledged=false;}
        else {if(rows.size()==capacity)rows.erase(rows.begin());rows.push_back({++next_,utc,utc,count,kind,false,false});row=&rows.back();}
        if(previous==last_occurrence_.end())last_occurrence_.push_back({kind,row->id,mono});else *previous={kind,row->id,mono};
        const bool attention=!merge&&(!last_attention_||(mono>=*last_attention_&&mono-*last_attention_>=attention_ms));
        if(attention)last_attention_=mono;else if(suppressed_<std::numeric_limits<std::int64_t>::max())++suppressed_;
        return Change{*row,!merge,attention};
    }
    const Row* find(std::int64_t id)const{for(const auto* rows:{&retained_,&temporary_})for(const auto& r:*rows)if(r.id==id)return &r;return nullptr;}
    bool state(std::int64_t id,bool ack){for(auto* rows:{&retained_,&temporary_})for(auto& r:*rows)if(r.id==id){r.read=true;r.acknowledged=r.acknowledged||ack;return true;}return false;}
    bool erase(std::int64_t id){for(auto* rows:{&retained_,&temporary_})if(std::erase_if(*rows,[&](const Row& r){return r.id==id;}))return true;return false;}
    bool expire(std::int64_t now){return std::erase_if(retained_,[&](const Row& r){return now>age_ms&&r.last<now-age_ms;})!=0;}
    std::vector<Row> rows()const{auto result=retained_;result.insert(result.end(),temporary_.begin(),temporary_.end());std::sort(result.begin(),result.end(),[](const Row& a,const Row& b){return a.id>b.id;});return result;}
    std::int64_t suppressed()const{return suppressed_;}
private:
    struct Occurrence{Kind kind;std::int64_t id,mono;};
    std::vector<Row> retained_,temporary_;std::vector<Occurrence> last_occurrence_;std::int64_t next_{},suppressed_{};std::optional<std::int64_t> last_attention_;
};
// Cursor sees each immutable detector epoch/alert ID once; no DNS count or evidence copied.
class LiveCursor {
public:
    template<class Snapshot> std::int64_t consume(const Snapshot& snapshot){
        if(snapshot.counters.epoch!=epoch_){epoch_=snapshot.counters.epoch;high_=0;}
        auto next=high_;std::int64_t count=0;
        for(const auto& r:snapshot.rows){if(r.id>high_&&r.rule!=decltype(r.rule)::dns_rcode)++count;next=std::max(next,r.id);}
        high_=next;return count;
    }
private:std::uint64_t epoch_{},high_{};
};
// Generic operational notices only. No source identities, alert IDs or free text.
std::vector<Row> load(const std::string& path,std::int64_t now,std::string& error,std::int64_t* high_water=nullptr);
bool save(const std::string& path,const Row& row,bool inserted,std::int64_t now,std::string& error);
bool remove(const std::string& path,const Row& row,std::string& error);
}
