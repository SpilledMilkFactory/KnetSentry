// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <deque>
#include <optional>
#include <vector>
#include <utility>
#include <string_view>
#include "rule_registry.hpp"

namespace ks::dashboard {
// One observation per capture render. Never invent measurements for missed polls.
struct Counters {
    std::array<std::uint64_t,3> bytes{}, packets{}; // inbound, outbound, LAN
    std::uint64_t alerts{};
};
struct Sample {
    std::uint64_t end_ms{}, duration_ms{};
    Counters delta;
};
class Series {
public:
    static constexpr std::size_t capacity=3600;
    void reset(){previous_.reset();rows_.clear();}
    void observe(std::uint64_t elapsed,const Counters& value){
        if(previous_){
            const auto& [at,old]=*previous_;
            bool valid=elapsed>at&&elapsed-at<=2500&&value.alerts>=old.alerts;
            for(std::size_t i=0;i<3;++i)valid=valid&&value.bytes[i]>=old.bytes[i]&&value.packets[i]>=old.packets[i];
            if(elapsed<at){reset();}
            else if(elapsed==at)return;
            else if(valid){
                Sample row{elapsed,elapsed-at,{}};
                for(std::size_t i=0;i<3;++i){row.delta.bytes[i]=value.bytes[i]-old.bytes[i];row.delta.packets[i]=value.packets[i]-old.packets[i];}
                row.delta.alerts=value.alerts-old.alerts;
                rows_.push_back(row);
            }
        }
        previous_=std::pair{elapsed,value};
        while(!rows_.empty()&&(rows_.size()>capacity||elapsed-rows_.front().end_ms>=3600000))rows_.pop_front();
    }
    const auto& rows()const{return rows_;}
    std::uint64_t end()const{return previous_?previous_->first:0;}
private:
    std::optional<std::pair<std::uint64_t,Counters>> previous_;
    std::deque<Sample> rows_;
};
// Source rows are already bounded by existing collector/query limits. These
// models enforce an independent cap and retain only counts and numeric times.
inline constexpr std::size_t protocol_bin(unsigned p){return p==6?0u:p==17?1u:(p==1||p==58)?2u:3u;}
struct PacketSample {
    static constexpr std::size_t capacity=200;
    std::array<std::uint64_t,4> protocols{},bytes{};
    std::vector<std::int64_t> times;
    bool add(unsigned protocol,unsigned length,std::int64_t at){
        if(times.size()>=capacity||at<0)return false;
        const auto bin=protocol_bin(protocol);++protocols[bin];bytes[bin]+=length;times.push_back(at);return true;
    }
};
struct RuleSample {
    static constexpr unsigned capacity=256;
    std::array<unsigned,rule_registry.size()+1> counts{};
    std::vector<std::int64_t> times;
    unsigned total{};
    bool add(std::string_view key,std::optional<std::int64_t> at){
        if(total>=capacity)return false;
        const auto found=std::find_if(rule_registry.begin(),rule_registry.end(),[&](const auto& d){return key==d.key||key==d.title;});
        ++counts[static_cast<std::size_t>(found-rule_registry.begin())];++total;if(at&&*at>=0)times.push_back(*at);return true;
    }
    std::vector<std::pair<unsigned,std::size_t>> ranked() const {
        std::vector<std::pair<unsigned,std::size_t>> result;
        for(std::size_t i=0;i<counts.size();++i)if(counts[i])result.emplace_back(counts[i],i);
        std::sort(result.begin(),result.end(),[](const auto& a,const auto& b){return a.first!=b.first?a.first>b.first:a.second<b.second;});return result;
    }
};
// Counts of sampled event timestamps in fixed one-minute buckets, anchored at
// the latest sampled event minute, not wall-clock now. No extrapolation.
inline std::vector<unsigned> event_minutes(const std::vector<std::int64_t>& times,unsigned minutes){
    if(minutes!=5&&minutes!=15&&minutes!=60)return {};
    std::vector<unsigned> result(minutes);
    if(times.empty())return result;
    const auto latest=*std::max_element(times.begin(),times.end());
    if(latest<0)return result;
    for(auto at:times)if(at>=0&&at<=latest){const auto age=latest/60000-at/60000;if(age<static_cast<std::int64_t>(minutes))++result[minutes-1-static_cast<std::size_t>(age)];}
    return result;
}
}
