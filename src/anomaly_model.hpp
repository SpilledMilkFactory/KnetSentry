// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "dashboard_model.hpp"
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace ks::dashboard::anomaly {
// Deterministic, explainable anomaly screening over EXISTING bounded dashboard
// aggregates (Series counter-delta rows and event_minutes buckets).
// Pure computation: no I/O, no new collection, no persistence, no wall clock,
// no randomness. The baseline is session-local only: the retained window the
// caller provides. Historical baselines are deliberately NOT implemented in
// this increment (they would require an explicit consent decision).
//
// Rule (also documented in the SOC dashboard UI): a value is flagged when
//   value > median + max(mad_multiple * MAD, median * (min_ratio - 1), min_absolute)
// where median and MAD (median absolute deviation) are robust statistics over
// the provided session-local values. Defaults: 6x MAD, 3x median (the median*
// (min_ratio-1) term is 2x median), +1 absolute. The relative and absolute
// components keep near-constant and near-zero baselines from flagging on tiny
// fluctuations; single-unit blips against a zero baseline do not flag.
// Fewer than min_baseline usable values -> insufficient, nothing flagged.
//
// Known limitations (also shown in the UI): screened values are part of their
// own baseline, so sustained level shifts occupying much of the window may not
// flag; brief spikes against a stable baseline are the primary detection case.
// Gradual trends inflate the spread and may mask changes. This is a screening
// aid, not a safety, coverage or intrusion verdict.
struct Options {
    double mad_multiple=6.0;
    double min_ratio=3.0;
    double min_absolute=1.0;
    std::size_t min_baseline=5;
    std::size_t max_flags=32;
};
struct Baseline {
    std::size_t samples{};
    double median{},mad{},threshold{};
    bool sufficient{};
};
struct Flag {
    std::size_t index{};  // index into the provided values
    std::int64_t at_ms{}; // domain timestamp when supplied; 0 = not supplied
    double value{},median{},mad{},threshold{},multiple{}; // multiple=0 when median<=0
};
struct Report {
    Options options{};
    Baseline baseline{};
    std::vector<Flag> flags;
    std::size_t examined{},omitted{};
    bool truncated{};
};
namespace detail {
inline double median_of(std::vector<double> values){
    if(values.empty())return 0;
    std::sort(values.begin(),values.end());
    const auto mid=values.size()/2;
    return values.size()%2?values[mid]:(values[mid-1]+values[mid])/2.0;
}
}
inline Report screen_values(const std::vector<double>& values,const std::vector<std::int64_t>& at_ms,const Options& options={}){
    Report report;report.options=options;
    report.examined=values.size();
    std::vector<double> usable;usable.reserve(values.size());
    std::vector<std::size_t> indices;indices.reserve(values.size());
    for(std::size_t i=0;i<values.size();++i){
        const double v=values[i];
        if(!std::isfinite(v)||v<0){++report.omitted;continue;}
        usable.push_back(v);indices.push_back(i);
    }
    auto& baseline=report.baseline;
    baseline.samples=usable.size();
    if(usable.size()<options.min_baseline)return report; // insufficient: nothing flagged
    baseline.sufficient=true;
    baseline.median=detail::median_of(usable);
    std::vector<double> deviations;deviations.reserve(usable.size());
    for(const double v:usable)deviations.push_back(std::fabs(v-baseline.median));
    baseline.mad=detail::median_of(std::move(deviations));
    baseline.threshold=baseline.median+std::max({options.mad_multiple*baseline.mad,baseline.median*(options.min_ratio-1.0),options.min_absolute});
    for(std::size_t i=0;i<usable.size();++i){
        if(usable[i]<=baseline.threshold)continue;
        if(report.flags.size()>=options.max_flags){report.truncated=true;break;}
        Flag flag;flag.index=indices[i];
        if(indices[i]<at_ms.size())flag.at_ms=at_ms[indices[i]];
        flag.value=usable[i];flag.median=baseline.median;flag.mad=baseline.mad;flag.threshold=baseline.threshold;
        flag.multiple=baseline.median>0?usable[i]/baseline.median:0;
        report.flags.push_back(flag);
    }
    return report;
}
// Series metrics: traffic counters are screened as per-second rates
// (delta * 1000 / duration_ms, matching the live rate chart); alert emissions
// are screened as raw per-interval counts (matching the "Emitted / interval"
// chart). Series end_ms is the capture monotonic clock, not wall-clock UTC.
enum class Metric { bytes_inbound,bytes_outbound,bytes_lan,bytes_total,
    packets_inbound,packets_outbound,packets_lan,packets_total,alerts };
inline const char* metric_name(Metric metric){
    switch(metric){
        case Metric::bytes_inbound:return "inbound IP bytes";
        case Metric::bytes_outbound:return "outbound IP bytes";
        case Metric::bytes_lan:return "LAN IP bytes";
        case Metric::bytes_total:return "total IP bytes";
        case Metric::packets_inbound:return "inbound packets";
        case Metric::packets_outbound:return "outbound packets";
        case Metric::packets_lan:return "LAN packets";
        case Metric::packets_total:return "total packets";
        case Metric::alerts:return "emitted alerts";
    }
    return "unknown metric";
}
inline Report screen_series(const Series& series,Metric metric,const Options& options={}){
    std::vector<double> values;std::vector<std::int64_t> at;
    values.reserve(series.rows().size());at.reserve(series.rows().size());
    for(const auto& row:series.rows()){
        double raw=0;bool rate=true;
        switch(metric){
            case Metric::bytes_inbound:raw=static_cast<double>(row.delta.bytes[0]);break;
            case Metric::bytes_outbound:raw=static_cast<double>(row.delta.bytes[1]);break;
            case Metric::bytes_lan:raw=static_cast<double>(row.delta.bytes[2]);break;
            case Metric::bytes_total:raw=static_cast<double>(row.delta.bytes[0])+static_cast<double>(row.delta.bytes[1])+static_cast<double>(row.delta.bytes[2]);break;
            case Metric::packets_inbound:raw=static_cast<double>(row.delta.packets[0]);break;
            case Metric::packets_outbound:raw=static_cast<double>(row.delta.packets[1]);break;
            case Metric::packets_lan:raw=static_cast<double>(row.delta.packets[2]);break;
            case Metric::packets_total:raw=static_cast<double>(row.delta.packets[0])+static_cast<double>(row.delta.packets[1])+static_cast<double>(row.delta.packets[2]);break;
            case Metric::alerts:raw=static_cast<double>(row.delta.alerts);rate=false;break;
        }
        // A zero duration yields a non-finite rate, which screen_values omits.
        values.push_back(rate?raw*1000.0/static_cast<double>(row.duration_ms):raw);
        at.push_back(static_cast<std::int64_t>(row.end_ms));
    }
    return screen_values(values,at,options);
}
// event_minutes buckets: bucket i holds events (size-1-i) whole minutes before
// the latest sampled event minute. Counts are screened as-is (per minute).
inline Report screen_buckets(const std::vector<unsigned>& buckets,std::int64_t latest_ms,const Options& options={}){
    std::vector<double> values;std::vector<std::int64_t> at;
    values.reserve(buckets.size());at.reserve(buckets.size());
    for(std::size_t i=0;i<buckets.size();++i){
        values.push_back(static_cast<double>(buckets[i]));
        at.push_back(latest_ms-static_cast<std::int64_t>(buckets.size()-1-i)*60000);
    }
    return screen_values(values,at,options);
}
}
