// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "dashboard_model.hpp"
#include "anomaly_model.hpp"
#include "workspace_model.hpp"
#include <cstdlib>
#include <iostream>
#include <limits>
using namespace ks::dashboard;
static void check(bool ok){if(!ok)std::abort();}
int main(){
    using namespace ks::workspace;
    check(preset(Profile::dashboard)==Layout{});
    check(preset(Profile::investigation)==Layout{Profile::investigation,false,true,60});
    check(preset(Profile::wallboard)==Layout{Profile::wallboard,true,false,60});
    check(profile(-1)==Profile::dashboard&&profile(3)==Profile::dashboard);
    check(share(24)==60&&share(25)==25&&share(75)==75&&share(76)==60);
    Series series; Counters c;
    series.observe(1000,c);check(series.rows().empty());
    c.bytes={100,200,300};c.packets={1,2,3};c.alerts=2;
    series.observe(2000,c);check(series.rows().size()==1&&series.rows().back().delta.bytes[2]==300&&series.rows().back().delta.alerts==2);
    series.observe(2000,c);check(series.rows().size()==1);
    c.bytes[0]+=500;series.observe(6000,c);check(series.rows().size()==1); // gap, not zero or averaged spike
    c.bytes[0]+=100;series.observe(7500,c);check(series.rows().back().duration_ms==1500&&series.rows().back().delta.bytes[0]==100);
    c={};series.observe(8500,c);check(series.rows().size()==2); // counter regression
    series.observe(100,c);check(series.rows().empty());
    series.reset();check(series.end()==0);
    for(std::uint64_t i=0;i<5000;++i)series.observe(i*1000,c);
    check(series.rows().size()==Series::capacity&&series.rows().front().end_ms==1400000);
    const auto bins=event_minutes({0,60000,60001,240000,300000},5);
    check(bins==std::vector<unsigned>({2,0,0,1,1}));check(event_minutes({},15).size()==15);check(event_minutes({0},7).empty());
    PacketSample packets;
    for(unsigned i=0;i<36;++i)check(packets.add(17,28,480000+i*1000));
    check(packets.add(6,40,516000));check(packets.protocols==std::array<std::uint64_t,4>{1,36,0,0});
    check(packets.bytes==std::array<std::uint64_t,4>{40,1008,0,0});check(event_minutes(packets.times,5).back()==37);
    for(unsigned i=37;i<200;++i){check(packets.add(58,40,520000));}check(!packets.add(6,40,520001)&&packets.times.size()==200);
    RuleSample rules;check(rules.add("net.udp.ports",1000));check(rules.add("Many UDP destination ports",2000));check(rules.add("untrusted unknown title",{}));
    check(rules.total==3&&rules.ranked().front()==std::pair<unsigned,std::size_t>{2,static_cast<std::size_t>(ks::RuleId::udp_ports)}&&rules.times.size()==2);
    for(unsigned i=3;i<RuleSample::capacity;++i){check(rules.add("net.tcp.admin",{}));}check(!rules.add("net.tcp.admin",{}));
    // M10.3 deterministic session-local anomaly screening over existing bounded aggregates.
    // Representative validation dataset: 600 steadily varying values (95..105 around 100).
    std::vector<double> steady;steady.reserve(600);
    for(int i=0;i<600;++i)steady.push_back(100.0+static_cast<double>((i*37)%11)-5.0);
    const auto steady_report=anomaly::screen_values(steady,{});
    check(steady_report.examined==600u&&steady_report.omitted==0u&&steady_report.baseline.sufficient&&steady_report.flags.empty());
    // Same dataset with three injected spikes: exactly those three flag, in input order.
    auto spiked=steady;spiked[100]=1000;spiked[300]=500;spiked[590]=2000;
    const auto spiked_report=anomaly::screen_values(spiked,{});
    check(spiked_report.flags.size()==3u);
    check(spiked_report.flags[0].index==100u&&spiked_report.flags[0].value==1000);
    check(spiked_report.flags[1].index==300u&&spiked_report.flags[1].value==500);
    check(spiked_report.flags[2].index==590u&&spiked_report.flags[2].value==2000);
    // Screening is deterministic: identical input yields an identical report.
    const auto again=anomaly::screen_values(spiked,{});
    check(again.flags.size()==spiked_report.flags.size()&&again.flags[0].index==spiked_report.flags[0].index&&again.flags[0].value==spiked_report.flags[0].value);
    // Exact threshold arithmetic on a hand-computed dataset: median 10, MAD 0,
    // threshold 10 + max(6*0, 10*(3-1), 1) = 30; only 40 flags, at 4x median.
    const auto tiny=anomaly::screen_values({10,10,10,10,10,40},{});
    check(tiny.baseline.median==10&&tiny.baseline.mad==0&&tiny.baseline.threshold==30);
    check(tiny.flags.size()==1u&&tiny.flags[0].value==40&&tiny.flags[0].multiple==4);
    // Constant series never flags; zero baseline jump flags with a zero multiple sentinel.
    const auto constant=anomaly::screen_values(std::vector<double>(20,7.0),{});
    check(constant.baseline.threshold==21&&constant.flags.empty());
    const auto zero_base=anomaly::screen_values({0,0,0,0,0,5},{});
    check(zero_base.flags.size()==1u&&zero_base.flags[0].multiple==0);
    // Single-unit blips against a zero baseline do not flag (absolute component).
    auto blips=std::vector<double>(41,0.0);blips[10]=1;blips[30]=1;
    check(anomaly::screen_values(blips,{}).flags.empty());
    // Insufficient baseline flags nothing; invalid values are omitted, not screened.
    const auto insufficient=anomaly::screen_values({1,2,3},{});
    check(!insufficient.baseline.sufficient&&insufficient.baseline.samples==3u&&insufficient.flags.empty());
    const auto invalid=anomaly::screen_values({1,2,-1,std::numeric_limits<double>::quiet_NaN(),3,4,5,6},{});
    check(invalid.examined==8u&&invalid.omitted==2u&&invalid.baseline.samples==6u);
    check(invalid.baseline.median==3.5&&invalid.baseline.mad==1.5&&invalid.baseline.threshold==12.5&&invalid.flags.empty());
    // Flag cap is reported as truncated; first flags follow input order.
    anomaly::Options cap_options{};cap_options.mad_multiple=0;cap_options.min_ratio=1;cap_options.min_absolute=0;cap_options.max_flags=2;
    std::vector<double> ascending(20);for(std::size_t i=0;i<20;++i)ascending[i]=static_cast<double>(i+1);
    const auto capped=anomaly::screen_values(ascending,{},cap_options);
    check(capped.truncated&&capped.flags.size()==2u&&capped.flags[0].index==10u&&capped.flags[1].index==11u);
    // A gradual 10x ramp inflates spread and does not flag (documented limitation).
    std::vector<double> ramp(10);for(std::size_t i=0;i<10;++i)ramp[i]=static_cast<double>(i+1);
    const auto ramp_report=anomaly::screen_values(ramp,{});
    check(ramp_report.baseline.median==5.5&&ramp_report.baseline.mad==2.5&&ramp_report.baseline.threshold==20.5&&ramp_report.flags.empty());
    // Bucket adapter: flat minute buckets never flag; one spike bucket flags with its age.
    const auto flat_buckets=anomaly::screen_buckets(std::vector<unsigned>(15,4),900000);
    check(flat_buckets.baseline.sufficient&&flat_buckets.flags.empty());
    auto spiked_buckets=std::vector<unsigned>(15,4);spiked_buckets[7]=100;
    const auto bucket_report=anomaly::screen_buckets(spiked_buckets,900000);
    check(bucket_report.flags.size()==1u&&bucket_report.flags[0].index==7u&&bucket_report.flags[0].at_ms==480000);
    // event_minutes output feeds the bucket adapter directly (bins == {2,0,0,1,1}).
    const auto bin_report=anomaly::screen_buckets(bins,300000);
    check(bin_report.examined==5u&&bin_report.baseline.sufficient&&bin_report.baseline.median==1&&bin_report.baseline.mad==1&&bin_report.baseline.threshold==7&&bin_report.flags.empty());
    // Series adapter: per-second rates for traffic, per-interval counts for alerts.
    Series s2;Counters c2{};
    s2.observe(1000,c2);
    for(std::uint64_t i=0;i<10;++i){c2.bytes[0]+=100;c2.packets[0]+=1;s2.observe(2000+i*1000,c2);}
    check(s2.rows().size()==10u);
    const auto calm_bytes=anomaly::screen_series(s2,anomaly::Metric::bytes_inbound);
    check(calm_bytes.examined==10u&&calm_bytes.baseline.sufficient&&calm_bytes.baseline.median==100&&calm_bytes.flags.empty());
    check(anomaly::screen_series(s2,anomaly::Metric::bytes_total).baseline.median==100);
    check(anomaly::screen_series(s2,anomaly::Metric::packets_total).baseline.median==1);
    c2.bytes[0]+=10000;s2.observe(12000,c2);
    const auto spiked_bytes=anomaly::screen_series(s2,anomaly::Metric::bytes_inbound);
    check(spiked_bytes.flags.size()==1u&&spiked_bytes.flags[0].value==10000&&spiked_bytes.flags[0].at_ms==12000);
    check(anomaly::screen_series(s2,anomaly::Metric::alerts).flags.empty());
    c2.alerts+=3;s2.observe(13000,c2);
    const auto spiked_alerts=anomaly::screen_series(s2,anomaly::Metric::alerts);
    check(spiked_alerts.flags.size()==1u&&spiked_alerts.flags[0].value==3);
    std::cout<<"PASS: bounded rates, gap/reset semantics, exact event-minute totals and deterministic session-local anomaly screening\n";
}
