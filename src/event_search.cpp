// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "event_search.hpp"
#include <filesystem>
namespace ks::explorer {
bool safe_file(const std::string& path,bool& missing){
    missing=false;if(path.empty())return false;
    std::error_code ec;const auto state=std::filesystem::symlink_status(std::filesystem::path(std::u8string(path.begin(),path.end())),ec);
    if(state.type()==std::filesystem::file_type::not_found){missing=true;return false;}
    if(ec||!std::filesystem::is_regular_file(state))return false;
    for(const auto* suffix:{"-journal","-wal","-shm"}){
        const auto side=std::filesystem::symlink_status(std::filesystem::path(std::u8string(path.begin(),path.end())+std::u8string(suffix,suffix+std::char_traits<char>::length(suffix))),ec);
        if(side.type()!=std::filesystem::file_type::not_found&&(ec||!std::filesystem::is_regular_file(side)))return false;
    }return true;
}
namespace {
bool needed(const Filter& f,Source source){return !f.source||*f.source==source;}
}
Search search(const Request& request,const std::atomic_bool& stop){
    Search result;const auto& q=request.filter;
    if(!valid(q)||request.now<=0||request.cutoff<0){result.coverage.push_back({"Search","Invalid filter",0,true});return result;}
    const auto add=[&](std::optional<Event> e,Coverage& c){if(!e){c.partial=true;c.status="Invalid/unsupported source record omitted";}else if(matches(*e,q))result.rows.push_back(std::move(*e));};
    for(const auto& row:request.temporary)if(matches(row,q))result.rows.push_back(row);
    result.coverage=request.temporary_coverage;
    for(const auto& in:request.inputs){
        if(stop.load()){result.cancelled=true;break;}
        const auto src=in.source;
        if(!needed(q,src)&&!(src==Source::history&&needed(q,Source::incident))&&!(src==Source::imported_log&&needed(q,Source::imported_finding)))continue;
        Coverage c{in.label,"Read bounded sample",0,false};bool missing=false;c.source=src;
        if(!in.available||!safe_file(in.path,missing)){
            c.status=in.available&&missing?"Not present (no retained store or removed)":"Unavailable / unsafe store";c.partial=!(in.available&&missing);result.coverage.push_back(std::move(c));continue;
        }
        std::string error;
        if(src==Source::saved_packet){
            PacketQuery pq{};pq.address=q.address;pq.protocol=q.protocol;pq.port=q.port;pq.vlan=q.vlan;
            const auto start=std::max(request.cutoff,q.from.value_or(0));
            if(start>INT64_MAX/1000||q.to.value_or(0)> (INT64_MAX-999)/1000){c.status="Unsupported UTC bound";c.partial=true;}
            else if(!q.to||*q.to>=start){pq.cutoff_us=start*1000;if(q.to)pq.through_us=*q.to*1000+999;
                const auto rows=query_packets(in.path,pq,error);if(rows){c.examined=rows->size();c.partial=rows->size()==source_budget;for(const auto& row:*rows)add(events::packet(row,in.path,false),c);}else if(error.empty())error="Packet query failed";}
        }else if(src==Source::history){
            const auto rows=read_alert_history(in.path);error=rows.error;c.examined=rows.rows.size();c.partial=rows.more;
            std::size_t transitions=0;
            for(const auto& row:rows.rows){if(stop.load())break;if(needed(q,Source::history))add(events::history(row,in.path),c);
                if(!needed(q,Source::incident)||!row.version)continue;
                if(transitions>=source_budget){c.partial=true;continue;}
                std::string issue;const auto items=read_incident_events(in.path,row.key,issue);if(!issue.empty()){error=issue;continue;}
                if(row.version>static_cast<std::int64_t>(items.size()))c.partial=true;
                for(const auto& t:items){if(transitions>=source_budget){c.partial=true;break;}++transitions;add(events::incident(row,t,in.path),c);}
            }c.examined+=transitions;
        }else if(src==Source::scoped_asset){
            assets::Query aq{};aq.at=std::min(request.now,q.to.value_or(request.now));aq.now=request.now;aq.vlan=q.vlan;
            if(aq.at>0){const auto rows=assets::query(in.path,aq);error=rows.error;c.examined=rows.rows.size();c.partial=rows.more;for(const auto& row:rows.rows)add(events::scoped_asset(row,in.path),c);}
        }else if(src==Source::imported_log){
            const auto rows=logs::read(in.path,0,request.now);error=rows.error;c.examined=rows.rows.size();c.partial=rows.more;
            for(const auto& row:rows.rows){if(needed(q,Source::imported_log))add(events::imported_log(row,in.path),c);if(needed(q,Source::imported_finding)){auto event=events::imported_finding(row,in.path,request.policy);if(event)add(std::move(event),c);}}
        }else if(src==Source::operational){
            const auto rows=audit::journal(in.path,0,error);c.examined=rows.size();c.partial=rows.size()==source_budget;for(const auto& row:rows)if(row.at>=request.now-audit::journal_age_ms)add(events::operational(row,in.path),c);
        }else if(src==Source::software){
            const auto rows=explore_software(in.path,std::max(request.cutoff,q.from.value_or(0)),q.to.value_or(INT64_MAX),stop);error=rows.error;c.examined=rows.rows.size();c.partial=rows.more;
            for(const auto& row:rows.rows){auto e=events::software(row.row,row.scope);if(e)e->origin.scope=in.path;add(std::move(e),c);}
        }
        if(!error.empty()){c.status="Unavailable / invalid / query budget: "+error;c.partial=true;}
        else if(c.partial&&c.status=="Read bounded sample")c.status="Source budget reached or retained history incomplete";
        result.coverage.push_back(std::move(c));
    }
    if(stop.load())result.cancelled=true;
    if(result.cancelled)result.rows.clear();else order(result.rows);
    return result;
}
}
