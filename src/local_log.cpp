// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "local_log.hpp"
#include <chrono>
namespace ks::logs {
namespace {
int digits(std::string_view v) {
    if(v.empty()||v.size()>6)return -1;
    int n=0;
    for(const char c:v){if(c<'0'||c>'9')return -1;n=n*10+c-'0';}
    return n;
}
bool clock_ok(std::string_view v) {
    return v.size()==8&&v[2]==':'&&v[5]==':'&&digits(v.substr(0,2))>=0&&digits(v.substr(0,2))<24&&digits(v.substr(3,2))>=0&&digits(v.substr(3,2))<60&&digits(v.substr(6,2))>=0&&digits(v.substr(6,2))<60;
}
std::optional<std::int64_t> iso(std::string_view v) {
    using namespace std::chrono;
    if(v.size()<20||v.size()>32||v[4]!='-'||v[7]!='-'||v[10]!='T'||!clock_ok(v.substr(11,8)))return {};
    const int y=digits(v.substr(0,4)),m=digits(v.substr(5,2)),d=digits(v.substr(8,2));
    if(y<1970||m<1||m>12||d<1||d>31)return {};
    const year_month_day date{year{y},month{static_cast<unsigned>(m)},day{static_cast<unsigned>(d)}};
    if(!date.ok())return {};
    std::size_t i=19;int ms=0;
    if(v[i]=='.') {
        const auto start=++i;
        while(i<v.size()&&v[i]>='0'&&v[i]<='9')++i;
        const auto count=i-start;if(count<1||count>6)return {};
        for(std::size_t j=0;j<3;++j)ms=ms*10+(j<count?v[start+j]-'0':0);
    }
    int offset=0;
    if(i+1==v.size()&&v[i]=='Z'){}
    else if(i+6==v.size()&&(v[i]=='+'||v[i]=='-')&&v[i+3]==':') {
        const int h=digits(v.substr(i+1,2)),min=digits(v.substr(i+4,2));
        if(h<0||h>23||min<0||min>59||(v[i]=='-'&&h==0&&min==0))return {};
        offset=(h*60+min)*(v[i]=='-'?-1:1);
    } else return {};
    const auto t=duration_cast<milliseconds>(sys_days{date}.time_since_epoch()).count()+
        (digits(v.substr(11,2))*3600LL+digits(v.substr(14,2))*60LL+digits(v.substr(17,2))-offset*60LL)*1000+ms;
    if(t<0||t>max_time)return {};
    return t;
}
bool legacy_time(std::string_view v) {
    if(v.size()!=15||v[3]!=' '||v[6]!=' '||!clock_ok(v.substr(7)))return false;
    constexpr std::string_view months[]={"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    constexpr int days[]={31,29,31,30,31,30,31,31,30,31,30,31};
    const auto day=digits(v.substr(v[4]==' '?5:4,v[4]==' '?1:2));
    for(std::size_t i=0;i<12;++i)if(v.substr(0,3)==months[i])return day>=1&&day<=days[i];
    return false;
}
std::string_view token(std::string_view& rest) {
    const auto i=rest.find(' ');if(i==rest.npos){const auto t=rest;rest={};return t;}
    const auto t=rest.substr(0,i);rest.remove_prefix(i+1);return t;
}
bool label_or_nil(std::string_view s){return s=="-"||label_ok(s);}
bool safe_ascii(std::string_view v,bool tabs){for(unsigned char c:v)if((c<32||c>126)&&!(tabs&&c==9))return false;return true;}
std::optional<Record> parse_line(std::string_view v,Format format,std::size_t line) {
    Record r{};r.format=format;r.line=line;
    if(!safe_ascii(v,format==Format::endpoint))return {};
    if(format==Format::endpoint) {
        // Exact five-column exported record, not arbitrary native audit text.
        std::string_view fields[5];
        for(std::size_t i=0;i<5;++i){const auto at=v.find('\t');if(i<4){if(at==v.npos)return {};fields[i]=v.substr(0,at);v.remove_prefix(at+1);}else{if(at!=v.npos)return {};fields[i]=v;}}
        r.reported=fields[0];r.sender=fields[1];r.application=fields[2];r.event_ms=iso(fields[0]);
        if(fields[3]=="authentication")r.kind=Kind::authentication;
        else if(fields[3]=="privilege")r.kind=Kind::privilege;
        else if(fields[3]=="integrity")r.kind=Kind::integrity;
        else return {};
        if(fields[4]=="success")r.outcome=Outcome::success;
        else if(fields[4]=="failure")r.outcome=Outcome::failure;
        else if(fields[4]=="changed")r.outcome=Outcome::changed;
        else if(fields[4]=="unchanged")r.outcome=Outcome::unchanged;
        else if(fields[4]=="unknown")r.outcome=Outcome::unknown;
        else return {};
    } else {
        if(v.empty()||v.front()!='<')return {};
        const auto end=v.find('>');if(end<2||end>4)return {};
        r.priority=digits(v.substr(1,end-1));v.remove_prefix(end+1);r.kind=Kind::syslog;
        if(format==Format::syslog5424) {
            if(token(v)!="1")return {};
            r.reported=token(v);r.sender=token(v);r.application=token(v);
            const auto proc=token(v),msgid=token(v);
            if(!label_or_nil(proc)||!label_or_nil(msgid)||token(v)!="-")return {}; // NIL structured data only
            if(r.reported!="-")r.event_ms=iso(r.reported);
        } else if(format==Format::syslog3164) {
            if(v.size()<17||v[15]!=' ')return {};
            r.reported=v.substr(0,15);v.remove_prefix(16);r.sender=token(v);
            const auto colon=v.find(':');if(colon==v.npos)return {};
            auto tag=v.substr(0,colon);const auto bracket=tag.find('[');
            if(bracket!=tag.npos){if(tag.size()<bracket+3||tag.back()!=']'||digits(tag.substr(bracket+1,tag.size()-bracket-2))<0)return {};tag=tag.substr(0,bracket);}
            r.application=tag;
        } else return {};
    }
    return valid(r)?std::optional<Record>{std::move(r)}:std::nullopt;
}
}
bool label_ok(std::string_view v) {
    if(v.empty()||v.size()>64)return false;
    for(const char c:v)if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-'||c==':'))return false;
    return true;
}
bool valid(const Record& r) {
    if(!r.line||r.line>batch_limit||!label_or_nil(r.sender)||!label_or_nil(r.application))return false;
    if(r.format==Format::endpoint) {
        if(r.priority!=-1||!r.event_ms||iso(r.reported)!=r.event_ms||r.sender=="-"||r.application=="-")return false;
        if(r.kind==Kind::authentication||r.kind==Kind::privilege)return r.outcome==Outcome::unknown||r.outcome==Outcome::success||r.outcome==Outcome::failure;
        return r.kind==Kind::integrity&&(r.outcome==Outcome::unknown||r.outcome==Outcome::changed||r.outcome==Outcome::unchanged);
    }
    if(r.kind!=Kind::syslog||r.outcome!=Outcome::unknown||r.priority<0||r.priority>191)return false;
    if(r.format==Format::syslog5424)return r.reported=="-"?!r.event_ms:r.event_ms&&iso(r.reported)==r.event_ms;
    return r.format==Format::syslog3164&&!r.event_ms&&legacy_time(r.reported)&&r.sender!="-"&&r.application!="-";
}
Batch parse(std::string_view bytes,Format format) {
    Batch result;
    if(bytes.empty()||bytes.size()>file_limit)return {{},"Empty or oversized file",0};
    std::size_t line=0;
    while(!bytes.empty()) {
        const auto end=bytes.find('\n');auto v=bytes.substr(0,end);
        if(end!=bytes.npos&&!v.empty()&&v.back()=='\r')v.remove_suffix(1);
        ++line;
        if(line>batch_limit||v.empty()||v.size()>line_limit)return {{},"Empty line or record budget exceeded",line};
        auto r=parse_line(v,format,line);if(!r)return {{},"Malformed or unsupported record",line};
        result.rows.push_back(std::move(*r));
        if(end==bytes.npos)break;
        bytes.remove_prefix(end+1);
    }
    return result;
}
const char* title(Format f){switch(f){case Format::syslog5424:return "RFC 5424 subset";case Format::syslog3164:return "RFC 3164 subset";case Format::endpoint:return "Endpoint security TSV v1";}return "Unknown";}
const char* title(Kind k){switch(k){case Kind::syslog:return "Syslog header";case Kind::authentication:return "Authentication";case Kind::privilege:return "Privilege";case Kind::integrity:return "Integrity";}return "Unknown";}
const char* title(Outcome o){switch(o){case Outcome::unknown:return "Unknown";case Outcome::success:return "Reported success";case Outcome::failure:return "Reported failure";case Outcome::changed:return "Reported change";case Outcome::unchanged:return "Reported unchanged";}return "Unknown";}
}
