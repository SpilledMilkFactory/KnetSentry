// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "local_log.hpp"
#include <iostream>
#include <stdexcept>
namespace { void check(bool v,const char* why){if(!v)throw std::runtime_error(why);} }
int main(){
    using namespace ks::logs;
    try {
        auto a=parse("<34>1 2026-01-01T01:00:00.123456+01:00 router fw 42 ID - SECRET discarded\r\n<34>1 - claimed-host app - - -\n",Format::syslog5424);
        check(a.error.empty()&&a.rows.size()==2,"5424 subset");
        check(a.rows[0].event_ms==1767225600123LL&&a.rows[0].priority==34&&a.rows[0].sender=="router"&&a.rows[0].outcome==Outcome::unknown,"UTC and unverified fields");
        check(!a.rows[1].event_ms,"nil time");
        a=parse("<13>Dec  4 12:34:56 claimed-host firewall[99]: SECRET ignored\n",Format::syslog3164);
        check(a.rows.size()==1&&!a.rows[0].event_ms&&a.rows[0].application=="firewall","ambiguous 3164 clock");
        const std::string auth="2026-01-01T00:00:00Z\thost\tssh\tauthentication\tfailure";
        a=parse(auth,Format::endpoint);check(a.rows.size()==1&&a.rows[0].kind==Kind::authentication&&a.rows[0].outcome==Outcome::failure,"explicit endpoint outcome");
        a=parse("2026-01-01T00:00:00Z\thost\tfim\tintegrity\tchanged",Format::endpoint);check(a.rows.size()==1&&a.rows[0].outcome==Outcome::changed,"integrity claim");
        for(const auto& bad:{auth+"\tsecret",auth+"\x1b",auth+"\n\n",auth+"\nwrong",std::string("2026-02-30T00:00:00Z\thost\tssh\tauthentication\tfailure"),std::string("2026-01-01T00:00:00-00:00\thost\tssh\tauthentication\tfailure"),std::string("2026-01-01T00:00:00Z\thost\tssh\tintegrity\tsuccess")}) {
            a=parse(bad,Format::endpoint);check(!a.error.empty()&&a.rows.empty(),"atomic malformed batch refusal");
        }
        check(!parse("<192>1 - host app - - -",Format::syslog5424).error.empty(),"priority limit");
        check(!parse("<34>1 - host app - - [data]",Format::syslog5424).error.empty(),"unsupported structured data");
        check(!parse("<13>Feb 30 12:34:56 host fw: test",Format::syslog3164).error.empty(),"calendar boundary");
        check(!parse(std::string(file_limit+1,'a'),Format::endpoint).error.empty(),"file budget");
        check(!parse(std::string(line_limit+1,'a'),Format::endpoint).error.empty(),"line budget");
        std::string many;for(std::size_t i=0;i<=batch_limit;++i)many+=auth+'\n';
        check(!parse(many,Format::endpoint).error.empty(),"record budget");
        std::cout<<"Local log parser: formats, explicit outcomes, ambiguity, malformed/control and resource bounds PASS\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
}
