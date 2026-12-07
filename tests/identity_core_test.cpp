// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "identity_core.hpp"
#include <iostream>
#include <stdexcept>
namespace {
void check(bool ok,const char* message){if(!ok) throw std::runtime_error(message);}
void put(std::string& s,unsigned n){s.push_back(static_cast<char>(n>>8)); s.push_back(static_cast<char>(n&255));}
std::string answer(ks::identity::NameProtocol p,ks::Ip a,std::uint16_t id,const std::string& rdata){
    auto b=ks::identity::name_query(p,a,id); b[2]=static_cast<char>(0x84); b[7]=1;
    put(b,0xc00c); put(b,p==ks::identity::NameProtocol::mdns?12:33); put(b,1); put(b,0); put(b,120); put(b,static_cast<unsigned>(rdata.size())); b+=rdata; return b;
}
}
int main(){
    using namespace ks::identity;
    try {
        auto s=identify(22,"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u7\r\n");
        check(s.protocol=="SSH"&&s.product==Product{"openbsd","openssh","9.2p1"},"SSH product and full version");
        check(identify(2222,"SSH-2.0-OtherSoftware\r\n").protocol=="SSH"&&!identify(2222,"SSH-2.0-OtherSoftware\r\n").product,"unknown SSH product");
        check(identify(22,"").protocol.empty()&&identify(22,"SSH-2.0-OpenSSH_9.2p1").protocol.empty(),"no port-only / incomplete inference");
        s=identify(80,"HTTP/1.1 200 OK\r\nServer: Apache/2.4.57 (Debian)\r\n\r\n");
        check(s.product==Product{"apache","http_server","2.4.57"},"HTTP Server field");
        check(identify(80,"HTTP/1.1 200 OK\r\n\r\n").protocol=="HTTP","HTTP no server");
        check(!identify(80,"HTTP/1.1 200 OK\r\nServer: nginx/1.2.3\r\nServer: nginx/2.0.0\r\n\r\n").product,"conflicting headers");
        check(identify(80,"HTTP/1.1 200 OK\r\nServer: nginx/1.2.3\r\n").protocol.empty(),"incomplete HTTP");
        check(identify(9100,"HTTP/1.1 200 OK\r\nServer: nginx/1.2.3\r\n\r\n").protocol.empty(),"non-HTTP port response refusal");
        check(identify(21,"220 (vsFTPd 3.0.5)\r\n").product==Product{"vsftpd_project","vsftpd","3.0.5"},"FTP greeting");
        check(!identify(21,"220 mail.example.invalid ESMTP\r\n").product,"ambiguous greeting");
        check(identify(22,std::string(4097,'A')).protocol.empty(),"bounded greeting");
        check(!valid_product({"a:b","product","1.2"})&&!valid_product({"vendor","product","*"})&&valid_product({"openbsd","openssh","9.2p1"}),"literal identity");
        check(valid_hostname("Office-Printer.local")&&!valid_hostname("10.77.0.50")&&!valid_hostname("a..b")&&!valid_hostname("<b>host</b>"),"name validation");
        const auto ip=*ks::parse_ipv4("10.77.0.50"); const std::uint16_t id=1234;
        std::string ptr; ptr.push_back(7); ptr+="printer"; ptr.push_back(5); ptr+="local"; ptr.push_back(0);
        const auto mdns=answer(NameProtocol::mdns,ip,id,ptr);
        check(name_reply(NameProtocol::mdns,ip,id,mdns)=="printer.local","compressed owner PTR");
        check(!name_reply(NameProtocol::mdns,ip,id+1,mdns)&&!name_reply(NameProtocol::mdns,ip+1,id,mdns),"id and owner validation");
        for(std::size_t n=0;n<mdns.size();++n) check(!name_reply(NameProtocol::mdns,ip,id,std::string_view(mdns).substr(0,n)),"truncated PTR");
        auto bad=mdns; bad[3]=3; check(!name_reply(NameProtocol::mdns,ip,id,bad),"error response");
        bad=mdns; const auto pos=mdns.size()-ptr.size(); bad[pos]=static_cast<char>(0xc0); bad[pos+1]=static_cast<char>(pos); check(!name_reply(NameProtocol::mdns,ip,id,bad),"compression loop refusal");
        std::string names; names.push_back(2); names+="WORKGROUP      "; names.push_back(0); put(names,0x8400); names+="OFFICE-PC      "; names.push_back(0); put(names,0x0400); names.append(46,'\0');
        const auto nb=answer(NameProtocol::netbios,ip,id,names);
        check(name_reply(NameProtocol::netbios,ip,id,nb)=="OFFICE-PC","NetBIOS unique active workstation name, not group");
        names[1+18+16]=static_cast<char>(0x84); check(!name_reply(NameProtocol::netbios,ip,id,answer(NameProtocol::netbios,ip,id,names)),"group-only refusal");
        check(identify(80,"HTTP/1.1 200 OK\r\nServer: Caddy/2.10.0\r\n\r\n").product==Product{"caddyserver","caddy","2.10.0"},"Caddy literal version");
        check(identify(8080,"HTTP/1.0 200 OK\r\nServer: Werkzeug/3.1.0 Python/3.12.0\r\n\r\n").product==Product{"palletsprojects","werkzeug","3.1.0"},"Werkzeug literal version");
        check(identify(80,"HTTP/1.1 200 OK\r\nServer: Jetty(12.0.24)\r\n\r\n").product==Product{"eclipse","jetty","12.0.24"},"Jetty literal version");
        check(!identify(80,"HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n").product,"version absent");
        check(identify(25,"220 mx.example ESMTP Postfix\r\n").protocol=="SMTP"&&!identify(25,"220 mx.example ESMTP Postfix\r\n").product,"SMTP hint only");
        check(identify(25,"220 generic\r\n").protocol.empty()&&identify(110,"+OK ready\r\n").protocol=="POP3"&&identify(143,"* OK ready\r\n").protocol=="IMAP","mail greetings");
        check(identify(5900,"RFB 003.008\n").protocol=="RFB"&&!identify(5900,"RFB 003.008\n").product&&identify(5900,"RFB 00x.008\n").protocol.empty(),"RFB protocol version is not software version");
        const auto type=browse_types.front();
        auto browse=browse_query(type,id); check(!browse.empty()&&browse_query("example.org",id).empty()&&browse_query(type,0).empty(),"bounded browse types");
        browse[2]=static_cast<char>(0x84); browse[7]=2;
        const auto append_ptr=[&](std::string_view instance,unsigned ttl){
            put(browse,0xc00c); put(browse,12); put(browse,1); put(browse,0); put(browse,ttl);
            put(browse,static_cast<unsigned>(instance.size()+3)); browse.push_back(static_cast<char>(instance.size())); browse.append(instance); put(browse,0xc00c);
        };
        append_ptr("Office Printer",10); append_ptr("office printer",10);
        const auto advertised=browse_reply(type,id,browse);
        check(advertised&&advertised->size()==1&&advertised->front()=="Office Printer","compressed instance name and case-insensitive deduplication");
        check(!browse_reply(type,id+1,browse)&&!browse_reply(browse_types[1],id,browse),"browse transaction and question checks");
        for(std::size_t n=0;n<browse.size();++n) check(!browse_reply(type,id,std::string_view(browse).substr(0,n)),"truncated advertisement refused");
        auto malformed=browse; malformed[2]=static_cast<char>(0x86); check(!browse_reply(type,id,malformed),"truncated flag refused");
        malformed=browse; malformed.push_back('x'); check(!browse_reply(type,id,malformed),"trailing bytes refused");
        malformed=browse; malformed[malformed.size()-2]=static_cast<char>(0xc0); malformed.back()=static_cast<char>(malformed.size()-2); check(!browse_reply(type,id,malformed),"compression self pointer refused");
        browse=browse_query(type,id); browse[2]=static_cast<char>(0x84); browse[7]=1; append_ptr("Goodbye",0);
        const auto goodbye=browse_reply(type,id,browse); check(goodbye&&goodbye->empty(),"zero TTL ignored");
        browse=browse_query(type,id); browse[2]=static_cast<char>(0x84); browse[7]=1; append_ptr("Wrong.Label",10); check(!browse_reply(type,id,browse),"ambiguous embedded dot refused");
        const auto scope=*ks::Scope::create(ip,24); const auto moved=*ks::Scope::create(ip+1,24); const auto other=*ks::Scope::create(ip+256,24);
        const auto key=alias_key(scope,"02:00:00:00:00:01","02:AB:00:00:00:02");
        check(key&&key==alias_key(moved,"02:00:00:00:00:01","02:ab:00:00:00:02"),"alias survives same subnet address change");
        check(key!=alias_key(other,"02:00:00:00:00:01","02:ab:00:00:00:02")&&key!=alias_key(scope,"02:00:00:00:00:03","02:ab:00:00:00:02")&&key!=alias_key(scope,"02:00:00:00:00:01","02:ab:00:00:00:03"),"alias isolates subnet, interface and device");
        check(!alias_key(scope,"","02:ab:00:00:00:02")&&!alias_key(scope,"02:00:00:00:00:01","00:00:00:00:00:00"),"no unknown MAC aliases");
        std::cout<<"Bounded service identification, literal products, mDNS and NetBIOS response parsing: PASS\n";
    } catch(const std::exception& e){std::cerr<<e.what()<<'\n'; return 1;}
}
