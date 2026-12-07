// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "identity_core.hpp"
#include <algorithm>
#include <utility>
namespace ks::identity {
namespace {
bool alnum(char c) { return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9'); }
bool token(std::string_view s, bool version) {
    return !s.empty() && s.size()<=80 && alnum(s.front()) && std::all_of(s.begin(),s.end(),[version](char c){return alnum(c)||c=='_'||c=='-'||c=='.'||(version&&c=='+');});
}
std::string lower(std::string_view s) { std::string r(s); for(auto& c:r) if(c>='A'&&c<='Z') c=static_cast<char>(c-'A'+'a'); return r; }
std::string_view trim(std::string_view s) { while(!s.empty()&&(s.front()==' '||s.front()=='\t')) s.remove_prefix(1); while(!s.empty()&&(s.back()==' '||s.back()=='\t')) s.remove_suffix(1); return s; }
std::optional<Product> product(std::string_view value, std::string_view prefix, std::string vendor, std::string name) {
    if(!value.starts_with(prefix)) return {};
    value.remove_prefix(prefix.size()); auto end=value.find_first_of(" \t);("); value=value.substr(0,end);
    Product p{std::move(vendor),std::move(name),std::string(value)};
    if(!valid_product(p)||p.version.front()<'0'||p.version.front()>'9') return {};
    return p;
}
void put(std::string& s, unsigned v) { s.push_back(static_cast<char>((v>>8)&255)); s.push_back(static_cast<char>(v&255)); }
unsigned byte(std::string_view s,std::size_t i) { return static_cast<unsigned char>(s[i]); }
unsigned word(std::string_view s,std::size_t i) { return (byte(s,i)<<8)|byte(s,i+1); }
std::string reverse(Ip a) { return std::to_string(a&255)+'.'+std::to_string((a>>8)&255)+'.'+std::to_string((a>>16)&255)+'.'+std::to_string(a>>24)+".in-addr.arpa"; }
std::string wire_name(std::string_view s) { std::string out; while(!s.empty()){const auto n=s.find('.'); const auto part=s.substr(0,n); out.push_back(static_cast<char>(part.size())); out.append(part); if(n==s.npos) break; s.remove_prefix(n+1);} out.push_back('\0'); return out; }
std::string nb_name() { std::string s(32,'A'); s[0]='C'; s[1]='K'; return s; }
// Compression pointers must point backwards. Bound labels, jumps and expanded size.
std::optional<std::string> decode(std::string_view s,std::size_t& pos, bool instance = false) {
    std::string out; std::size_t i=pos; bool jumped=false;
    for(unsigned step=0;step<128&&i<s.size();++step) {
        const auto n=byte(s,i++);
        if((n&192)==192) { if(i>=s.size()) return {}; const auto ptr=((n&63)<<8)|byte(s,i++); if(ptr>=i-2||ptr<12) return {}; if(!jumped) pos=i; jumped=true; i=ptr; continue; }
        if(n==0) { if(!jumped) pos=i; return out; }
        if(n>63||n>s.size()-i||out.size()+n+1>254) return {};
        if(!out.empty()) out.push_back('.');
        const auto part=s.substr(i,n); if(!std::all_of(part.begin(),part.end(),[instance](char c){return alnum(c)||c=='-'||c=='_'||(instance&&c>=32&&c<=126&&c!='.'&&c!='\\');})) return {};
        out.append(part); i+=n;
    }
    return {};
}
}
bool valid_product(const Product& p) { return (p.part=="a"||p.part=="o"||p.part=="h")&&token(p.vendor,false)&&token(p.name,false)&&token(p.version,true)&&p.vendor==lower(p.vendor)&&p.name==lower(p.name); }
bool valid_hostname(std::string_view name) {
    if(name.empty()||name.size()>253||parse_ipv4(name)||name.front()=='.'||name.back()=='.'||!std::any_of(name.begin(),name.end(),[](char c){return (c>='A'&&c<='Z')||(c>='a'&&c<='z');})) return false;
    while(!name.empty()) {const auto n=name.find('.'); const auto label=name.substr(0,n); if(label.empty()||label.size()>63||!std::all_of(label.begin(),label.end(),[](char c){return alnum(c)||c=='-'||c=='_';})) return false; if(n==name.npos) break; name.remove_prefix(n+1);}
    return true;
}
Service identify(std::uint16_t port, std::string_view bytes) {
    if(bytes.size()>4096) return {};
    const auto end=bytes.find('\n'); if(end==bytes.npos) return {};
    auto line=bytes.substr(0,end); if(!line.empty()&&line.back()=='\r') line.remove_suffix(1);
    if(line.empty()||line.size()>512||!std::all_of(line.begin(),line.end(),[](char c){return c>=32&&c<=126;})) return {};
    if(line.starts_with("SSH-2.0-")||line.starts_with("SSH-1.99-")) {
        const auto v=line.substr(line.starts_with("SSH-2.0-")?8:9);
        auto p=product(v,"OpenSSH_","openbsd","openssh"); if(!p) p=product(v,"dropbear_","dropbear_ssh_project","dropbear_ssh");
        return {"SSH",std::string(line),std::move(p)};
    }
    if((port==80||port==8080||port==8000||port==8888)&& (line.starts_with("HTTP/1.0 ")||line.starts_with("HTTP/1.1 ")) && line.size()>=12 && line[9]>='1'&&line[9]<='5'&&line[10]>='0'&&line[10]<='9'&&line[11]>='0'&&line[11]<='9') {
        const auto header_end=bytes.find("\r\n\r\n"); if(header_end==bytes.npos||end==0||bytes[end-1]!='\r'||header_end+1<end) return {};
        std::string server; bool multiple=false;
        auto rest=bytes.substr(end+1,header_end+1-end);
        while(!rest.empty()) {const auto n=rest.find("\r\n"); if(n==rest.npos) break; const auto h=rest.substr(0,n); rest.remove_prefix(n+2); if(h.empty()) break; if(h.front()==' '||h.front()=='\t') return {"HTTP",std::string(line),{}}; const auto colon=h.find(':'); if(colon!=h.npos&&lower(h.substr(0,colon))=="server") {if(!server.empty()) multiple=true; const auto v=trim(h.substr(colon+1)); if(v.empty()||v.size()>256||!std::all_of(v.begin(),v.end(),[](char c){return c>=32&&c<=126;})) return {"HTTP",std::string(line),{}}; server=std::string(v);} }
        std::optional<Product> p;
        if(!multiple) {p=product(server,"Apache/","apache","http_server"); if(!p) p=product(server,"nginx/","nginx","nginx"); if(!p) p=product(server,"lighttpd/","lighttpd","lighttpd"); if(!p) p=product(server,"Microsoft-IIS/","microsoft","internet_information_services"); if(!p) p=product(server,"Caddy/","caddyserver","caddy"); if(!p) p=product(server,"Werkzeug/","palletsprojects","werkzeug"); if(!p) p=product(server,"Jetty(","eclipse","jetty");}
        return {"HTTP",server.empty()?std::string(line):std::string(line)+" | Server: "+server,std::move(p)};
    }
    // Greeting-only attribution; never send SMTP, IMAP, POP or RFB commands.
    if(port==25&&line.starts_with("220 ")) {
        const auto marker=line.find(" ESMTP");
        if(marker!=line.npos&&(marker+6==line.size()||line[marker+6]==' ')) return {"SMTP",std::string(line),{}};
    }
    if(port==110&&(line=="+OK"||line.starts_with("+OK "))) return {"POP3",std::string(line),{}};
    if(port==143&&(line=="* OK"||line.starts_with("* OK "))) return {"IMAP",std::string(line),{}};
    if(port==5900&&line.size()==11&&line.starts_with("RFB ")&&line[7]=='.'&&
       std::all_of(line.begin()+4,line.begin()+7,[](char c){return c>='0'&&c<='9';})&&
       std::all_of(line.begin()+8,line.end(),[](char c){return c>='0'&&c<='9';})) return {"RFB",std::string(line),{}};
    if(port==21&&line.starts_with("220 ")) {
        auto v=line.substr(4); if(v.starts_with('(')) v.remove_prefix(1);
        auto p=product(v,"vsFTPd ","vsftpd_project","vsftpd"); if(!p) p=product(v,"ProFTPD ","proftpd","proftpd");
        // A generic 220 greeting is ambiguous between FTP and SMTP; do not assign a protocol without a product.
        if(p) return {"FTP",std::string(line),std::move(p)};
    }
    return {};
}
Service identify_https(std::string_view bytes) {
    // The transport must have verified the peer. Reuse the bounded HTTP parser,
    // not the SSH/other greeting paths on this encrypted connection.
    if(!bytes.starts_with("HTTP/1.0 ")&&!bytes.starts_with("HTTP/1.1 ")) return {};
    auto service=identify(80,bytes);
    if(service.protocol!="HTTP") return {};
    service.protocol="HTTPS";
    return service;
}
std::optional<std::string> alias_key(const Scope& scope,std::string_view interface_mac,std::string_view device_mac) {
    const auto local=normalize_mac(interface_mac), remote=normalize_mac(device_mac);
    const auto validated=Scope::create(scope.local,scope.prefix);
    if(!local||!remote||!validated||*validated!=scope) return {};
    std::string key=*local; key+='|'; key+=ipv4(scope.network); key+='/'; key+=std::to_string(scope.prefix); key+='|'; key+=*remote;
    return key;
}
std::string browse_query(std::string_view type,std::uint16_t id) {
    if(!id||std::find(browse_types.begin(),browse_types.end(),type)==browse_types.end()) return {};
    std::string s; put(s,id); put(s,0); put(s,1); put(s,0); put(s,0); put(s,0);
    s+=wire_name(type); put(s,12); put(s,1); return s;
}
std::optional<std::vector<std::string>> browse_reply(std::string_view type,std::uint16_t id,std::string_view s) {
    if(browse_query(type,id).empty()||s.size()<12||s.size()>4096||word(s,0)!=id||(word(s,2)&0xfa0f)!=0x8000||word(s,4)!=1) return {};
    const unsigned answers=word(s,6), authority=word(s,8), additional=word(s,10);
    if(answers>64||authority+additional>64) return {};
    std::size_t pos=12; const auto q=decode(s,pos);
    if(!q||lower(*q)!=type||s.size()-pos<4||word(s,pos)!=12||word(s,pos+2)!=1) return {};
    pos+=4; std::vector<std::string> out;
    std::string suffix="."; suffix.append(type);
    for(unsigned i=0;i<answers+authority+additional;++i) {
        const auto owner=decode(s,pos,true); if(!owner||s.size()-pos<10) return {};
        const auto t=word(s,pos), cls=word(s,pos+2), len=word(s,pos+8);
        const bool ttl=word(s,pos+4)!=0||word(s,pos+6)!=0;
        pos+=10; if(len>s.size()-pos) return {}; const auto end=pos+len;
        if(i<answers&&t==12&&cls==1&&ttl&&lower(*owner)==type) {
            auto p=pos; const auto name=decode(s,p,true);
            if(!name||p!=end||!lower(*name).ends_with(suffix)||name->size()<=suffix.size()) return {};
            const auto instance=name->substr(0,name->size()-suffix.size());
            if(instance.size()>63||instance.find('.')!=instance.npos) return {};
            if(std::none_of(out.begin(),out.end(),[&](const auto& v){return lower(v)==lower(instance);})) out.push_back(instance);
        }
        pos=end;
    }
    if(pos!=s.size()) return {};
    return out;
}
std::string detail_query(std::string_view type,std::string_view instance,DetailRecord record,std::uint16_t id) {
    if(browse_query(type,id).empty()||instance.empty()||instance.size()>63||
       !std::all_of(instance.begin(),instance.end(),[](char c){return c>=32&&c<=126&&c!='.'&&c!='\\';})||
       (record!=DetailRecord::srv&&record!=DetailRecord::txt)) return {};
    std::string s; put(s,id); put(s,0); put(s,1); put(s,0); put(s,0); put(s,0);
    s.push_back(static_cast<char>(instance.size())); s.append(instance); s+=wire_name(type);
    put(s,static_cast<unsigned>(record)); put(s,1); return s;
}
std::optional<ServiceDetails> detail_reply(std::string_view type,std::string_view instance,DetailRecord record,std::uint16_t id,std::string_view s) {
    if(detail_query(type,instance,record,id).empty()||s.size()<12||s.size()>4096||word(s,0)!=id||(word(s,2)&0xfa0f)!=0x8000||word(s,4)!=1) return {};
    const unsigned answers=word(s,6), authority=word(s,8), additional=word(s,10);
    if(answers>64||authority+additional>64) return {};
    std::string owner_name(instance); owner_name+='.'; owner_name.append(type); owner_name=lower(owner_name);
    std::size_t pos=12; const auto q=decode(s,pos,true);
    if(!q||lower(*q)!=owner_name||s.size()-pos<4||word(s,pos)!=static_cast<unsigned>(record)||word(s,pos+2)!=1) return {};
    pos+=4; ServiceDetails out;
    for(unsigned i=0;i<answers+authority+additional;++i) {
        const auto owner=decode(s,pos,true); if(!owner||s.size()-pos<10) return {};
        const auto t=word(s,pos), cls=word(s,pos+2), len=word(s,pos+8);
        const bool ttl=word(s,pos+4)!=0||word(s,pos+6)!=0;
        pos+=10; if(len>s.size()-pos) return {}; const auto end=pos+len;
        if(i<answers&&t==static_cast<unsigned>(record)&&cls==1&&ttl&&lower(*owner)==owner_name) {
            std::string row;
            if(record==DetailRecord::srv) {
                if(len<7) return {};
                auto p=pos+6; const auto target=decode(s,p);
                if(!target||p!=end||(!target->empty()&&!valid_hostname(*target))) return {};
                row="SRV: "; row+=target->empty()?"unavailable (root target)":*target;
                row+=" | port "+std::to_string(word(s,pos+4))+" | priority "+std::to_string(word(s,pos))+" | weight "+std::to_string(word(s,pos+2));
            } else {
                row=len==0?"TXT: []":"TXT:"; auto p=pos; unsigned count=0;
                while(p<end) {
                    const auto n=byte(s,p++); if(n>end-p) return {};
                    if(++count>32) return {};
                    row+=" [";
                    for(unsigned j=0;j<n;++j) {
                        const auto c=byte(s,p+j);
                        if(c>=32&&c<=126&&c!='\\'&&c!='['&&c!=']') row.push_back(static_cast<char>(c));
                        else { constexpr char hex[]="0123456789ABCDEF"; row+="\\x"; row.push_back(hex[c>>4]); row.push_back(hex[c&15]); }
                        if(row.size()>2048) return {};
                    }
                    row+=']'; p+=n;
                }
            }
            if(std::find(out.rows.begin(),out.rows.end(),row)==out.rows.end()) {
                if(out.rows.size()>=8) return {};
                out.rows.push_back(std::move(row));
            }
        }
        pos=end;
    }
    if(pos!=s.size()) return {};
    return out;
}
std::string name_query(NameProtocol protocol,Ip address,std::uint16_t id) {
    std::string s; put(s,id); put(s,0); put(s,1); put(s,0); put(s,0); put(s,0);
    s+=wire_name(protocol==NameProtocol::mdns?reverse(address):nb_name()); put(s,protocol==NameProtocol::mdns?12:33); put(s,1); return s;
}
std::optional<std::string> name_reply(NameProtocol protocol,Ip address,std::uint16_t id,std::string_view s) {
    if(s.size()<12||s.size()>4096||word(s,0)!=id||(word(s,2)&0xfa0f)!=0x8000) return {};
    const auto q=word(s,4), answers=word(s,6); if(q>1||answers==0||answers>64) return {};
    const auto owner=lower(protocol==NameProtocol::mdns?reverse(address):nb_name()); const unsigned type=protocol==NameProtocol::mdns?12:33;
    std::size_t pos=12;
    if(q) {const auto n=decode(s,pos); if(!n||lower(*n)!=owner||s.size()-pos<4||word(s,pos)!=type||(word(s,pos+2)&32767)!=1) return {}; pos+=4;}
    std::optional<std::string> found;
    for(unsigned a=0;a<answers;++a) {
        const auto n=decode(s,pos); if(!n||s.size()-pos<10) return {};
        const auto t=word(s,pos), cls=word(s,pos+2), len=word(s,pos+8); const bool positive_ttl=word(s,pos+4)!=0||word(s,pos+6)!=0; pos+=10; if(len>s.size()-pos) return {}; const auto stop=pos+len;
        if(t==type&&(cls&32767)==1&&lower(*n)==owner) {
            if(protocol==NameProtocol::mdns) {if(!positive_ttl) return {}; auto p=pos; auto value=decode(s,p); if(!value||p!=stop||!valid_hostname(*value)) return {}; if(found&&lower(*found)!=lower(*value)) return {}; found=std::move(value);}
            else {if(!len) return {}; const auto count=byte(s,pos); if(count>64||1+count*18>len) return {}; for(unsigned j=0;j<count;++j) {const auto off=pos+1+j*18; if(byte(s,off+15)!=0||(word(s,off+16)&0x8000)||!(word(s,off+16)&0x0400)) continue; auto v=s.substr(off,15); while(!v.empty()&&v.back()==' ') v.remove_suffix(1); if(!valid_hostname(v)) continue; if(found&&lower(*found)!=lower(v)) return {}; found=std::string(v);}}
        }
        pos=stop;
    }
    return found;
}
}
