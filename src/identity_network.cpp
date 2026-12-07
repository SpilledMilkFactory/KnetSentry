// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "identity_network.hpp"
#include <QNetworkProxy>
#include <QNetworkProxyFactory>
#include <QNetworkInterface>
#include <QNetworkDatagram>
#include <QRandomGenerator>
#include <QSslConfiguration>
#include <QSslCertificate>
#include <QSslError>
#include <QSslKey>
#include <QCryptographicHash>
#include <utility>
#include <algorithm>
namespace ks {
namespace {
class DirectSocketProxyFactory final : public QNetworkProxyFactory {
public:
    explicit DirectSocketProxyFactory(bool use_system):use_system_(use_system) {}
    QList<QNetworkProxy> queryProxy(const QNetworkProxyQuery& query) override {
        // QSslSocket::bind() can create a plain TCP socket before copying the
        // outer socket's NoProxy setting. All raw sockets must stay direct;
        // approved public intelligence URL requests retain system proxy lookup.
        QList<QNetworkProxy> proxies;
        if(query.queryType()==QNetworkProxyQuery::UrlRequest&&use_system_)
            proxies=QNetworkProxyFactory::systemProxyForQuery(query);
        // Match Qt's default system configuration fallback for URL requests.
        proxies.append(QNetworkProxy(QNetworkProxy::NoProxy));
        return proxies;
    }
private:
    bool use_system_;
};
}
void install_network_proxy_policy() {
    // Qt owns this factory. Do not change global proxy settings mid-operation.
    QNetworkProxyFactory::setApplicationProxyFactory(new DirectSocketProxyFactory(QNetworkProxyFactory::usesSystemConfiguration()));
}
LocalNameProbe::LocalNameProbe(QObject* parent):QObject(parent) {
    socket_.setProxy(QNetworkProxy(QNetworkProxy::NoProxy)); timer_.setSingleShot(true);
    connect(&socket_,&QUdpSocket::readyRead,this,[this]{receive();});
    connect(&timer_,&QTimer::timeout,this,[this]{if(protocol_==identity::NameProtocol::mdns&&!multicast_) request(identity::NameProtocol::mdns,true); else if(protocol_==identity::NameProtocol::mdns) request(identity::NameProtocol::netbios); else finish({});});
}
void LocalNameProbe::start(const QHostAddress& source,Ip target,int interface_index,std::function<void(NameEvidence)> result,std::function<bool()> allowed) {
    cancel(); source_=source; target_=target; interface_index_=interface_index; result_=std::move(result); allowed_=std::move(allowed); request(identity::NameProtocol::mdns);
}
void LocalNameProbe::request(identity::NameProtocol protocol,bool multicast) {
    if(!result_) return;
    if(allowed_&&!allowed_()) {finish({}); return;}
    timer_.stop(); socket_.close(); protocol_=protocol; multicast_=multicast;
    id_=static_cast<quint16>(QRandomGenerator::global()->bounded(1,65536));
    if(!socket_.bind(source_,0,QAbstractSocket::DontShareAddress)) {finish({}); return;}
    const auto query_bytes=QByteArray::fromStdString(identity::name_query(protocol_,target_,id_));
    const quint16 port=protocol_==identity::NameProtocol::mdns?5353:137;
    if(multicast) {
        const auto iface=QNetworkInterface::interfaceFromIndex(interface_index_);
        if(!iface.isValid()) {request(identity::NameProtocol::netbios); return;}
        socket_.setMulticastInterface(iface);
        socket_.setSocketOption(QAbstractSocket::MulticastTtlOption,255);
        if(socket_.multicastInterface().index()!=interface_index_) {request(identity::NameProtocol::netbios); return;}
    }
    socket_.writeDatagram(query_bytes,multicast?QHostAddress(QStringLiteral("224.0.0.251")):QHostAddress(target_),port); timer_.start(650);
}
void LocalNameProbe::receive() {
    for(int i=0;i<32&&result_&&socket_.hasPendingDatagrams();++i) {
        const auto size=socket_.pendingDatagramSize(); const auto datagram=socket_.receiveDatagram(4096);
        if(size<12||size>4096||datagram.senderAddress()!=QHostAddress(target_)||datagram.senderPort()!=(protocol_==identity::NameProtocol::mdns?5353:137)) continue;
        const auto b=datagram.data(); const auto name=identity::name_reply(protocol_,target_,id_,std::string_view(b.constData(),static_cast<std::size_t>(b.size())));
        if(name) {finish({QString::fromStdString(*name),protocol_==identity::NameProtocol::mdns?(multicast_?QStringLiteral("Multicast mDNS PTR reply"):QStringLiteral("Direct mDNS PTR reply")):QStringLiteral("NetBIOS node-status reply")}); return;}
    }
}
void LocalNameProbe::finish(NameEvidence evidence) {auto callback=std::move(result_); result_={}; timer_.stop(); socket_.close(); if(callback) callback(std::move(evidence));}
void LocalNameProbe::cancel() {result_={}; allowed_={}; timer_.stop(); socket_.close();}
ServiceBrowse::ServiceBrowse(QObject* parent):QObject(parent) {
    socket_.setProxy(QNetworkProxy(QNetworkProxy::NoProxy)); timer_.setSingleShot(true);
    connect(&timer_,&QTimer::timeout,this,[this]{next();});
    connect(&socket_,&QUdpSocket::readyRead,this,[this]{receive();});
}
void ServiceBrowse::start(const QHostAddress& source,Ip target,int interface_index,Result result,std::function<bool()> allowed) {
    cancel(); source_=source; target_=target; interface_index_=interface_index; result_=std::move(result); allowed_=std::move(allowed); next_=0; detail_next_=0; limited_=false; rows_.clear(); instances_.clear(); next();
}
void ServiceBrowse::next() {
    if(!result_) return;
    timer_.stop(); socket_.close();
    if(!allowed_||!allowed_()) {finish(false); return;}
    constexpr std::size_t detail_limit=16;
    const bool browsing=next_<identity::browse_types.size();
    if(!browsing&&detail_next_==2*std::min(instances_.size(),detail_limit)) {finish(!limited_); return;}
    const auto iface=QNetworkInterface::interfaceFromIndex(interface_index_);
    if(!iface.isValid()||!socket_.bind(source_,0,QAbstractSocket::DontShareAddress)||socket_.localPort()==5353) {finish(false); return;}
    socket_.setMulticastInterface(iface); socket_.setSocketOption(QAbstractSocket::MulticastTtlOption,255);
    if(socket_.multicastInterface().index()!=interface_index_) {finish(false); return;}
    id_=static_cast<quint16>(QRandomGenerator::global()->bounded(1,65536)); datagrams_=0;
    std::string query;
    if(browsing) query=identity::browse_query(identity::browse_types[next_++],id_);
    else {
        const auto& instance=instances_[detail_next_/2];
        const auto record=detail_next_%2==0?identity::DetailRecord::srv:identity::DetailRecord::txt;
        ++detail_next_; query=identity::detail_query(instance.type,instance.name,record,id_);
    }
    const auto bytes=QByteArray::fromStdString(query);
    if(bytes.isEmpty()) {finish(false); return;}
    if(socket_.writeDatagram(bytes,QHostAddress(QStringLiteral("224.0.0.251")),5353)!=bytes.size()) {finish(false); return;}
    timer_.start(650);
}
void ServiceBrowse::receive() {
    if(!result_||!next_) return;
    if(!allowed_||!allowed_()) {finish(false); return;}
    const bool detail=detail_next_!=0;
    const auto type=identity::browse_types[next_-1];
    while(socket_.hasPendingDatagrams()&&datagrams_<64) {
        ++datagrams_; const auto size=socket_.pendingDatagramSize(); const auto d=socket_.receiveDatagram(4096);
        if(size<12||size>4096||d.senderAddress()!=QHostAddress(target_)||d.senderPort()!=5353||(d.interfaceIndex()!=0&&d.interfaceIndex()!=static_cast<uint>(interface_index_))) continue;
        const auto bytes=d.data(); const std::string_view packet(bytes.constData(),static_cast<std::size_t>(bytes.size()));
        if(detail) {
            auto& instance=instances_[(detail_next_-1)/2];
            const bool srv=(detail_next_-1)%2==0;
            const auto parsed=identity::detail_reply(instance.type,instance.name,srv?identity::DetailRecord::srv:identity::DetailRecord::txt,id_,packet);
            if(!parsed) continue;
            auto& claims=srv?instance.srv:instance.txt;
            for(const auto& value:parsed->rows) {
                const auto row=QString::fromStdString(value);
                if(claims.contains(row)) continue;
                if(claims.size()>=8) {limited_=true; break;} claims.append(row);
            }
        } else {
            const auto parsed=identity::browse_reply(type,id_,packet);
            if(!parsed) continue;
            for(const auto& instance:*parsed) {
                const auto row=QString::fromStdString(instance+" — "+std::string(type));
                if(rows_.contains(row,Qt::CaseInsensitive)) continue;
                if(rows_.size()>=64) {limited_=true; break;}
                rows_.append(row); instances_.push_back({std::string(type),instance,{}, {}});
                if(instances_.size()>16) limited_=true;
            }
        }
    }
    if(datagrams_>=64) {limited_=true; socket_.close();}
}
void ServiceBrowse::finish(bool complete) {
    auto cb=std::move(result_); result_={}; timer_.stop(); socket_.close();
    QStringList display;
    for(std::size_t i=0;i<instances_.size();++i) {
        const auto& instance=instances_[i]; display.append(rows_.at(static_cast<qsizetype>(i)));
        if(i>=16) {display.append(QStringLiteral("  Details not queried (instance budget).")); continue;}
        for(const auto* claims:{&instance.srv,&instance.txt}) {
            if(claims->isEmpty()) {
                const bool srv=claims==&instance.srv;
                const bool attempted=detail_next_>2*i+(srv?0u:1u);
                display.append((srv?QStringLiteral("  SRV: "):QStringLiteral("  TXT: "))+(attempted?QStringLiteral("not observed"):QStringLiteral("not queried")));
            }
            else {if(claims->size()>1) display.append(QStringLiteral("  Multiple distinct claims (not reconciled):")); for(const auto& row:*claims) display.append(QStringLiteral("  ")+row);}
        }
    }
    if(cb) cb(display,complete);
}
void ServiceBrowse::cancel() {result_={}; allowed_={}; timer_.stop(); socket_.close();}
ServiceProbe::ServiceProbe(QObject* parent):QObject(parent) {
    socket_.setProxy(QNetworkProxy(QNetworkProxy::NoProxy)); socket_.setReadBufferSize(4097); timer_.setSingleShot(true);
    tls_socket_.setProxy(QNetworkProxy(QNetworkProxy::NoProxy)); tls_socket_.setReadBufferSize(4097);
    connect(&timer_,&QTimer::timeout,this,[this]{
        if(transport_==ServiceTransport::https&&connected_) {if(tls_status_.empty()) tls_status_="TLS handshake timed out"; finish(Outcome::open,tls_evidence());}
        else finish(connected_?Outcome::open:Outcome::unknown);
    });
    connect(&tls_socket_,&QSslSocket::connected,this,[this]{
        if(!result_) return;
        connected_=true;
        if(!QSslSocket::supportsSsl()) {tls_status_="TLS backend unavailable"; finish(Outcome::open,tls_evidence()); return;}
        timer_.start(2000); tls_socket_.startClientEncryption();
    });
    connect(&tls_socket_,&QSslSocket::sslErrors,this,[this](const QList<QSslError>& errors){
        if(!result_) return;
        tls_status_="Certificate verification failed; no HTTP request; error codes:";
        for(qsizetype i=0;i<qMin<qsizetype>(errors.size(),8);++i) {tls_status_+=' '; tls_status_+=std::to_string(static_cast<int>(errors.at(i).error()));}
        // Qt must reject the connection. Never ignore sslErrors or send HTTP here.
        const auto cert=tls_socket_.peerCertificate();
        if(!cert.isNull()) tls_fingerprint_=cert.digest(QCryptographicHash::Sha256).toHex().toStdString();
    });
    connect(&tls_socket_,&QSslSocket::encrypted,this,[this]{
        if(!result_||!tls_status_.empty()) return;
        tls_verified_=true;
        const auto protocol=tls_socket_.sessionProtocol();
        tls_status_=protocol==QSsl::TlsV1_3?"TLS 1.3 verified":protocol==QSsl::TlsV1_2?"TLS 1.2 verified":"TLS verified";
        const auto cert=tls_socket_.peerCertificate();
        if(!cert.isNull()) tls_fingerprint_=cert.digest(QCryptographicHash::Sha256).toHex().toStdString();
        timer_.start(1000);
        QByteArray request("HEAD / HTTP/1.0\r\nHost: "); request+=target_.toString().toLatin1();
        if(port_!=443) {request+=':'; request+=QByteArray::number(port_);}
        request+="\r\nConnection: close\r\n\r\n"; tls_socket_.write(request);
    });
    connect(&tls_socket_,&QSslSocket::readyRead,this,[this]{tls_receive();});
    connect(&tls_socket_,&QSslSocket::disconnected,this,[this]{if(result_&&transport_==ServiceTransport::https) {tls_receive(); if(result_) finish(connected_?Outcome::open:Outcome::unknown,connected_?tls_evidence():identity::Service{});}});
    connect(&tls_socket_,&QSslSocket::errorOccurred,this,[this](QAbstractSocket::SocketError error){
        if(!result_||transport_!=ServiceTransport::https) return;
        if(connected_) {tls_receive(); if(result_) finish(Outcome::open,tls_evidence());}
        else finish(error==QAbstractSocket::ConnectionRefusedError?Outcome::refused:Outcome::unknown);
    });
    connect(&socket_,&QTcpSocket::connected,this,[this]{
        if(!result_) return;
        connected_=true; timer_.start(1000);
        // Only a fixed read-only HTTP HEAD request on explicitly checked conventional HTTP ports.
        if(port_==80||port_==8080||port_==8000||port_==8888) {
            QByteArray request("HEAD / HTTP/1.0\r\nHost: "); request+=target_.toString().toLatin1(); request+="\r\nConnection: close\r\n\r\n"; socket_.write(request);
        }
    });
    connect(&socket_,&QTcpSocket::readyRead,this,[this]{receive();});
    connect(&socket_,&QTcpSocket::disconnected,this,[this]{if(result_) {receive(); if(result_) finish(connected_?Outcome::open:Outcome::unknown);}});
    connect(&socket_,&QTcpSocket::errorOccurred,this,[this](QAbstractSocket::SocketError e){if(result_) {if(connected_) {receive(); if(result_) finish(Outcome::open);} else finish(e==QAbstractSocket::ConnectionRefusedError?Outcome::refused:Outcome::unknown);}});
}
void ServiceProbe::start(const QHostAddress& source,const QHostAddress& target,quint16 port,std::function<void(ServiceObservation)> result,ServiceTransport transport) {
    cancel(); target_=target; port_=port; result_=std::move(result); transport_=transport;
    if(transport_==ServiceTransport::https) {
        auto config=QSslConfiguration::defaultConfiguration();
        config.setProtocol(QSsl::TlsV1_2OrLater);
        config.setPeerVerifyMode(QSslSocket::VerifyPeer);
        config.setLocalCertificateChain({}); config.setPrivateKey(QSslKey());
        config.setAllowedNextProtocols({QByteArray("http/1.1")});
        tls_socket_.setSslConfiguration(config); tls_socket_.setPeerVerifyName(target.toString());
        if(!tls_socket_.bind(source,0)) {finish(Outcome::unknown); return;}
        timer_.start(750); tls_socket_.connectToHost(target.toString(),port,QIODevice::ReadWrite,QAbstractSocket::IPv4Protocol); return;
    }
    if(!socket_.bind(source,0)) {finish(Outcome::unknown); return;}
    timer_.start(750); socket_.connectToHost(target,port,QIODevice::ReadWrite);
}
void ServiceProbe::receive() {
    if(!result_) return;
    if(socket_.bytesAvailable()>0&&socket_.isOpen()) bytes_+=socket_.read(4097-bytes_.size());
    if(bytes_.size()>4096) {finish(Outcome::open); return;}
    auto service=identity::identify(port_,std::string_view(bytes_.constData(),static_cast<std::size_t>(bytes_.size())));
    if(!service.protocol.empty()) finish(Outcome::open,std::move(service));
}
identity::Service ServiceProbe::tls_evidence() {
    auto evidence=tls_status_.empty()?std::string("TLS handshake not verified; no HTTP request"):tls_status_;
    if(tls_verified_) evidence+="; no complete HTTP response observed";
    if(!tls_fingerprint_.empty()) evidence+="; peer certificate SHA-256: "+tls_fingerprint_;
    return {tls_verified_?"TLS (verified)":"TLS attempt",std::move(evidence),{}};
}
void ServiceProbe::tls_receive() {
    if(!result_||!tls_verified_||!tls_socket_.isEncrypted()) return;
    if(tls_socket_.bytesAvailable()>0&&tls_socket_.isOpen()) bytes_+=tls_socket_.read(4097-bytes_.size());
    if(bytes_.size()>4096) {finish(Outcome::open,tls_evidence()); return;}
    auto service=identity::identify_https(std::string_view(bytes_.constData(),static_cast<std::size_t>(bytes_.size())));
    if(service.protocol.empty()) return;
    service.evidence=tls_status_+"; peer certificate SHA-256: "+tls_fingerprint_+" | "+service.evidence;
    finish(Outcome::open,std::move(service));
}
void ServiceProbe::finish(Outcome outcome,identity::Service service) {auto callback=std::move(result_); result_={}; timer_.stop(); socket_.abort(); tls_socket_.abort(); if(callback) callback({outcome,std::move(service)});}
void ServiceProbe::cancel() {result_={}; timer_.stop(); socket_.abort(); tls_socket_.abort(); bytes_.clear(); connected_=false; tls_verified_=false; tls_status_.clear(); tls_fingerprint_.clear();}
}
