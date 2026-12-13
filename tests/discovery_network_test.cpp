// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "discovery.hpp"
#include "capture.hpp"
#include "identity_network.hpp"
#include <QCoreApplication>
#include <QEventLoop>
#include <QTcpServer>
#include <QNetworkProxyFactory>
#include <QSslConfiguration>
#include <QSslCertificate>
#include <QSslKey>
#include "tls_loopback_fixture.hpp"
#include <cstdlib>
#include <iostream>
#include <algorithm>
#include <QThread>
static void check(bool value) { if (!value) std::abort(); }
static ks::Outcome probe(quint16 port) {
    QEventLoop loop;
    ks::TcpProbe probe;
    std::optional<ks::Outcome> outcome;
    QTimer deadline;
    deadline.setSingleShot(true);
    QObject::connect(&deadline, &QTimer::timeout, &loop, &QEventLoop::quit);
    deadline.start(2000);
    probe.start(QHostAddress::LocalHost, QHostAddress::LocalHost, port, [&](ks::Outcome value) { outcome = value; loop.quit(); });
    if (!outcome) loop.exec();
    check(outcome.has_value()); return *outcome;
}
class TlsFixtureServer final : public QTcpServer {
public:
    QByteArray received;
protected:
    void incomingConnection(qintptr descriptor) override {
        auto* peer=new QSslSocket(this);
        check(peer->setSocketDescriptor(descriptor));
        peer->setLocalCertificate(QSslCertificate(QByteArray(tls_fixture::test_cert)));
        peer->setPrivateKey(QSslKey(QByteArray(tls_fixture::test_key),QSsl::Rsa));
        peer->setPeerVerifyMode(QSslSocket::VerifyNone); // server fixture requests no client identity
        peer->setProtocol(QSsl::TlsV1_2OrLater);
        connect(peer,&QSslSocket::readyRead,this,[this,peer]{
            received+=peer->readAll();
            if(received.endsWith("\r\n\r\n")) peer->write("HTTP/1.1 200 OK\r\nServer: nginx/1.26.3\r\nContent-Length: 0\r\n\r\n");
        });
        connect(peer,&QSslSocket::disconnected,peer,&QObject::deleteLater);
        peer->startServerEncryption();
    }
};
static void tls_regression() {
    check(QSslSocket::supportsSsl());
    const auto original=QSslConfiguration::defaultConfiguration();
    auto config=original; config.setCaCertificates({});
    QSslConfiguration::setDefaultConfiguration(config);
    TlsFixtureServer server;
    check(server.listen(QHostAddress::LocalHost,0));
    ks::ServiceProbe client;
    const auto inspect=[&] {
        QEventLoop loop; QTimer deadline; deadline.setSingleShot(true);
        QObject::connect(&deadline,&QTimer::timeout,&loop,&QEventLoop::quit);
        std::optional<ks::ServiceObservation> result; deadline.start(4500);
        client.start(QHostAddress::LocalHost,QHostAddress::LocalHost,server.serverPort(),[&](ks::ServiceObservation value){result=std::move(value); loop.quit();},ks::ServiceTransport::https);
        if(!result) loop.exec();
        client.cancel(); check(result.has_value()); return *result;
    };
    const auto rejected=inspect();
    check(rejected.outcome==ks::Outcome::open&&!rejected.service.product&&rejected.service.protocol=="TLS attempt");
    check(rejected.service.evidence.find("Certificate verification failed")!=std::string::npos);
    check(rejected.service.evidence.find("SHA-256:")!=std::string::npos);
    QCoreApplication::processEvents(); check(server.received.isEmpty());
    // Trust exists only in this isolated test process, never the application's configuration.
    config.setCaCertificates({QSslCertificate(QByteArray(tls_fixture::test_ca))});
    QSslConfiguration::setDefaultConfiguration(config);
    const auto accepted=inspect();
    check(accepted.outcome==ks::Outcome::open&&accepted.service.protocol=="HTTPS"&&accepted.service.product==ks::identity::Product{"nginx","nginx","1.26.3"});
    check(server.received==QByteArray("HEAD / HTTP/1.0\r\nHost: 127.0.0.1:")+QByteArray::number(server.serverPort())+"\r\nConnection: close\r\n\r\n");
    check(accepted.service.evidence.find("verified")!=std::string::npos);
    bool called=false;
    client.start(QHostAddress::LocalHost,QHostAddress::LocalHost,server.serverPort(),[&](ks::ServiceObservation){called=true;},ks::ServiceTransport::https);
    client.cancel(); QCoreApplication::processEvents(); check(!called);
    QSslConfiguration::setDefaultConfiguration(original);
    std::cout << "Loopback HTTPS verified HEAD, untrusted certificate refusal and cancellation: PASS\n";
}
#ifdef Q_OS_LINUX
// Explicit privileged namespace fixture only; never executed by ordinary CTest.
static int inline_fixture(bool expect_loss, bool expect_ipv6, bool expect_vlan, bool expect_dns, bool expect_detection) {
    const auto lans = ks::available_lans();
    const auto lan = std::find_if(lans.begin(), lans.end(), [](const ks::Lan& entry) {
        return entry.name == QStringLiteral("ksbr0") && entry.scope.local == *ks::parse_ipv4("10.77.0.2") && entry.scope.prefix == 24;
    });
    check(lan != lans.end());
    const auto choices = ks::inline_bridge_choices(*lan);
    check(choices.size() == 2);
    if (expect_ipv6) check(std::any_of(lan->ipv6_scopes.begin(),lan->ipv6_scopes.end(),[](const auto& scope){return scope.local==*ks::parse_ipv6("fd77:77::2") && scope.prefix==64;}));
    const auto topology = std::find_if(choices.begin(), choices.end(), [](const ks::InlineBridge& item) {
        return item.gateway.name == QStringLiteral("gwport") && item.downstream.name == QStringLiteral("lanport");
    });
    check(topology != choices.end());
    ks::CaptureWorker capture; QString error;
    const auto extra=ks::parse_monitor_prefixes(expect_vlan?"0@10.79.0.0/24;30@10.78.0.0/16;30@fd78:30::/64":""); check(extra.has_value());
    unsigned recorded=0;
    if (expect_vlan) capture.recorded=[&](const QByteArray& data,quint32 wire,quint32,quint32){
        const auto bytes=std::span(reinterpret_cast<const std::uint8_t*>(data.constData()),static_cast<std::size_t>(data.size()));
        const auto four=ks::ethernet_ipv4(bytes,wire); const auto six=ks::ethernet_ipv6(bytes,wire);
        check((four && (four->packet.vlan==30u || four->packet.vlan==0u)) || (six && six->packet.vlan==30u)); ++recorded;
    };
    auto live=std::make_shared<ks::LiveTrafficIndex>(); live->set_enabled(!expect_loss&&!expect_detection);
    auto flows=std::make_shared<ks::FlowTracker>();
    auto metadata=std::make_shared<ks::PassiveMetadata>(); metadata->set_enabled(expect_dns||expect_detection);
    auto detection=std::make_shared<ks::ContinuousDetection>();
    if (expect_detection) detection->configure_history("00000000-0000-4000-8000-000000000001",1000);
    if (!capture.start(*lan, true, error, false, {}, *topology,*extra,expect_vlan&&!expect_dns&&!expect_detection,live,flows,metadata,detection)) {
        std::cerr << error.toStdString() << '\n'; return 1;
    }
    std::cout << "READY" << std::endl;
    if (expect_vlan) QThread::msleep(1000); // capture continues while the consumer is paused
    QElapsedTimer elapsed; elapsed.start();
    qint64 matched_at = -1;
    while (elapsed.elapsed() < 10000) {
        if (!capture.poll(error)) {
            if (expect_loss && !error.isEmpty()) {
                capture.stop(); std::cout << "Inline topology loss refused: PASS\n"; return 0;
            }
            std::cerr << error.toStdString() << '\n'; return 1;
        }
        if (expect_detection) {
            const auto counts=detection->counters();
            check(counts.emitted<=4u);
            if (counts.emitted==4u) {
                if (matched_at<0) matched_at=elapsed.elapsed();
                if (elapsed.elapsed()-matched_at>=500) {
                    check(capture.quiesce(error));
                    const auto view=detection->snapshot(); const auto& traffic=capture.traffic();
                    check(!view.counters.active && view.rows.size()==4u && view.counters.emitted==4u && view.counters.retained==4u);
                    check(view.counters.accepted==traffic.inbound.packets+traffic.outbound.packets+traffic.local.packets);
                    check(view.counters.dns_evaluated==8u && view.counters.group_refused==0u && view.counters.correlation_refused==0u);
                    for (const auto rule:{ks::LiveRule::udp_ports,ks::LiveRule::udp_peers,ks::LiveRule::udp_correlation,ks::LiveRule::dns_rcode})
                        check(std::count_if(view.rows.begin(),view.rows.end(),[rule](const auto& alert){return alert.rule==rule;})==1);
                    for (const auto& alert:view.rows) {
                        check(alert.first.vlan==30u && alert.last.vlan==30u);
                        if (alert.rule==ks::LiveRule::udp_correlation) check(alert.constituent_a && alert.constituent_b && alert.constituent_a!=alert.constituent_b && alert.first.observation!=alert.last.observation);
                        if (alert.rule==ks::LiveRule::dns_rcode) check(alert.count==8u && alert.rcode==3u && alert.first.application && alert.last.application);
                    }
                    check(recorded==0u && capture.queue_stats().admitted==0u && !live->enabled());
                    const auto queued_history=detection->history_batch();
                    check(queued_history.size()==3u && detection->counters().history_admitted==3u);
                    for (const auto& entry:queued_history) check(entry.session=="00000000-0000-4000-8000-000000000001" && entry.alert.rule!=ks::LiveRule::dns_rcode && entry.alert.last.vlan==30u);
                    metadata->set_enabled(false); check(detection->counters().cleared==1u && detection->counters().retained==3u);
                    check(detection->history_batch().size()==3u);
                    std::cout << "Worker transport history handoff: three summaries, original session, DNS excluded: PASS\n";
                    capture.stop(); std::cout << "Worker continuous rules: four authorized alerts, distinct UDP correlation, consented DNS, wrong VLAN excluded, recording/live indexing disabled: PASS\n"; return 0;
                }
            }
            QThread::msleep(10); continue;
        }
        if (expect_dns) {
            const auto counts=metadata->counters();
            check(counts.candidates<=4u && counts.observed<=3u && counts.unavailable<=1u);
            if (counts.candidates==4u) {
                if (matched_at<0) matched_at=elapsed.elapsed();
                if (elapsed.elapsed()-matched_at>=500) {
                    check(capture.quiesce(error));
                    const auto view=metadata->snapshot();
                    check(view && !view->counters.active && view->counters.candidates==4u && view->counters.observed==3u && view->counters.unavailable==1u && view->rows.size()==3u);
                    unsigned v4_tagged=0,v6_tagged=0,v4_untagged=0;
                    for (const auto& item:view->rows) {
                        check(item.metadata.dns && item.metadata.dns->question=="a.test" && !item.metadata.dns->response);
                        if (item.vlan==30u && item.source.value.index()==0u) ++v4_tagged;
                        else if (item.vlan==30u && item.source.value.index()==1u) ++v6_tagged;
                        else if (item.vlan==0u && item.source.value.index()==0u) ++v4_untagged;
                        else check(false);
                    }
                    check(v4_tagged==1u && v6_tagged==1u && v4_untagged==1u && recorded==0u && capture.queue_stats().admitted==0u);
                    capture.stop(); std::cout << "Worker passive DNS: authorized dual-stack/VLAN, wrong tag excluded, truncated unknown, recording disabled: PASS\n"; return 0;
                }
            }
            QThread::msleep(10); continue;
        }
        if (!expect_loss) {
            const auto& traffic = capture.traffic();
            if (expect_vlan) {
                check(traffic.non_host_packets<=18 && traffic.tagged_total.packets<=12 && traffic.ipv6_total.packets<=6);
                if (traffic.non_host_packets==18) {
                    if (matched_at<0) matched_at=elapsed.elapsed();
                    if (elapsed.elapsed()-matched_at>=500) {
                        check(traffic.tagged_total.packets==12 && traffic.ipv6_total.packets==6 && traffic.local.packets==18 && recorded==18 && traffic.protocols[2].packets==18 && traffic.addresses().empty() && traffic.links().empty());
                        check(capture.quiesce(error)); check(capture.queue_stats().dropped==0u && capture.queue_stats().items==0u && capture.queue_stats().admitted==18u && capture.queue_stats().removed==18u);
                        auto page=live->snapshot(); check(page && !page->active && page->received==18u && page->rows.size()==18u && page->evicted==0u && page->invalid==0u);
                        ks::PacketQuery tagged_query; tagged_query.vlan=30u; check(live->snapshot(tagged_query)->rows.size()==12u);
                        tagged_query.vlan=31u; check(live->snapshot(tagged_query)->rows.empty());
                        const auto flow=flows->snapshot(); check(flow && !flow->counters.active && flow->counters.observed==18u && flow->counters.unclassified==0u && flow->rows.size()==3u);
                        for (const auto& row:flow->rows) check((row.key.vlan==30u || row.key.vlan==0u) && row.ab.count.packets==3u && row.ba.count.packets==3u);
                        std::cout << "Worker flow aggregation: three isolated dual-stack/VLAN address pairs: PASS\n";
                        std::cout << "Worker live index: 18 authorized observations; 12 tagged; wrong tag excluded: PASS\n";
                        capture.stop(); std::cout << "Inline tagged dual-stack and additional untagged subnet, unauthorized tag excluded: PASS\n"; return 0;
                    }
                }
                QThread::msleep(10); continue;
            }
            check(traffic.non_host_inbound <= 3 && traffic.non_host_outbound <= 3);
            if (traffic.non_host_inbound == 3 && traffic.non_host_outbound == 3) {
                if (matched_at < 0) matched_at = elapsed.elapsed();
                if (elapsed.elapsed() - matched_at >= 500) {
                    check(traffic.non_host_packets == 6 && traffic.protocols[2].packets == 6);
                    check(traffic.ipv6_total.packets==(expect_ipv6?6u:0u));
                    check(capture.quiesce(error)); check(capture.queue_stats().admitted==0u && capture.queue_stats().dropped==0u);
                    const auto page=live->snapshot(); check(page && !page->active && page->received==6u && page->rows.size()==6u && page->invalid==0u);
                    const auto flow=flows->snapshot(); check(flow && !flow->counters.active && flow->counters.observed==6u && flow->rows.size()==1u && flow->rows[0].ab.count.packets==3u && flow->rows[0].ba.count.packets==3u);
                    std::cout << "Worker bidirectional flow without recording: PASS\n";
                    std::cout << "Worker live index with raw recording disabled: six observations: PASS\n";
                    capture.stop(); std::cout << (expect_ipv6?"Inline IPv6 single-port bidirectional capture, six observations: PASS\n":"Inline single-port bidirectional capture, six observations: PASS\n"); return 0;
                }
            }
        }
        QThread::msleep(10);
    }
    std::cerr << "Inline fixture timed out\n"; return 1;
}
#endif
int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    ks::install_network_proxy_policy();
#ifdef Q_OS_LINUX
    if (argc == 2 && (app.arguments().at(1) == QStringLiteral("--inline-fixture") || app.arguments().at(1) == QStringLiteral("--inline-loss-fixture") || app.arguments().at(1) == QStringLiteral("--inline-ipv6-fixture") || app.arguments().at(1) == QStringLiteral("--inline-vlan-fixture") || app.arguments().at(1) == QStringLiteral("--inline-dns-fixture") || app.arguments().at(1) == QStringLiteral("--inline-detection-fixture")))
        return inline_fixture(app.arguments().at(1) == QStringLiteral("--inline-loss-fixture"), app.arguments().at(1) == QStringLiteral("--inline-ipv6-fixture"), app.arguments().at(1) == QStringLiteral("--inline-vlan-fixture") || app.arguments().at(1) == QStringLiteral("--inline-dns-fixture") || app.arguments().at(1) == QStringLiteral("--inline-detection-fixture"), app.arguments().at(1) == QStringLiteral("--inline-dns-fixture"), app.arguments().at(1) == QStringLiteral("--inline-detection-fixture"));
#endif
    {
        ks::CaptureWorker worker; QString error;
        const ks::Lan invalid_lan{QStringLiteral("invalid-worker-fixture"),QString{},QString{},0,*ks::Scope::create(*ks::parse_ipv4("192.168.1.2"),24)};
        check(!worker.start(invalid_lan,false,error) && !worker.active() && !error.isEmpty());
        check(!worker.start(invalid_lan,false,error) && !worker.active() && !error.isEmpty());
        check(worker.quiesce(error)); worker.stop();
        check(worker.queue_stats().items==0u && worker.elapsed_ms()==0u);
        std::cout << "Capture worker refused invalid scope, restart and idempotent stop: PASS\n";
    }
    const ks::MonitorInterface invalid{QString{}, QString{}, 0};
    const ks::Lan synthetic{QStringLiteral("fixture"), QStringLiteral("fixture"), QString{}, 0, *ks::Scope::create(*ks::parse_ipv4("192.168.1.2"),24)};
    check(!ks::monitor_interface_available(synthetic, invalid));
    check(ks::inline_bridge_choices(synthetic).empty());
    check(!ks::inline_bridge_available(synthetic, {invalid, invalid}));
    for (const auto& lan : ks::available_lans()) {
        check(!ks::monitor_interface_available(lan, {lan.name,lan.mac,lan.index}));
        check(!ks::monitor_interface_available(lan, invalid));
        ks::Capture refused; QString error;
        check(!refused.start(lan, true, error, false, {}, ks::InlineBridge{invalid, invalid}) && !refused.active() && !error.isEmpty());
        check(!refused.start(lan, true, error, false, invalid) && !refused.active() && !error.isEmpty());
    }
    std::cout << "Dedicated monitor source refuses invalid and management identities: PASS\nInline bridge invalid topology refusal: PASS\n";
    // The anonymous TCP query is the QSslSocket inner bind path; the
    // non-loopback documentation address checks policy without any traffic.
    const auto direct = [](const QNetworkProxyQuery& query) {
        const auto proxies = QNetworkProxyFactory::proxyForQuery(query);
        check(proxies.size() == 1 && proxies.front().type() == QNetworkProxy::NoProxy);
    };
    direct(QNetworkProxyQuery(QString(), 0, QString(), QNetworkProxyQuery::TcpSocket));
    direct(QNetworkProxyQuery(QStringLiteral("192.0.2.1"), 443, QStringLiteral("https"), QNetworkProxyQuery::TcpSocket));
    direct(QNetworkProxyQuery(QStringLiteral("192.0.2.1"), 5353, QString(), QNetworkProxyQuery::UdpSocket));
    std::cout << "Direct raw socket proxy policy: PASS\n";
    QTcpServer server;
    check(server.listen(QHostAddress::LocalHost, 0));
    const auto port = server.serverPort();
    check(probe(port) == ks::Outcome::open);
    server.close();
    check(probe(port) == ks::Outcome::refused);
    // Only loopback; no LAN transmissions or privilege escalation.
    QTcpServer banner_server;
    check(banner_server.listen(QHostAddress::LocalHost, 0));
    QObject::connect(&banner_server,&QTcpServer::newConnection,&app,[&] {
        auto* peer=banner_server.nextPendingConnection();
        peer->write("SSH-2.0-OpenSSH_9.2p1 fixture\r\n");
        peer->disconnectFromHost();
    });
    QEventLoop banner_loop; QTimer banner_timeout; banner_timeout.setSingleShot(true);
    QObject::connect(&banner_timeout,&QTimer::timeout,&banner_loop,&QEventLoop::quit);
    ks::ServiceProbe service; std::optional<ks::ServiceObservation> evidence;
    banner_timeout.start(3000);
    service.start(QHostAddress::LocalHost,QHostAddress::LocalHost,banner_server.serverPort(),[&](ks::ServiceObservation value){evidence=std::move(value); banner_loop.quit();});
    if(!evidence) banner_loop.exec();
    check(evidence&&evidence->outcome==ks::Outcome::open&&evidence->service.product==ks::identity::Product{"openbsd","openssh","9.2p1"});
    banner_timeout.stop();
    // Cancel while a connection may be pending. Its result must never escape.
    bool called=false; service.start(QHostAddress::LocalHost,QHostAddress::LocalHost,banner_server.serverPort(),[&](ks::ServiceObservation){called=true;});
    service.cancel(); QCoreApplication::processEvents(); check(!called);
    ks::LocalNameProbe name; bool refused=false;
    name.start(QHostAddress::LocalHost,0x7f000001u,0,[&](ks::NameEvidence result){refused=result.name.isEmpty();},[]{return false;});
    check(refused);
    ks::ServiceBrowse browse; bool denied=false;
    browse.start(QHostAddress::LocalHost,0x7f000001u,0,[&](QStringList rows,bool complete){denied=rows.isEmpty()&&!complete;},[]{return false;});
    check(denied); browse.cancel();
    std::cout << "Actual loopback server greeting, cancellation and refused name scope: PASS\n";
    tls_regression();
    ks::Scanner scanner;
    check(!scanner.start(ks::Lan{}));
    check(!scanner.running());
    std::cout << "Actual loopback TCP response/refusal and invalid scope: PASS\n";
}
