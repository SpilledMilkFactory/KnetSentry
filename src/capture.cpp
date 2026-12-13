// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "capture.hpp"
#include "inline_bridge.hpp"
#include <QFileInfo>
#include <algorithm>
#include <QByteArray>
#include <QNetworkInterface>
#ifdef KS_HAVE_PCAP
#include <pcap.h>
#endif

namespace ks {
std::vector<MonitorInterface> monitor_interfaces(const Lan& lan) {
    std::vector<MonitorInterface> result;
#ifdef Q_OS_LINUX
    for (const auto& iface : QNetworkInterface::allInterfaces()) {
        const auto flags = iface.flags();
        // An enslaved bridge port is not an independent mirror receiver.
        if (!bridge_interface_name(iface.name().toStdString()) || QFileInfo::exists(QStringLiteral("/sys/class/net/") + iface.name() + QStringLiteral("/master"))) continue;
        if (iface.name().isEmpty() || iface.index() <= 0 || iface.name() == lan.name || iface.index() == lan.index ||
            iface.type() != QNetworkInterface::Ethernet || !flags.testFlag(QNetworkInterface::IsUp) ||
            !flags.testFlag(QNetworkInterface::IsRunning) || flags.testFlag(QNetworkInterface::IsLoopBack) ||
            !normalize_mac(iface.hardwareAddress().toStdString())) continue;
        const auto entries = iface.addressEntries();
        if (std::any_of(entries.begin(), entries.end(), [](const QNetworkAddressEntry& entry) {
            const auto ip = entry.ip();
            return ip.protocol() != QAbstractSocket::IPv6Protocol || !ip.isLinkLocal();
        })) continue;
        result.push_back({iface.name(), iface.hardwareAddress(), iface.index()});
    }
    std::sort(result.begin(), result.end(), [](const MonitorInterface& a, const MonitorInterface& b) { return a.index < b.index; });
#else
    (void)lan;
#endif
    return result;
}
bool monitor_interface_available(const Lan& lan, const MonitorInterface& source) {
    const auto candidates = monitor_interfaces(lan);
    return std::find(candidates.begin(), candidates.end(), source) != candidates.end();
}
std::vector<InlineBridge> inline_bridge_choices(const Lan& lan) {
#ifdef Q_OS_LINUX
    if (!still_available(lan) || !normalize_mac(lan.mac.toStdString())) return {};
    const auto ports = inline_bridge_ports("/sys/class/net", lan.name.toStdString());
    if (!ports || !bridge_attribute_is(std::filesystem::path("/sys/class/net") / lan.name.toStdString() / "ifindex", std::to_string(lan.index))) return {};
    std::array<MonitorInterface, 2> identities;
    for (std::size_t i = 0; i < ports->size(); ++i) {
        const auto iface = QNetworkInterface::interfaceFromName(QString::fromStdString((*ports)[i]));
        const auto flags = iface.flags();
        if (!iface.isValid() || iface.index() <= 0 || iface.index() == lan.index ||
            !bridge_attribute_is(std::filesystem::path("/sys/class/net") / (*ports)[i] / "ifindex", std::to_string(iface.index())) ||
            iface.type() != QNetworkInterface::Ethernet || !flags.testFlag(QNetworkInterface::IsUp) ||
            !flags.testFlag(QNetworkInterface::IsRunning) || flags.testFlag(QNetworkInterface::IsLoopBack) ||
            !normalize_mac(iface.hardwareAddress().toStdString())) return {};
        const auto entries = iface.addressEntries();
        if (std::any_of(entries.begin(), entries.end(), [](const QNetworkAddressEntry& entry) {
            const auto ip = entry.ip();
            return ip.protocol() != QAbstractSocket::IPv6Protocol || !ip.isLinkLocal();
        })) return {};
        identities[i] = {iface.name(), iface.hardwareAddress(), iface.index()};
    }
    if (identities[0].index == identities[1].index) return {};
    return {{identities[0], identities[1]}, {identities[1], identities[0]}};
#else
    (void)lan;
    return {};
#endif
}
bool inline_bridge_available(const Lan& lan, const InlineBridge& topology) {
    const auto choices = inline_bridge_choices(lan);
    return std::find(choices.begin(), choices.end(), topology) != choices.end();
}
struct Capture::Backend {
#ifdef KS_HAVE_PCAP
    pcap_t* handle{};
    ~Backend() { if (handle) pcap_close(handle); }
#endif
};
Capture::Capture() = default;
Capture::~Capture() = default;
bool Capture::active() const { return static_cast<bool>(backend_); }
void Capture::stop() { backend_.reset(); monitor_.reset(); bridge_.reset(); traffic_.reset(lan_.scope); stats_ = {}; clock_.invalidate(); }
std::uint64_t Capture::elapsed_ms() const { return clock_.isValid() ? static_cast<std::uint64_t>(std::max<qint64>(0, clock_.elapsed())) : 0; }
bool Capture::start(const Lan& lan, bool promiscuous, QString& error, bool full_packets, const std::optional<MonitorInterface>& source, const std::optional<InlineBridge>& bridge, const std::vector<MonitorPrefix>& extra) {
    stop();
    if (!valid_monitor_prefixes(extra)) { error=QStringLiteral("Invalid additional monitoring prefixes."); return false; }
    if (!still_available(lan)) { error = QStringLiteral("Selected interface changed; refresh interfaces and approve again."); return false; }
    if (bridge && (source || !promiscuous || !inline_bridge_available(lan, *bridge))) {
        error = QStringLiteral("Inline bridge topology invalid or changed; approve a validated two-port bridge again."); return false;
    }
    if (source && (!promiscuous || !monitor_interface_available(lan, *source))) {
        error = QStringLiteral("Dedicated monitor interface unavailable or changed; refresh and approve again."); return false;
    }
#ifdef KS_HAVE_PCAP
    char errbuf[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* devices = nullptr;
    if (pcap_findalldevs(&devices, errbuf) != 0) { error = QString::fromLocal8Bit(errbuf); return false; }
    std::unique_ptr<pcap_if_t, decltype(&pcap_freealldevs)> device_list(devices, &pcap_freealldevs);
    const auto input = bridge ? std::optional<MonitorInterface>{bridge->gateway} : source;
    QByteArray name;
    unsigned matches = 0;
    for (auto* dev = devices; dev; dev = dev->next) {
        if (!dev->name) continue;
        if (input) {
            if (QString::fromLocal8Bit(dev->name) == input->name) { name = QByteArray(dev->name); ++matches; }
            continue;
        }
#ifndef Q_OS_WIN
        if (QString::fromLocal8Bit(dev->name) != lan.name) continue;
#endif
        for (auto* addr = dev->addresses; addr; addr = addr->next) {
            if (addr->addr && addr->addr->sa_family == AF_INET && QHostAddress(addr->addr) == QHostAddress(lan.scope.local)) {
                name = QByteArray(dev->name); ++matches; break;
            }
        }
    }
    if (matches != 1) { error = QStringLiteral("No unique capture interface matches the approved input. Check capture permissions and adapter support."); return false; }
    auto candidate = std::make_unique<Backend>();
    candidate->handle = pcap_create(name.constData(), errbuf);
    if (!candidate->handle) { error = QString::fromLocal8Bit(errbuf); return false; }
    auto* handle = candidate->handle;
    snaplen_ = full_packets ? 65535u : 96u;
    if (pcap_set_snaplen(handle, static_cast<int>(snaplen_)) != 0 || pcap_set_promisc(handle, promiscuous ? 1 : 0) != 0 ||
        pcap_set_timeout(handle, 100) != 0 || pcap_set_buffer_size(handle, 1024 * 1024) != 0) {
        error = QStringLiteral("Unable to configure bounded capture."); return false;
    }
    const int result = pcap_activate(handle);
    if (result != 0) { error = QString::fromLocal8Bit(pcap_statustostr(result)) + QStringLiteral(": ") + QString::fromLocal8Bit(pcap_geterr(handle)); return false; }
    if (pcap_datalink(handle) != DLT_EN10MB) { error = QStringLiteral("This version supports Ethernet-style IP capture only."); return false; }
    // Both original traffic directions arrive as ingress on a mirror/TAP receiver.
    // Do not observe locally transmitted frames on the dedicated input.
    if (source && pcap_setdirection(handle, PCAP_D_IN) != 0) {
        error = QStringLiteral("Dedicated capture requires ingress-only support: ") + QString::fromLocal8Bit(pcap_geterr(handle)); return false;
    }
    // Observe only the gateway-facing member, in both directions. Do not also
    // capture the bridge master or other member, which would duplicate forwarding.
    if (bridge && pcap_setdirection(handle, PCAP_D_INOUT) != 0) {
        error = QStringLiteral("Inline capture requires bidirectional support: ") + QString::fromLocal8Bit(pcap_geterr(handle)); return false;
    }
    const auto filter = QByteArray::fromStdString(capture_filter(lan.scope,lan.ipv6_scopes,extra));
    if (filter.isEmpty()) { error = QStringLiteral("Invalid approved capture scope."); return false; }
    bpf_program program{};
    if (pcap_compile(handle, &program, filter.constData(), 1, PCAP_NETMASK_UNKNOWN) != 0) { error = QString::fromLocal8Bit(pcap_geterr(handle)); return false; }
    const int installed = pcap_setfilter(handle, &program); pcap_freecode(&program);
    if (installed != 0) { error = QString::fromLocal8Bit(pcap_geterr(handle)); return false; }
    if (pcap_setnonblock(handle, 1, errbuf) != 0) { error = QString::fromLocal8Bit(errbuf); return false; }
    if (!still_available(lan) || (source && !monitor_interface_available(lan, *source)) || (bridge && !inline_bridge_available(lan, *bridge))) { error = QStringLiteral("Interface changed during capture setup."); return false; }
    monitor_ = source; bridge_ = bridge;
    lan_ = lan; traffic_.reset(lan.scope,lan.ipv6_scopes,extra); stats_ = {}; last_ms_ = last_bytes_ = 0; clock_.start();
    backend_ = std::move(candidate); return true;
#else
    (void)promiscuous; (void)full_packets;
    error = QStringLiteral("This build has no libpcap capture backend. Discovery remains available."); return false;
#endif
}
bool Capture::poll(QString& error) {
    if (!active()) return false;
#ifdef KS_HAVE_PCAP
    const auto now = elapsed_ms();
    // Check the approved interface before consuming each batch.
    if (!still_available(lan_) || (monitor_ && !monitor_interface_available(lan_, *monitor_)) || (bridge_ && !inline_bridge_available(lan_, *bridge_))) {
        error = QStringLiteral("Approved LAN, dedicated input or inline bridge changed; fresh approval required."); return false;
    }
    if (flows) flows->expire(now);
    auto* handle = backend_->handle;
    const unsigned budget = snaplen_ > 96 ? 64u : 256u;
    QElapsedTimer work; work.start();
    unsigned processed = 0;
    for (; processed < budget; ++processed) {
        if (processed != 0 && work.elapsed() >= 8) break;
        pcap_pkthdr* header = nullptr; const u_char* data = nullptr;
        const int result = pcap_next_ex(handle, &header, &data);
        if (result == 0) break;
        if (result < 0) { error = QString::fromLocal8Bit(pcap_geterr(handle)); return false; }
        if (!header || !data || header->caplen > snaplen_) { ++stats_.rejected; continue; }
        const auto frame=std::span<const std::uint8_t>(data,header->caplen);
        bool accepted=false;
        const auto metadata_generation=metadata?metadata->consent_generation():0u;
        const bool extract=(metadata_generation&1u)!=0u;
        std::optional<TransportSlice> payload;
        if (const auto packet=ethernet_ipv4(frame,header->len,extract?&payload:nullptr)) {
            accepted=traffic_.observe(packet->packet,now);
            if (accepted && flows) flows->observe(*packet,now);
            if (accepted && detection) detection->observe(*packet,now);
            if (accepted && extract) metadata->observe(*packet,frame,payload,now,metadata_generation);
            if (accepted && live_index) live_index->observe(*packet,header->caplen,header->len,header->ts.tv_sec,header->ts.tv_usec);
        } else if (const auto packet6=ethernet_ipv6(frame,header->len,extract?&payload:nullptr)) {
            accepted=traffic_.observe6(packet6->packet);
            if (accepted && flows) flows->observe(*packet6,now);
            if (accepted && detection) detection->observe(*packet6,now);
            if (accepted && extract) metadata->observe(*packet6,frame,payload,now,metadata_generation);
            if (accepted && live_index) live_index->observe(*packet6,header->caplen,header->len,header->ts.tv_sec,header->ts.tv_usec);
        }
        if (!accepted) ++stats_.rejected;
        else if (recorded) {
            if (header->ts.tv_sec >= 0 && static_cast<std::uint64_t>(header->ts.tv_sec) <= 0xffffffffULL && header->ts.tv_usec >= 0 && header->ts.tv_usec < 1000000)
                recorded(QByteArray(reinterpret_cast<const char*>(data), static_cast<qsizetype>(header->caplen)), header->len, static_cast<quint32>(header->ts.tv_sec), static_cast<quint32>(header->ts.tv_usec));
            else ++stats_.invalid_recording_metadata;
        }
    }
    stats_.batch_limited = processed == budget || (processed != 0 && work.elapsed() >= 8);
    if (stats_.batch_limited) ++stats_.full_batches;
    if (now - last_ms_ >= 1000) {
        traffic_.expire_links(now);
        stats_.bits_per_second = static_cast<double>(traffic_.bytes() - last_bytes_) * 8000.0 / static_cast<double>(now - last_ms_);
        stats_.rate_available = true; last_ms_ = now; last_bytes_ = traffic_.bytes();
        pcap_stat counters{};
        if (pcap_stats(handle, &counters) == 0) { stats_.kernel_drops = counters.ps_drop; stats_.kernel_received=counters.ps_recv; stats_.interface_drops=counters.ps_ifdrop; stats_.counter_sample_ms=now; }
        else { stats_.kernel_drops.reset(); stats_.kernel_received.reset(); stats_.interface_drops.reset(); }
    }
    return true;
#else
    (void)error; return false;
#endif
}
}
