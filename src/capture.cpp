// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "capture.hpp"
#include <algorithm>
#include <QByteArray>
#ifdef KS_HAVE_PCAP
#include <pcap.h>
#endif

namespace ks {
struct Capture::Backend {
#ifdef KS_HAVE_PCAP
    pcap_t* handle{};
    ~Backend() { if (handle) pcap_close(handle); }
#endif
};
Capture::Capture() = default;
Capture::~Capture() = default;
bool Capture::active() const { return static_cast<bool>(backend_); }
void Capture::stop() { backend_.reset(); traffic_.reset(lan_.scope); stats_ = {}; clock_.invalidate(); }
std::uint64_t Capture::elapsed_ms() const { return clock_.isValid() ? static_cast<std::uint64_t>(std::max<qint64>(0, clock_.elapsed())) : 0; }
bool Capture::start(const Lan& lan, bool promiscuous, QString& error, bool full_packets) {
    stop();
    if (!still_available(lan)) { error = QStringLiteral("Selected interface changed; refresh interfaces and approve again."); return false; }
#ifdef KS_HAVE_PCAP
    char errbuf[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* devices = nullptr;
    if (pcap_findalldevs(&devices, errbuf) != 0) { error = QString::fromLocal8Bit(errbuf); return false; }
    std::unique_ptr<pcap_if_t, decltype(&pcap_freealldevs)> device_list(devices, &pcap_freealldevs);
    QByteArray name;
    unsigned matches = 0;
    for (auto* dev = devices; dev; dev = dev->next) {
        if (!dev->name) continue;
#ifndef Q_OS_WIN
        if (QString::fromLocal8Bit(dev->name) != lan.name) continue;
#endif
        for (auto* addr = dev->addresses; addr; addr = addr->next) {
            if (addr->addr && addr->addr->sa_family == AF_INET && QHostAddress(addr->addr) == QHostAddress(lan.scope.local)) {
                name = QByteArray(dev->name); ++matches; break;
            }
        }
    }
    if (matches != 1) { error = QStringLiteral("No unique capture interface matches the selected IPv4 address. Check capture permissions and adapter support."); return false; }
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
    if (pcap_datalink(handle) != DLT_EN10MB) { error = QStringLiteral("This version supports Ethernet-style IPv4 capture only."); return false; }
    const auto filter = QByteArray::fromStdString(capture_filter(lan.scope));
    bpf_program program{};
    if (pcap_compile(handle, &program, filter.constData(), 1, PCAP_NETMASK_UNKNOWN) != 0) { error = QString::fromLocal8Bit(pcap_geterr(handle)); return false; }
    const int installed = pcap_setfilter(handle, &program); pcap_freecode(&program);
    if (installed != 0) { error = QString::fromLocal8Bit(pcap_geterr(handle)); return false; }
    if (pcap_setnonblock(handle, 1, errbuf) != 0) { error = QString::fromLocal8Bit(errbuf); return false; }
    if (!still_available(lan)) { error = QStringLiteral("Interface changed during capture setup."); return false; }
    lan_ = lan; traffic_.reset(lan.scope); stats_ = {}; last_ms_ = last_bytes_ = 0; clock_.start();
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
    if (!still_available(lan_)) { error = QStringLiteral("Capture stopped: selected interface changed."); stop(); return false; }
    auto* handle = backend_->handle;
    const unsigned budget = snaplen_ > 96 ? 64u : 256u;
    unsigned processed = 0;
    for (; processed < budget; ++processed) {
        pcap_pkthdr* header = nullptr; const u_char* data = nullptr;
        const int result = pcap_next_ex(handle, &header, &data);
        if (result == 0) break;
        if (result < 0) { error = QString::fromLocal8Bit(pcap_geterr(handle)); stop(); return false; }
        if (!header || !data || header->caplen > snaplen_) { ++stats_.rejected; continue; }
        const auto packet = ipv4_packet(std::span<const std::uint8_t>(data, header->caplen), header->len, lan_.scope);
        if (!packet || !traffic_.observe(*packet, now)) ++stats_.rejected;
        else if (recorded && header->ts.tv_sec >= 0 && static_cast<std::uint64_t>(header->ts.tv_sec) <= 0xffffffffULL && header->ts.tv_usec >= 0 && header->ts.tv_usec < 1000000)
            recorded(QByteArray(reinterpret_cast<const char*>(data), static_cast<qsizetype>(header->caplen)), header->len, static_cast<quint32>(header->ts.tv_sec), static_cast<quint32>(header->ts.tv_usec));
    }
    if (processed == budget) ++stats_.full_batches;
    if (now - last_ms_ >= 1000) {
        traffic_.expire_links(now);
        stats_.bits_per_second = static_cast<double>(traffic_.bytes() - last_bytes_) * 8000.0 / static_cast<double>(now - last_ms_);
        stats_.rate_available = true; last_ms_ = now; last_bytes_ = traffic_.bytes();
        pcap_stat counters{};
        if (pcap_stats(handle, &counters) == 0) stats_.kernel_drops = counters.ps_drop;
        else stats_.kernel_drops.reset();
    }
    return true;
#else
    (void)error; return false;
#endif
}
}
