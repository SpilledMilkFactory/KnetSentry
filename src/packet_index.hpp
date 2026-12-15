// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "ip_address.hpp"
#include <atomic>
#include <filesystem>
#include <limits>
namespace ks {
// Completed classic Ethernet PCAP segments only. No application payload is indexed.
struct IndexedPacket {
    std::int64_t id{}, time_us{}, ordinal{};
    Address source{}, destination{};
    unsigned protocol{}, ip_bytes{}, captured_bytes{}, wire_bytes{};
    std::optional<unsigned> source_port, destination_port;
    std::string segment;
    unsigned vlan{};
};
struct ImportResult { std::uint64_t indexed{}, skipped{}; };
enum class ImportStatus { imported, already, invalid, unavailable, cancelled };
enum class SegmentStatus { absent, present, unavailable };
SegmentStatus segment_status(const std::string& db, const std::string& segment, std::string& error);
ImportStatus import_capture(const std::filesystem::path& file, const std::string& segment,
                            const std::string& db, std::int64_t cutoff_us,
                            const std::atomic_bool& stop, ImportResult& result, std::string& error);
struct PacketQuery {
    std::optional<Address> address;
    std::optional<unsigned> protocol, port, vlan;
    std::int64_t before{std::numeric_limits<std::int64_t>::max()}, cutoff_us{};
    std::optional<std::int64_t> through_us{};
};
// One bounded page, newest insertion IDs first; IDs are shard-local.
std::optional<std::vector<IndexedPacket>> query_packets(const std::string& db, const PacketQuery& query, std::string& error);
// Delete expired rows in transactions of at most 4096; keep segment markers to prevent reimport.
bool prune_packets(const std::string& db, std::int64_t cutoff_us, std::string& error, const std::atomic_bool* stop = nullptr);
}
