// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
namespace ks::cve {
inline constexpr std::size_t max_page_bytes = 16 * 1024 * 1024;
inline constexpr int page_size = 100;
struct Record {
    std::string id, published, modified, status, description, score;
};
struct Import {
    std::string error;
    int received{}, changed{};
    std::int64_t next{}, total{};
};
struct Search {
    std::string error;
    std::vector<Record> rows;
    bool more{};
    std::int64_t count{};
};
Import import_page(const std::string& path, const std::string& json, std::int64_t expected_start = -1, int expected_limit = 2000);
Search search(const std::string& path, const std::string& term, const std::string& after = {});
// A catalog-local checkpoint, never inferred from the newest individual record.
struct SyncCheckpoint { std::string utc, error; };
SyncCheckpoint sync_checkpoint(const std::string& path, bool dictionary);
std::string save_sync_checkpoint(const std::string& path, bool dictionary, const std::string& utc);
struct Remediation { std::string text, error; };
// Read-only research for one retained CVE; never fetch or execute reference content.
Remediation remediation(const std::string& path, const std::string& id);
std::string detail(const std::string& path, const std::string& id, std::string& error);
}
