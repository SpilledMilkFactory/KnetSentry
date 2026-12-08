// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
namespace ks {
// One immutable observation; ids share an inspection UUID prefix.
struct SoftwareRow {
    std::int64_t at{};
    std::string id, address, source;
    int port{};
    std::string outcome, protocol, vendor, product, version, evidence;
};
struct SoftwareCursor { std::int64_t at{}; std::string id; };
inline constexpr std::size_t software_page_size=20;
struct SoftwareFilter { std::string vendor, product; };
struct SoftwarePage { std::vector<SoftwareRow> rows; bool more{}; std::string error; };
bool save_software(const std::string& path,const std::string& key,const std::vector<SoftwareRow>& rows,std::string& error);
SoftwarePage load_software(const std::string& path,const std::string& key,const SoftwareCursor& before,std::int64_t cutoff,const SoftwareFilter& filter = {});
bool prune_software(const std::string& path,std::int64_t cutoff,std::string& error);
}
