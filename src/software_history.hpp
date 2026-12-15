// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <atomic>
#include <cstddef>
#include <string>
#include <vector>
#include "ip_address.hpp"
#include "identity_core.hpp"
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
// Weak address-based historical association, never a device identity or vulnerability verdict.
struct ObservationAnchor { Address source, destination; unsigned vlan{}; std::int64_t at_ms{}; };
struct SoftwareAssociation { SoftwareRow row; std::string scoped_key, location; };
struct AssociationPage { std::vector<SoftwareAssociation> rows; bool partial{}; std::string error; };
inline constexpr std::size_t association_limit=20, association_volume_limit=8;
inline constexpr std::int64_t association_age_ms=30LL*86400000;
std::optional<std::int64_t> observation_time(std::int64_t started_ms,std::uint64_t elapsed_ms);
bool supported_association(const ObservationAnchor& anchor);
AssociationPage load_observation_candidates(const std::string& path,const ObservationAnchor& anchor,std::int64_t retention_cutoff);
struct ScopedSoftwareRow { SoftwareRow row; std::string scope; };
struct ExplorerSoftwarePage { std::vector<ScopedSoftwareRow> rows; bool more{}; std::string error; };
ExplorerSoftwarePage explore_software(const std::string& path,std::int64_t cutoff,std::int64_t through,const std::atomic_bool& stop);
bool prune_software(const std::string& path,std::int64_t cutoff,std::string& error);
}
