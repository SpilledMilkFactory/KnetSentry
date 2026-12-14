// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "ip_address.hpp"
#include <limits>
namespace ks { struct FlowRecord; }
namespace ks::assets {
// A scope is an exact, opaque acquisition-context key; never a device ID.
enum class Kind { neighbor=1, local_os, dhcp, tcp_response, flow, software };
inline constexpr std::size_t row_limit=4096, batch_limit=1024, page_limit=200;
inline constexpr std::int64_t max_time=253402300799999LL;
inline constexpr std::int64_t age_ms=30LL*86400000, hint_ms=300000;
struct Observation {
    std::string scope, address, mac, peer, reference;
    Kind kind{};
    unsigned vlan{}, protocol{}, directions{}; // flow: canonical A->B=1, B->A=2
    std::int64_t first{}, last{}, expiry{}; // UTC ms; DHCP expiry=0 is unspecified/infinite claim
    std::int64_t id{}; // local database key, not a packet ID
};
struct Query {
    std::string scope, address;
    std::optional<unsigned> vlan;
    std::int64_t at{}, now{}, before{}; // at is inclusive; before is exclusive row ID
    std::string mac; // exact normalized MAC filter; never an identity join
};
struct Page { std::vector<Observation> rows; bool more{}; std::string error; };
enum class Association { unsupported, no_recent_claim, single_claim, conflicting_claims, incomplete };
const char* title(Kind kind);
bool valid(const Observation& row);
std::optional<Observation> sampled_flow(const std::string& scope,const std::string& session,const FlowRecord& flow,std::int64_t started,std::int64_t now);
bool valid_query(const Query& filter);
bool prune(const std::string& path,std::int64_t now,std::string& error);
bool clear(const std::string& path,std::string& error);
bool append(const std::string& path,const std::vector<Observation>& rows,std::int64_t now,std::string& error);
Page query(const std::string& path,const Query& filter);
// Never returns verified identity. Requires exact scope, address, VLAN and time.
Association assess(const Page& page,const Query& filter);
}
