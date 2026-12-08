// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "identity_core.hpp"
#include <atomic>
namespace ks::cve {
enum class ResearchMode { version_specific, product_only };
struct Candidate {
    std::string id, score, criteria;
    bool version_match{}; // false: manual review only, not a positive applicability result
    std::string details; // bounded source criteria, ranges, IDs and configuration context
};
struct Assessment {
    std::vector<Candidate> rows;
    std::int64_t next{};
    unsigned examined{};
    bool more{};
    bool indexed{};
    bool product_only{};
    std::string error;
};
// Derived catalog index. No source records are rewritten. Committed batches resume after cancellation.
// A nonzero max_batches is an optional bound on committed data batches, used by deterministic tests.
struct IndexBuild { std::uint64_t processed{}; bool ready{}; bool cancelled{}; std::string error; };
IndexBuild prepare_product_index(const std::string& path, const std::atomic_bool* stop = nullptr, std::atomic_uint64_t* progress = nullptr, unsigned max_batches = 0);
// Read-only bounded assessment; continue from next rowid against the same catalog and product.
// Use the index only when complete and current; otherwise scan the original records.
Assessment assess(const std::string& path, const identity::Product& product, std::int64_t after = 0, const std::atomic_bool* stop = nullptr, ResearchMode mode = ResearchMode::version_specific);
}
