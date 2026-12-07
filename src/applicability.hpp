// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "identity_core.hpp"
#include <atomic>
namespace ks::cve {
struct Candidate {
    std::string id, score, criteria;
    bool version_match{}; // false: manual review only, not a positive applicability result
};
struct Assessment {
    std::vector<Candidate> rows;
    std::int64_t next{};
    unsigned examined{};
    bool more{};
    std::string error;
};
// Read-only bounded scan; continue from next rowid against the same catalog and product.
Assessment assess(const std::string& path, const identity::Product& product, std::int64_t after = 0, const std::atomic_bool* stop = nullptr);
}
