// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "local_log.hpp"
namespace ks::logs {
struct Stored {
    Record record;
    std::string scope, file_digest, record_digest;
    std::int64_t id{}, imported{}, file_bytes{};
    unsigned occurrence{};
};
struct Page { std::vector<Stored> rows; bool more{}; std::string error; };
struct ImportResult { unsigned added{}, duplicate{}; std::string error; };
ImportResult retain(const std::string& path,const std::vector<Stored>& rows,std::int64_t now);
Page read(const std::string& path,std::int64_t before,std::int64_t now);
bool prune(const std::string& path,std::int64_t now);
bool clear(const std::string& path);
bool valid(const Stored& row);
}
