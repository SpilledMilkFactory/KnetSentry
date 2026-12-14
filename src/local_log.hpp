// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
namespace ks::logs {
inline constexpr std::size_t file_limit=1024*1024, line_limit=2048, batch_limit=1000, row_limit=4096, page_limit=200;
inline constexpr std::int64_t age_ms=30LL*86400000, max_time=253402300799999LL;
enum class Format { syslog5424=1, syslog3164, endpoint };
enum class Kind { syslog=1, authentication, privilege, integrity };
enum class Outcome { unknown=0, success, failure, changed, unchanged };
struct Record {
    Format format{};
    Kind kind{};
    Outcome outcome{};
    int priority{-1};
    std::string reported, sender, application;
    std::optional<std::int64_t> event_ms;
    std::size_t line{};
};
struct Batch { std::vector<Record> rows; std::string error; std::size_t error_line{}; };
bool label_ok(std::string_view value);
bool valid(const Record& record);
Batch parse(std::string_view bytes,Format format);
const char* title(Format format);
const char* title(Kind kind);
const char* title(Outcome outcome);
}
