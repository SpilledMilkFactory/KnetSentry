// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "event_explorer.hpp"
#include "storage_db.hpp"
#include <optional>
namespace ks::explorer {
struct Input { Source source; std::string path,label; bool available{}; };
struct Coverage { std::string label,status; std::size_t examined{}; bool partial{}; std::optional<Source> source{}; };
struct Search { std::vector<Event> rows; std::vector<Coverage> coverage; bool cancelled{}; };
struct Request {
    Filter filter; std::vector<Input> inputs;
    std::vector<Event> temporary; std::vector<Coverage> temporary_coverage;
    RulePolicy policy; std::int64_t now{},cutoff{};
};
bool safe_file(const std::string& path,bool& missing);
Search search(const Request&,const std::atomic_bool& stop);
// Compare both origin and normalized content; never substitute another row.
inline const Event* exact(const std::vector<Event>& rows,const Event& target){
    for(const auto& row:rows)if(key(row)==key(target)&&events::json(row)==events::json(target))return &row;
    return nullptr;
}
}
