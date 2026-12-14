// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <atomic>
#include <cstddef>
#include <string>
#include <vector>
#include <functional>
#include <string_view>
namespace ks::attack {
inline constexpr std::size_t max_bundle = 128u * 1024u * 1024u;
struct Import { std::string error, version; int count{}; };
struct Row { std::string id, external, type, name, description, state; };
struct Search { std::string error, version; int count{}; std::vector<Row> rows; bool more{}; };
// Replace one domain atomically; import every STIX object, including relationships.
Import import_bundle(const std::string& db, const std::string& file, const std::string& domain,
    const std::atomic_bool& stop, const std::string& expected_version = {},
    const std::function<void(std::string_view)>& consumed = {});
Search search(const std::string& db, const std::string& domain, const std::string& term,
    const std::string& type = {}, bool historical = false, const std::string& after = {});
std::string detail(const std::string& db, const std::string& domain, const std::string& id, std::string& error);
const char* license_text();
}
