// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "cve_db.hpp"
#include "identity_core.hpp"
namespace ks::cpe {
// Shared NVD pagination/display DTOs: score contains the CPE name, description the title.
cve::Import import_page(const std::string& path,const std::string& json,std::int64_t expected_start=-1,int expected_limit=2000);
cve::Search search(const std::string& path,const std::string& term,const std::string& after={});
std::string detail(const std::string& path,const std::string& id,std::string& error);
// Only supported literal part/vendor/product; the dictionary never establishes a device version.
std::optional<identity::Product> selection(std::string_view name);
}
