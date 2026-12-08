// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "cve_db.hpp"
namespace ks::cpe_match {
// Official NVD Match Criteria API 2.0 research records, independent of applicability.
cve::Import import_page(const std::string& path,const std::string& json,std::int64_t expected_start=-1,int expected_limit=500);
cve::Search search(const std::string& path,const std::string& term,const std::string& after={});
// Bounded read-only cross-reference of source pairs against the separately stored dictionary.
std::string dictionary_context(const std::string& record,const std::string& dictionary_path);
std::string detail(const std::string& path,const std::string& id,std::string& error);
}
