// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "ip_address.hpp"
#include <sqlite3.h>
namespace ks {
// Legacy indexes could only store untagged frames. Read them without migration.
inline std::optional<bool> has_packet_vlan(sqlite3* db) {
    sqlite3_stmt* stmt=nullptr;
    if (sqlite3_prepare_v2(db,"PRAGMA table_info(packets)",-1,&stmt,nullptr)!=SQLITE_OK) return {};
    bool found=false, table=false; int rc;
    while ((rc=sqlite3_step(stmt))==SQLITE_ROW) {
        table=true; const auto* name=sqlite3_column_text(stmt,1);
        if (name && std::string_view(reinterpret_cast<const char*>(name))=="vlan") found=true;
    }
    sqlite3_finalize(stmt);
    if (rc!=SQLITE_DONE || !table) return {};
    return found;
}
inline std::optional<unsigned> read_vlan(sqlite3_stmt* stmt,int column) {
    if (sqlite3_column_type(stmt,column)!=SQLITE_INTEGER) return {};
    const auto v=sqlite3_column_int64(stmt,column);
    if (v<0 || v>4094) return {};
    return static_cast<unsigned>(v);
}
// SQLite's existing INTEGER affinity preserves IPv6 colon-separated TEXT.
// Require canonical encoding at the read boundary; reject arbitrary coercions.
inline bool bind_address(sqlite3_stmt* stmt,int column,const Address& address) {
    if (const auto* ip=std::get_if<Ip>(&address.value)) return sqlite3_bind_int64(stmt,column,*ip)==SQLITE_OK;
    const auto text=address_text(address);
    return sqlite3_bind_text(stmt,column,text.c_str(),static_cast<int>(text.size()),SQLITE_TRANSIENT)==SQLITE_OK;
}
inline std::optional<Address> read_address(sqlite3_stmt* stmt,int column) {
    const auto type=sqlite3_column_type(stmt,column);
    if (type==SQLITE_INTEGER) { const auto n=sqlite3_column_int64(stmt,column); if (n>=0 && n<=UINT32_MAX) return Address{static_cast<Ip>(n)}; }
    if (type==SQLITE_TEXT && sqlite3_column_bytes(stmt,column)==39) {
        const auto* text=sqlite3_column_text(stmt,column); if (!text) return {};
        const std::string_view value(reinterpret_cast<const char*>(text),39);
        if (const auto ip=parse_ipv6(value); ip && ipv6(*ip)==value) return Address{*ip};
    }
    return {};
}
}
