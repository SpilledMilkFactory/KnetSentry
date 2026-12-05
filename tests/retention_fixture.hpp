// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
#include <string>

namespace knetsentry::test_fixture {
// A legal journal cursor at the existing 1024-byte bound makes the encoded
// raw object larger than a typical NTFS resident MFT data attribute. The
// actual mounted fixture independently requires allocated data blocks.
inline std::string retention_cursor(std::size_t ordinal) {
    auto cursor = "cursor-" + std::to_string(ordinal) + '-';
    cursor.resize(1024, 'x');
    return cursor;
}
inline std::string retention_row(std::size_t ordinal, bool conflict = false) {
    return retention_cursor(ordinal) + (conflict ? "\t101\t50\t" : "\t100\t50\t") +
        std::string(32, 'a') + '\t' + std::string(32, 'b') + "\tssh.service\tssh-failed\n";
}
} // namespace knetsentry::test_fixture
