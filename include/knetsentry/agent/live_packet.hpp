// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include "knetsentry/core/live_lan.hpp"
#include <array>
#include <cstddef>
#include <linux/filter.h>
#include <vector>

namespace knetsentry::agent::live_packet {
// Linux cooked IPv4 socket filter. Only the selected host's base header and
// TCP/UDP port bytes (or ICMP base IP header) may cross into user space.
[[nodiscard]] std::vector<sock_filter> header_filter(const core::live_lan::Binding& binding);
[[nodiscard]] bool lock_header_filter(int descriptor, const core::live_lan::Binding& binding, bool packet_socket);
// Wire format: five decimal counts, single spaces, one terminating newline.
using BatchLine = std::array<char, 96>;
[[nodiscard]] std::size_t format_batch(BatchLine& line, const std::array<unsigned, 5>& counts) noexcept;
// Irreversible x86-64 syscall allowlist after acquisition setup. Only the
// designated capture descriptor may receive; only stdout may write.
[[nodiscard]] bool confine(int descriptor) noexcept;
} // namespace knetsentry::agent::live_packet
