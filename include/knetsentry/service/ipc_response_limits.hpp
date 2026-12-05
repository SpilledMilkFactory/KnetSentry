// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once

#include "knetsentry/service/agent_roster.hpp"
#include "knetsentry/service/alert_query.hpp"
#include "knetsentry/service/event_query.hpp"
#include "knetsentry/service/health.hpp"
#include <algorithm>

namespace knetsentry::service {
// Absolute transport ceiling, not permission to exceed an operation's own
// response limit. Includes the fixed operational (512) and volume replies.
inline constexpr std::size_t max_ipc_response_size = std::max<std::size_t>({
    max_roster_response_size, max_alert_response, max_event_response,
    max_health_response_size, 512});
} // namespace knetsentry::service
