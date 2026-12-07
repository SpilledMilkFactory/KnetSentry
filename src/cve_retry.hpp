// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>
#include <cstdint>
namespace ks::cve {
inline constexpr int request_spacing_ms = 6500;
inline constexpr int inactivity_ms = 60000;
inline constexpr int request_deadline_ms = 120000;
inline constexpr int max_retries = 3;
inline constexpr int max_retry_after_seconds = 300;
struct RetryPlan { int count{}, delay_ms{}; };
constexpr bool transient_http(int http) noexcept {
    return http == 408 || http == 429 || http == 500 || http == 502 || http == 503 || http == 504;
}
// Retries are counted per uncommitted offset. An invalid or excessively long
// Retry-After value stops automatic recovery instead of retrying prematurely.
constexpr RetryPlan retry_plan(int used, int count, bool timeout, bool transient,
                               std::int64_t retry_after_seconds) noexcept {
    if (!transient || used < 0 || used >= max_retries || count < 1 ||
        retry_after_seconds < 0 || retry_after_seconds > max_retry_after_seconds) return {};
    const int delay = 15000 * (1 << used);
    return {timeout && count > 100 ? std::max(100, count / 2) : count,
            std::max(delay, static_cast<int>(retry_after_seconds) * 1000)};
}
}
