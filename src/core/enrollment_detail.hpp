// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/core/enrollment.hpp>

namespace knetsentry::enrollment::detail {
// Internal transaction bridge. Caller owns an independently reopened directory
// descriptor and must retain its exclusive lock until the operation completes.
[[nodiscard]] Status lock_registry(int directory) noexcept;
[[nodiscard]] Lookup lookup_locked(int directory, const EndpointId& id) noexcept;
} // namespace knetsentry::enrollment::detail
