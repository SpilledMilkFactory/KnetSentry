// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/agent/normalization.hpp>
#include <knetsentry/service/audit.hpp>
#include <knetsentry/storage/split_event_store.hpp>
#include <memory>

namespace knetsentry::service {
// Explicit session-only startup authority, no discovery or automatic rearm.
[[nodiscard]] std::optional<core::live_lan::Binding> parse_network_scope(std::string_view scope);
class ManagerNetwork final {
public:
    ManagerNetwork();
    ~ManagerNetwork();
    ManagerNetwork(const ManagerNetwork&) = delete;
    ManagerNetwork& operator=(const ManagerNetwork&) = delete;
    [[nodiscard]] bool start(std::string_view helper, const core::live_lan::Binding& scope,
        storage::SplitStoreOwner& store, AuditLog& audit) noexcept;
    // Serialized with the shared store owner. A withdrawn sensor is not rearmed.
    [[nodiscard]] bool step() noexcept;
    [[nodiscard]] bool stop() noexcept;
    [[nodiscard]] bool active() const noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    bool attempted_{};
};
} // namespace knetsentry::service
