// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/storage/event_store.hpp>
#include <memory>

namespace knetsentry::storage {
// Reference to an immutable physical object. Only trusted local control state
// may select a reference; an object found by enumerating media is not committed.
struct DirectObjectReference {
    std::string name, sha256;
    std::size_t bytes{};
    bool operator==(const DirectObjectReference&) const = default;
};
// Building block for a future direct-directory owner. This is NOT a storage
// location approval, a durable receipt, or cross-remount identity verification.
// Caller must establish driver provenance and durable authority separately.
// One mount-scoped private directory lease; serialized calls only.
struct DirectMountIdentity {
    std::uint64_t device{}, inode{}, mount{}, filesystem_type{};
};
// Explicit scoped NFS qualification only. The caller must retain a unique
// authority token in trusted native state. No automatic adoption/takeover.
struct NfsQualification {
    std::string owner_token;
    bool initialize_claim{};
};
// Low-level persistent owner claim on an already verified private directory.
// This is not mount authorization or distributed fencing. The borrowed
// directory descriptor must outlive the claim; serialized calls only.
class NetworkOwnerClaim final {
public:
    NetworkOwnerClaim(int directory_fd, std::string token, bool initialize);
    ~NetworkOwnerClaim();
    NetworkOwnerClaim(const NetworkOwnerClaim&) = delete;
    NetworkOwnerClaim& operator=(const NetworkOwnerClaim&) = delete;
    [[nodiscard]] StoreStatus verify() const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
class DirectObjectDirectory final {
public:
    static constexpr std::size_t object_cap = StoragePolicy::page_ceiling * StoragePolicy::page_bytes;
    explicit DirectObjectDirectory(const std::string& path, std::optional<DirectMountIdentity> expected = {},
        std::optional<NfsQualification> nfs = {});
    ~DirectObjectDirectory();
    DirectObjectDirectory(const DirectObjectDirectory&) = delete;
    DirectObjectDirectory& operator=(const DirectObjectDirectory&) = delete;
    [[nodiscard]] ReadResult<DirectObjectReference> prepare(std::string_view data);
    [[nodiscard]] ReadResult<std::string> read(const DirectObjectReference& reference) const;
    [[nodiscard]] StoreStatus synchronize(const DirectObjectReference& reference) const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
// Native local authority for one bounded generation/role. Direct media holds
// immutable payloads; the native state commits logical references. Not yet
// connected to VolumeEventStore or desktop location selection.
class DirectObjectAuthority final {
public:
    static constexpr std::size_t entry_limit = StoragePolicy::record_ceiling + 4;
    DirectObjectAuthority(const std::string& state_path, const std::string& media_path,
        bool initialize, bool development_overlay = false, bool atomic_raw_role = false, bool recover_pending = true,
        std::optional<DirectMountIdentity> expected = {}, std::string expected_binding = {},
        std::optional<NfsQualification> nfs = {});
    ~DirectObjectAuthority();
    DirectObjectAuthority(const DirectObjectAuthority&) = delete;
    DirectObjectAuthority& operator=(const DirectObjectAuthority&) = delete;
    [[nodiscard]] std::uint64_t revision() const;
    [[nodiscard]] ReadResult<std::string> media_binding() const;
    [[nodiscard]] ReadResult<std::uint64_t> put(std::string_view logical, std::string_view data,
        std::uint64_t expected_revision);
    [[nodiscard]] ReadResult<std::string> read(std::string_view logical) const;
    [[nodiscard]] ReadResult<std::vector<std::string>> keys() const;
    [[nodiscard]] StoreStatus synchronize(std::string_view logical) const;
    // Atomically commit a new raw record and its replacement head in one
    // native authority revision. No media rename or partial receipt commit.
    [[nodiscard]] ReadResult<std::uint64_t> put_raw(std::string_view record,
        std::string_view data, std::string_view head, std::uint64_t expected_revision);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace knetsentry::storage
