// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include <knetsentry/storage/event_store.hpp>
#include <knetsentry/storage/direct_object_store.hpp>
#include <knetsentry/storage/retention_policy.hpp>
#include <array>
#include <functional>
#include <memory>

namespace knetsentry::storage {
// Explicit approval snapshot supplied by a trusted service owner, not an
// authorization token. Mount identifiers are boot/namespace scoped.
struct LocationApproval {
    std::string path, boot_id;
    std::uint64_t mount_id{}, device{}, inode{}, filesystem_type{};
    std::array<int, 2> filesystem_id{};
    bool development_overlay{};
    bool operator==(const LocationApproval&) const = default;
};
[[nodiscard]] LocationApproval inspect_storage_location(const std::string& path,
    bool development_overlay = false);
// Explicit trusted-caller direct role inspection. Not a desktop approval;
// the caller must establish driver provenance and trusted native authority.
[[nodiscard]] LocationApproval inspect_direct_storage_location(const std::string& path,
    bool development_overlay = false);
struct SplitStorageConfig {
    LocationApproval raw, index;
    StoragePolicy policy{};
    std::uint64_t reserve_bytes{1024 * 1024};
    std::string expected_pair{}; // Administrator-pinned existing store identity; empty for KSA1.
    bool raw_generation_children{}, index_generation_children{}, head_reserve{}; // Only the volume owner may enable legacy direct-layout children.
    std::string expected_seal{}; // Catalog-bound immutable historical pair; never recover or admit new rows.
    // Explicit per-role native authority directories. Empty retains the native
    // backend. Configured owners derive these paths from trusted state and
    // bind the immutable media marker before reopening a generation.
    std::string raw_authority{}, index_authority{};
    std::string raw_media_binding{}, index_media_binding{};
    DirectObjectReference index_snapshot{}; // Catalog-bound independent index, not an expiry marker.
};
// Same-user storage uses private child directories for new pairs and reopens
// existing direct-layout pairs without migration. No external approval record.
[[nodiscard]] SplitStorageConfig personal_storage_locations(const std::string& raw,
    const std::string& index, bool development_overlay = false);
enum class SplitOpenMode { CreateNew, Existing, OpenOrCreate, ResumeInitial };
struct SplitCapacity {
    StorageUsage usage;
    bool raw_reserve_available{}, index_reserve_available{};
    bool admission_full{};
};
// Common serialized manager interface; both owners preserve raw-first ACKs.
// Trusted serialized inventory consumer only. A cursor may advance across
// append-only revisions only when all admitted rows are indexed. Index expiry
// invalidates the entire materialized view; it is never a retention exemption.
struct CatalogDelta {
    SearchPage page;
    std::uint64_t expired_indexes{};
    bool pending{};
};
class SplitStoreOwner {
public:
    virtual ~SplitStoreOwner() = default;
    [[nodiscard]] virtual ReadResult<SplitCapacity> capacity() const = 0;
    [[nodiscard]] virtual AppendResult append(const RawInput& input) = 0;
    [[nodiscard]] virtual IndexResult index(EventId id) = 0;
    [[nodiscard]] virtual SearchPage search(const SearchQuery& query) const = 0;
    [[nodiscard]] virtual CatalogDelta catalog_delta(EventId after) const { (void)after; return {}; }
    [[nodiscard]] virtual PendingPage pending(EventId after, std::optional<std::uint64_t> revision,
        std::size_t limit) const = 0;
};
// Bounded independent raw segment and SQLite projection. No implicit migration,
// deletion or desktop access.
class SplitEventStore final : public SplitStoreOwner {
public:
    explicit SplitEventStore(const SplitStorageConfig& config, SplitOpenMode mode);
    ~SplitEventStore() override;
    SplitEventStore(const SplitEventStore&) = delete;
    SplitEventStore& operator=(const SplitEventStore&) = delete;
    [[nodiscard]] std::string pair_id() const;
    [[nodiscard]] ReadResult<SplitCapacity> capacity() const override;
    [[nodiscard]] AppendResult append(const RawInput& input) override;
    // Recover an incomplete raw head, then inspect receipt identity without admitting a new row.
    [[nodiscard]] AppendResult probe_receipt(const RawInput& input);
    [[nodiscard]] IndexResult index(EventId id) override;
    [[nodiscard]] ReadResult<RawEvidence> raw(EventId id) const;
    [[nodiscard]] SearchPage search(const SearchQuery& query) const override;
    [[nodiscard]] CatalogDelta catalog_delta(EventId after) const override;
    [[nodiscard]] PendingPage pending(EventId after, std::optional<std::uint64_t> revision,
        std::size_t limit) const override;
private:
    friend class VolumeEventStore;
    void relocate_projection(const LocationApproval& destination, bool create, bool missing_index = false,
        const std::string& authority = {}, const std::string& binding = {});
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
// UX18 native candidate: one serialized owner, independent role selection,
// immutable paired generations. IDs are global within this manifest, not across
// unrelated installations. Explicit configured manager mode uses this API.
struct VolumeTarget {
    std::size_t raw_slot{}, index_slot{};
    std::string raw_parent, index_parent;
};
// Generation-wide role holds. A zero revision is the implicit legacy state.
struct GenerationHoldState {
    std::uint64_t revision{};
    bool raw{}, index{};
    bool operator==(const GenerationHoldState&) const = default;
};
// Opaque trusted-owner reference identifiers; not credentials or endpoint inputs.
struct ProtectedReference {
    std::string id;
    unsigned roles{}; // 1 raw, 2 index, 3 both.
    bool operator==(const ProtectedReference&) const = default;
};
struct ProtectedReferenceState {
    std::uint64_t revision{};
    std::vector<ProtectedReference> references{};
    bool operator==(const ProtectedReferenceState&) const = default;
};
inline constexpr std::size_t generation_reference_limit = 64;
// Durable age-policy decision, not physical reclamation permission. Zero roles
// is an explicit cancellation; revision never rolls back. Policy and protection
// snapshots must still match at execution, which is not enabled by UX20-B.
struct ExpirationAuthority {
    std::uint64_t revision{};
    unsigned roles{};
    std::uint64_t assessed_ms{}, raw_age_ms{}, index_age_ms{}, hold_revision{}, reference_revision{}, policy_revision{};
    bool operator==(const ExpirationAuthority&) const = default;
};
// Committed deletion inventory digests and monotonic availability state.
struct ReclamationState {
    unsigned pending{}, expired{};
    std::string raw_plan{}, index_plan{};
    std::uint64_t oldest_ms{}, newest_ms{};
    bool operator==(const ReclamationState&) const = default;
};
struct VolumeGeneration {
    std::size_t raw_slot{}, index_slot{};
    std::string raw_path, index_path, pair;
    std::string raw_binding{}, index_binding{}; // Stable filesystem/inode binding, not a boot-scoped mount ID.
    std::string seal{}; // Complete raw head and fully verified projection, bound to both directories.
    std::string receipt_root{}; // Cumulative sealed receipt trie; "-" denotes a verified empty prefix.
    std::uint64_t receipt_count{}; // Cumulative number of sealed raw records represented by receipt_root.
    std::string commitment_root{}; // Verified per-generation V2 receipt backfill; "-" is empty.
    GenerationHoldState holds{};
    ProtectedReferenceState protection{};
    ExpirationAuthority expiration{};
    DirectObjectReference index_snapshot{};
    ReclamationState reclamation{};
    bool operator==(const VolumeGeneration&) const = default;
};
struct VolumeHandoff {
    std::optional<std::size_t> raw, index;
    bool operator==(const VolumeHandoff&) const = default;
};
struct VolumeTransition {
    std::size_t raw{}, index{};
    bool operator==(const VolumeTransition&) const = default;
};
// UX20-A: observation only, never an authorization to reclaim evidence.
// Zero ages disable the corresponding assessment; received time is trusted
// receiver time, not event-source time. Ordinals are zero-based.
struct RetentionAgePolicy {
    std::uint64_t raw_age_ms{}, index_age_ms{}, revision{}; // Nonzero trusted policy epoch for durable decisions.
};
struct GenerationRetentionAssessment {
    std::size_t ordinal{}, records{};
    std::string manifest, pair, seal;
    std::uint64_t oldest_received_ms{}, newest_received_ms{};
    bool raw_age_elapsed{}, index_age_elapsed{};
    GenerationHoldState holds{}; // Age observations do not override these holds.
    ProtectedReferenceState protection{};
    bool raw_protected{}, index_protected{}; // Union of explicit holds and references.
    ExpirationAuthority expiration{};
    ReclamationState reclamation{};
    unsigned current_expiration_roles{}; // Verified decision only, never permission to unlink.
};
// A catalog-bound receipt comparison only. Never an ACK, admission result,
// proof of current media availability, or authorization to expire evidence.
struct SealedReceiptProof {
    EventId id{};
    bool matches{};
};
// Independent index proof scoped to one manifest and generation. No raw
// availability assertion; only durable reclamation state can establish expiry.
struct SealedIndexPage {
    SearchPage page;
    std::string manifest, pair, seal;
    std::size_t ordinal{};
};
// One scheduled operation; no implicit catch-up or unrestricted history scan.
struct RetentionCycleResult {
    StoreStatus status{StoreStatus::Unavailable};
    unsigned reclaimed{};
    bool rotated{};
};
class VolumeEventStore final : public SplitStoreOwner {
public:
    // New manifest explicitly adopts a verified existing pair. Existing opens
    // never initialize a replacement for missing historical evidence.
    VolumeEventStore(const std::string& state_directory, SplitStorageConfig initial,
        std::size_t raw_slot = 0, std::size_t index_slot = 0);
    VolumeEventStore(const std::string& state_directory, StoragePolicy policy,
        std::uint64_t reserve_bytes, bool development_overlay = false);
    // Explicit manager mode: initialize only on request; otherwise reopen only.
    // Discover direct classes only on explicitly configured paths; committed
    // pins retain their original backend across unavailable-media restarts.
    VolumeEventStore(const std::string& state_directory, std::vector<std::string> raw_pool,
        std::vector<std::string> index_pool, bool initialize, StoragePolicy policy = {},
        std::uint64_t reserve_bytes = 1024 * 1024, bool development_overlay = false,
        std::vector<std::string> direct_parents = {}, bool discover_direct = false);
    ~VolumeEventStore() override;
    VolumeEventStore(const VolumeEventStore&) = delete;
    VolumeEventStore& operator=(const VolumeEventStore&) = delete;
    [[nodiscard]] std::string manifest_id() const;
    // Serialized manager recovery. Missing evidence never becomes an empty store.
    [[nodiscard]] StoreStatus recover_locations();
    // Same serialized recovery cycle: reuse verified sealed history for capacity.
    [[nodiscard]] ReadResult<SplitCapacity> recover_capacity(StoreStatus& recovery);
    // Serialized routine manager maintenance. Audit a bounded historical slice;
    // explicit recovery and complete-history operations retain full validation.
    // A nonzero next_pending identifies a verified active-generation row only.
    [[nodiscard]] ReadResult<SplitCapacity> maintain_capacity(StoreStatus& recovery, EventId& next_pending);
    [[nodiscard]] VolumeGeneration active() const;
    // The serialized manager supplies a trusted policy/time and a durable audit
    // gate. Cursor advances across history; no raw/index deletion without UX20-D.
    [[nodiscard]] RetentionCycleResult maintain_retention(std::size_t& cursor,
        std::uint64_t now_ms, const OperationalRetentionPolicy& policy,
        const std::function<bool()>& authorize);
    // Verify one sealed configured generation without recovery or deletion.
    // The result is not a persistent plan, hold check, or global history audit.
    [[nodiscard]] ReadResult<GenerationRetentionAssessment> assess_retention_age(
        std::size_t ordinal, std::uint64_t now_ms, RetentionAgePolicy ages) const;
    // Serialized explicit migration of one sealed generation; no expiry or ACK.
    [[nodiscard]] StoreStatus backfill_sealed_receipts(std::size_t ordinal);
    // Explicit trusted-owner compare-and-set of generation-wide protection.
    // No expiry or removal authority; no endpoint or IPC access.
    [[nodiscard]] StoreStatus set_generation_holds(std::size_t ordinal,
        std::uint64_t expected_revision, bool raw, bool index);
    // One trusted-owner reference update, revision checked. Zero roles removes
    // only that reference. Capacity refusal never evicts protection. No expiry.
    [[nodiscard]] StoreStatus set_protected_reference(std::size_t ordinal,
        std::uint64_t expected_revision, std::string_view reference, unsigned roles);
    // Trusted serialized owner only. The caller must provide the currently
    // authorized policy and trusted receiver-clock snapshot. Zero roles cancels.
    [[nodiscard]] StoreStatus set_expiration_authority(std::size_t ordinal,
        std::uint64_t expected_revision, std::uint64_t expected_hold_revision,
        std::uint64_t expected_reference_revision, unsigned roles,
        std::uint64_t now_ms, RetentionAgePolicy ages);
    // Explicit serialized local reclamation. Revalidate the committed decision
    // against the current trusted policy before durable intent and unlink.
    [[nodiscard]] StoreStatus reclaim_generation(std::size_t ordinal,
        std::uint64_t expected_revision, unsigned roles, std::uint64_t now_ms, RetentionAgePolicy ages);
    // Explicit idempotent migration of a verified historical index.
    [[nodiscard]] StoreStatus prepare_sealed_index(std::size_t ordinal);
    // Index-only query scoped to this manifest and ordinal, with global IDs.
    // Never proves raw availability or expiry and never authorizes an ACK.
    [[nodiscard]] ReadResult<SealedIndexPage> search_sealed_index(std::size_t ordinal,
        const SearchQuery& query) const;
    // Inspect only the sealed historical prefix; unmigrated V1 leaves are unavailable.
    [[nodiscard]] ReadResult<SealedReceiptProof> inspect_sealed_receipt(const RawInput& input) const;
    [[nodiscard]] std::optional<VolumeHandoff> handoff() const;
    [[nodiscard]] StoreStatus set_handoff(std::optional<VolumeHandoff> request);
    [[nodiscard]] std::vector<VolumeTransition> transitions(std::size_t after, std::size_t limit) const;
    [[nodiscard]] std::size_t transition_count() const;
    [[nodiscard]] ReadResult<SplitCapacity> capacity() const override;
    [[nodiscard]] StoreStatus rotate_slots(std::size_t raw_slot, std::size_t index_slot);
    [[nodiscard]] StoreStatus rotate(const VolumeTarget& target);
    // Native capacity-driven admission; explicit ordered slot pools.
    [[nodiscard]] AppendResult append_with_overflow(const RawInput& input,
        const std::vector<std::string>& raw_pool, const std::vector<std::string>& index_pool);
    [[nodiscard]] AppendResult append(const RawInput& input) override;
    [[nodiscard]] IndexResult index(EventId id) override;
    [[nodiscard]] ReadResult<RawEvidence> raw(EventId id) const;
    [[nodiscard]] SearchPage search(const SearchQuery& query) const override;
    [[nodiscard]] CatalogDelta catalog_delta(EventId after) const override;
    [[nodiscard]] PendingPage pending(EventId after, std::optional<std::uint64_t> revision,
        std::size_t limit) const override;
    // Enumerate eligible slot numbers in wraparound order; caller must verify
    // real capacity and mount identity before selecting a target.
    [[nodiscard]] static std::vector<std::size_t> circular_order(std::size_t active,
        std::size_t count);
private:
    [[nodiscard]] SearchPage search_impl(const SearchQuery& query, CatalogDelta* catalog) const;
    [[nodiscard]] StoreStatus relocate_index(std::size_t slot, const std::string& parent, bool missing_index = false);
    [[nodiscard]] AppendResult append_direct(const RawInput& input);
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace knetsentry::storage
