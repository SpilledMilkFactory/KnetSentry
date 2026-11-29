// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/core/asset_inventory.hpp>
#include "enrollment_detail.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <type_traits>

namespace knetsentry::assets {
namespace {
using E = enrollment::Status;
constexpr char pending[] = "assets.v1.pending";
constexpr char staging[] = "assets.v1.new";
constexpr std::array<unsigned char, 8> magic{'K', 'S', 'A', 'S', 'S', 'E', 'T', 1};
constexpr std::size_t record_size = magic.size() + enrollment::EndpointId{}.size() +
    identity::Fingerprint{}.size() + 16 + 3 * 64 + max_interfaces * 16 + 1;
static_assert(record_size == 393);
using Bytes = std::array<unsigned char, record_size>;
struct Stored { Record record{}; identity::Fingerprint pin{}; };
struct Fd {
    int value;
    explicit Fd(int fd) noexcept : value(fd) {}
    ~Fd() { if (value >= 0) { (void)close(value); } }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};
Status translate(E status) noexcept {
    switch (status) {
    case E::Ok: return Status::Ok;
    case E::Busy: return Status::Busy;
    case E::UnsafeStorage: return Status::Unsafe;
    case E::Corrupt: return Status::Corrupt;
    case E::Io: return Status::Io;
    case E::InvalidInput: return Status::Invalid;
    default: return Status::Denied;
    }
}
std::array<char, 43> filename(const enrollment::EndpointId& id) noexcept {
    std::array<char, 43> result{};
    constexpr std::string_view prefix = "asset.v1.";
    constexpr std::string_view hex = "0123456789abcdef";
    std::copy(prefix.begin(), prefix.end(), result.begin());
    std::size_t offset = prefix.size();
    for (const auto byte : id) {
        result.at(offset++) = hex.at(byte >> 4);
        result.at(offset++) = hex.at(byte & 15U);
    }
    return result;
}
bool safe_file(const struct stat& st) noexcept {
    return S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1 &&
        (st.st_mode & 07777) == 0600;
}
Status ready(int dir) noexcept {
    const auto status = translate(enrollment::detail::lock_registry(dir));
    if (status != Status::Ok) { return status; }
    for (const auto* name : {pending, staging}) {
        struct stat st{};
        if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0) { return Status::Corrupt; }
        if (errno != ENOENT) { return Status::Io; }
    }
    return Status::Ok;
}
template<std::size_t N> std::string_view view(const std::array<char, N>& field) noexcept {
    const auto end = std::find(field.begin(), field.end(), '\0');
    return {field.data(), static_cast<std::size_t>(end - field.begin())};
}
template<std::size_t N> bool valid_field(const std::array<char, N>& field, bool spaces) noexcept {
    const auto text = view(field);
    if (text.size() == N) { return false; }
    if (!std::all_of(field.begin() + static_cast<std::ptrdiff_t>(text.size()), field.end(),
        [](char c) { return c == '\0'; })) { return false; }
    return std::all_of(text.begin(), text.end(), [spaces](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || (spaces && c == ' ');
    });
}
bool valid(const Metadata& metadata) noexcept {
    if (!valid_field(metadata.hostname, false) || view(metadata.hostname).empty() ||
        !valid_field(metadata.os_name, true) || view(metadata.os_name).empty() ||
        !valid_field(metadata.os_version, true) || view(metadata.os_version).empty() ||
        (metadata.capabilities & ~capability_mask) != 0) { return false; }
    bool ended = false;
    for (std::size_t i = 0; i < metadata.interfaces.size(); ++i) {
        const auto& field = metadata.interfaces.at(i);
        if (!valid_field(field, false)) { return false; }
        if (view(field).empty()) { ended = true; continue; }
        if (ended || view(field) == "." || view(field) == "..") { return false; }
        for (std::size_t j = 0; j < i; ++j) {
            if (field == metadata.interfaces.at(j)) { return false; }
        }
    }
    return true;
}
// Validate syntax only. No DNS, routing, scope inference or address ownership.
bool valid_observation(const Observation& observation) noexcept {
    if (!valid_field(observation.hostname, false) || !valid_field(observation.interface, false) ||
        view(observation.interface) == "." || view(observation.interface) == "..") { return false; }
    const auto address = observation.address;
    if (address.empty()) { return true; }
    std::array<char, INET6_ADDRSTRLEN> text{};
    if (address.size() >= text.size() || address.find('\0') != std::string_view::npos) { return false; }
    std::copy(address.begin(), address.end(), text.begin());
    in_addr v4{};
    in6_addr v6{};
    return inet_pton(AF_INET, text.data(), &v4) == 1 || inet_pton(AF_INET6, text.data(), &v6) == 1;
}
bool permitted(const Metadata& metadata, std::span<const std::string_view> interfaces,
    unsigned char capabilities) noexcept {
    if (interfaces.size() > 64 || (capabilities & ~capability_mask) != 0 ||
        (metadata.capabilities & ~capabilities) != 0) { return false; }
    for (const auto& field : metadata.interfaces) {
        const auto name = view(field);
        if (!name.empty() && std::find(interfaces.begin(), interfaces.end(), name) == interfaces.end()) {
            return false;
        }
    }
    return true;
}
// Fixed-width versioned encoding; never persist object padding or native endian.
Bytes encode(const Stored& stored) noexcept {
    Bytes bytes{};
    std::size_t offset = 0;
    const auto append = [&](const auto& field) {
        for (const auto value : field) { bytes.at(offset++) = static_cast<unsigned char>(value); }
    };
    const auto number = [&](std::uint64_t value) {
        for (unsigned int i = 0; i < 8; ++i) {
            bytes.at(offset++) = static_cast<unsigned char>(value >> (56U - 8U * i));
        }
    };
    append(magic); append(stored.record.id); append(stored.pin);
    number(stored.record.sequence); number(stored.record.received_ms);
    const auto& metadata = stored.record.metadata;
    append(metadata.hostname); append(metadata.os_name); append(metadata.os_version);
    for (const auto& field : metadata.interfaces) { append(field); }
    bytes.at(offset) = metadata.capabilities;
    return bytes;
}
bool decode(const Bytes& bytes, Stored& stored) noexcept {
    if (!std::equal(magic.begin(), magic.end(), bytes.begin())) { return false; }
    std::size_t offset = magic.size();
    const auto extract = [&](auto& field) {
        for (auto& value : field) {
            using Value = typename std::remove_reference_t<decltype(field)>::value_type;
            value = static_cast<Value>(bytes.at(offset++));
        }
    };
    const auto number = [&]() {
        std::uint64_t value = 0;
        for (int i = 0; i < 8; ++i) { value = (value << 8) | bytes.at(offset++); }
        return value;
    };
    extract(stored.record.id); extract(stored.pin);
    stored.record.sequence = number(); stored.record.received_ms = number();
    auto& metadata = stored.record.metadata;
    extract(metadata.hostname); extract(metadata.os_name); extract(metadata.os_version);
    for (auto& field : metadata.interfaces) { extract(field); }
    metadata.capabilities = bytes.at(offset);
    return stored.record.sequence != 0 && stored.record.received_ms != 0 &&
        std::any_of(stored.pin.begin(), stored.pin.end(), [](unsigned char byte) { return byte != 0; }) && valid(metadata);
}
Status load(int dir, const enrollment::EndpointId& id, Stored& stored) noexcept {
    const auto name = filename(id);
    Fd file(openat(dir, name.data(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    if (file.value < 0) { return errno == ENOENT ? Status::Missing : Status::Unsafe; }
    struct stat st{};
    if (fstat(file.value, &st) != 0 || !safe_file(st)) { return Status::Unsafe; }
    Bytes bytes{};
    if (st.st_size != static_cast<off_t>(bytes.size())) { return Status::Corrupt; }
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const auto count = read(file.value, bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) { continue; }
        if (count <= 0) { return Status::Corrupt; }
        offset += static_cast<std::size_t>(count);
    }
    unsigned char extra{};
    if (read(file.value, &extra, 1) != 0 || !decode(bytes, stored) || stored.record.id != id) {
        return Status::Corrupt;
    }
    return Status::Ok;
}
Status publish(int dir, const Stored& stored) noexcept {
    Fd marker(openat(dir, pending, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (marker.value < 0 || fchmod(marker.value, 0600) != 0 || fsync(marker.value) != 0 ||
        fsync(dir) != 0) { return Status::Io; }
    Fd file(openat(dir, staging, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    struct stat st{};
    if (file.value < 0 || fchmod(file.value, 0600) != 0 || fstat(file.value, &st) != 0 ||
        !safe_file(st)) { return Status::Io; }
    const auto bytes = encode(stored);
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const auto count = write(file.value, bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) { continue; }
        if (count <= 0) { return Status::Io; }
        offset += static_cast<std::size_t>(count);
    }
    const auto name = filename(stored.record.id);
    if (fsync(file.value) != 0 || renameat(dir, staging, dir, name.data()) != 0 ||
        fsync(dir) != 0 || unlinkat(dir, pending, 0) != 0) { return Status::Io; }
    return fsync(dir) == 0 ? Status::Ok : Status::Io;
}
} // namespace

Status admit(int registry_directory, const enrollment::EndpointId& id, tls::Session& session,
    const Metadata& metadata, std::uint64_t sequence, std::uint64_t received_ms,
    std::span<const std::string_view> approved_interfaces, unsigned char approved_capabilities) noexcept {
    if (registry_directory < 0) { session.abort(); return Status::Unsafe; }
    Fd dir(openat(registry_directory, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (dir.value < 0) { session.abort(); return Status::Unsafe; }
    const auto ready_status = ready(dir.value);
    if (ready_status != Status::Ok) { session.abort(); return ready_status; }
    const auto approved = enrollment::detail::lookup_locked(dir.value, id);
    const auto proof = session.authenticated_agent();
    if (approved.status != E::Ok || !approved.pin || !proof || approved.pin != proof) {
        session.abort();
        return approved.status == E::Ok ? Status::Denied : translate(approved.status);
    }
    if (sequence == 0 || received_ms == 0 || !valid(metadata)) { return Status::Invalid; }
    if (!permitted(metadata, approved_interfaces, approved_capabilities)) { return Status::Denied; }
    Stored previous{};
    const auto loaded = load(dir.value, id, previous);
    if (loaded != Status::Missing && loaded != Status::Ok) { return loaded; }
    if (loaded == Status::Ok && previous.pin == *proof && sequence <= previous.record.sequence) {
        return Status::Stale;
    }
    if (session.authenticated_agent() != proof) { session.abort(); return Status::Denied; }
    return publish(dir.value, Stored{Record{id, metadata, sequence, received_ms}, *proof});
}
Result inspect(int registry_directory, const enrollment::EndpointId& id) noexcept {
    if (registry_directory < 0) { return {Status::Unsafe}; }
    Fd dir(openat(registry_directory, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (dir.value < 0) { return {Status::Unsafe}; }
    const auto ready_status = ready(dir.value);
    if (ready_status != Status::Ok) { return {ready_status}; }
    const auto approved = enrollment::detail::lookup_locked(dir.value, id);
    if (approved.status != E::Ok) { return {translate(approved.status)}; }
    if (!approved.pin) { return {Status::Corrupt}; }
    Stored stored{};
    const auto loaded = load(dir.value, id, stored);
    if (loaded != Status::Ok) { return {loaded}; }
    if (approved.pin != stored.pin) { return {Status::Missing}; }
    return {Status::Ok, stored.record};
}
Correlation correlate(const Observation& observation) noexcept {
    return {valid_observation(observation) ? Status::Ok : Status::Invalid};
}
Correlation correlate(int registry_directory, const enrollment::EndpointId& id,
    tls::Session& session, const Observation& observation) noexcept {
    if (registry_directory < 0) { session.abort(); return {Status::Unsafe}; }
    Fd dir(openat(registry_directory, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (dir.value < 0) { session.abort(); return {Status::Unsafe}; }
    const auto ready_status = ready(dir.value);
    if (ready_status != Status::Ok) { session.abort(); return {ready_status}; }
    const auto approved = enrollment::detail::lookup_locked(dir.value, id);
    const auto proof = session.authenticated_agent();
    if (approved.status != E::Ok || !approved.pin || !proof || approved.pin != proof) {
        session.abort();
        return {approved.status == E::Ok ? Status::Denied : translate(approved.status)};
    }
    if (!valid_observation(observation)) { return {Status::Invalid}; }
    Stored stored{};
    const auto loaded = load(dir.value, id, stored);
    if (loaded != Status::Missing && loaded != Status::Ok) { session.abort(); return {loaded}; }
    if (session.authenticated_agent() != proof) { session.abort(); return {Status::Denied}; }
    Correlation result{Status::Ok, Confidence::AuthenticatedIdentity, id};
    // A new key may identify the same enrolled endpoint, but cannot inherit
    // metadata from the retired credential. No historical attribution implied.
    if (loaded != Status::Ok || stored.pin != *proof) { return result; }
    result.inventory_available = true;
    result.hostname = view(observation.hostname).empty() ? Agreement::NotReported :
        observation.hostname == stored.record.metadata.hostname ? Agreement::Matches : Agreement::Differs;
    result.interface = view(observation.interface).empty() ? Agreement::NotReported :
        std::find(stored.record.metadata.interfaces.begin(), stored.record.metadata.interfaces.end(),
            observation.interface) != stored.record.metadata.interfaces.end() ? Agreement::Matches : Agreement::Differs;
    return result;
}
} // namespace knetsentry::assets
