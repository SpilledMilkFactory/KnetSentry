// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "knetsentry/service/health_client.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <limits>
#include <poll.h>
#include <span>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace knetsentry::service {
namespace {
[[nodiscard]] bool valid_id(std::string_view id) noexcept {
    return id.size() == 16 && std::ranges::all_of(id, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
[[nodiscard]] bool number(std::string_view text, std::uint64_t& value) noexcept {
    if (text.empty() || text.size() > 20 || (text.size() > 1 && text.front() == '0') ||
        !std::ranges::all_of(text, [](char c) { return c >= '0' && c <= '9'; })) { return false; }
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    return result.ec == std::errc{} && result.ptr == text.data() + text.size();
}
[[nodiscard]] bool resource(std::string_view text, std::optional<std::uint64_t>& value) noexcept {
    if (text == "NA") { value.reset(); return true; }
    std::uint64_t parsed{};
    if (!number(text, parsed)) { return false; }
    value = parsed;
    return true;
}
[[nodiscard]] std::size_t frame_size(const char* header) noexcept {
    std::size_t size = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        size = (size << 8U) | static_cast<unsigned char>(header[i]);
    }
    return size;
}
} // namespace

std::optional<HealthSnapshot> decode_health(std::string_view payload, std::string_view request_id) noexcept {
    if (!valid_id(request_id) || payload.empty() || payload.size() > max_health_response_size ||
        payload.back() != '\n') { return std::nullopt; }
    payload.remove_suffix(1);
    std::array<std::string_view, 14> fields{};
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto end = payload.find(' ');
        if ((i + 1 == fields.size()) != (end == std::string_view::npos)) { return std::nullopt; }
        fields[i] = payload.substr(0, end);
        if (fields[i].empty()) { return std::nullopt; }
        if (end != std::string_view::npos) { payload.remove_prefix(end + 1); }
    }
    if (fields[0] != "KSIPC/1" || fields[1] != "OK" || fields[2] != request_id ||
        fields[3] != "HEALTH" || fields[4] != "RUNNING" ||
        (fields[8] != "CONFIG_DEFAULT" && fields[8] != "CONFIG_VALIDATED") ||
        fields[9] != "IPC_READY" || fields[10] != "MONITORING_UNAVAILABLE") { return std::nullopt; }
    HealthSnapshot result{};
    result.state = State::Running;
    result.explicit_config = fields[8] == "CONFIG_VALIDATED";
    if (!number(fields[5], result.uptime_ms) || !resource(fields[6], result.usage.cpu_ms) ||
        !resource(fields[7], result.usage.peak_rss_kib) ||
        (result.usage.peak_rss_kib && *result.usage.peak_rss_kib == 0) ||
        !number(fields[11], result.rejected) || !number(fields[12], result.transport_errors) ||
        !number(fields[13], result.sampling_errors)) { return std::nullopt; }
    return result;
}

std::optional<OperationalSnapshot> decode_operational(std::string_view payload, std::string_view id) noexcept {
    constexpr std::string_view prefix = "KSIPC/1 OPS ";
    if (!valid_id(id) || !payload.starts_with(prefix) || payload.size() > 512 || payload.back() != '\n') return std::nullopt;
    payload.remove_prefix(prefix.size()); payload.remove_suffix(1);
    if (!payload.starts_with(id) || payload.size() <= id.size() || payload[id.size()] != ' ') return std::nullopt;
    payload.remove_prefix(id.size() + 1);
    OperationalSnapshot result;
    for (std::size_t i = 0; i < result.fields.size(); ++i) {
        const auto end = payload.find(' ');
        if ((i + 1 == result.fields.size()) != (end == payload.npos) || !resource(payload.substr(0, end), result.fields[i])) return std::nullopt;
        if (end != payload.npos) payload.remove_prefix(end + 1);
    }
    const auto& f = result.fields;
    if (!f[0] || *f[0] > 1 || !f[1] || *f[1] > 1 || !f[7] || !f[8] || !f[9] ||
        *f[9] == 0 || *f[9] > storage::StoragePolicy::record_ceiling || *f[7] > *f[8] || *f[8] > *f[9] ||
        (!*f[0] && f[2]) || (!*f[1] && (f[3] || f[10])) || (*f[1] && (!f[10] || *f[10] > 8192)) ||
        !f[11] || *f[11] > 1) return std::nullopt;
    return result;
}

namespace {
std::string_view network_prefix(NetworkRead kind) noexcept {
    switch (kind) {
    case NetworkRead::Capture: return "KSIPC/1 NETWORK ";
    case NetworkRead::Ports: return "KSIPC/1 DISCOVERY ";
    case NetworkRead::Hosts: return "KSIPC/1 DISCOVERY_HOSTS ";
    case NetworkRead::Rates: return "KSIPC/1 NETWORK_RATES ";
    case NetworkRead::None: return {};
    }
    return {};
}
bool bounded_sum(std::span<const std::uint64_t> fields, std::uint64_t limit, bool exact) noexcept {
    for (const auto field : fields) { if (field > limit) return false; limit -= field; }
    return !exact || limit == 0;
}
} // namespace
std::optional<NetworkAccounting> decode_network_accounting(std::string_view payload, std::string_view id, NetworkRead kind) noexcept {
    const auto prefix = network_prefix(kind);
    if (prefix.empty() || !valid_id(id) || payload.size() > 256 || !payload.starts_with(prefix) || !payload.ends_with('\n')) return {};
    payload.remove_prefix(prefix.size()); payload.remove_suffix(1);
    if (!payload.starts_with(id) || payload.size() <= id.size() || payload[id.size()] != ' ') return {};
    payload.remove_prefix(id.size() + 1);
    const auto end = payload.find(' ');
    if (end == payload.npos) return {};
    const auto state = payload.substr(0, end);
    NetworkAccounting result; result.kind = kind;
    const bool capture = kind == NetworkRead::Capture;
    const bool rates = kind == NetworkRead::Rates;
    if (state == "INACTIVE") result.state = NetworkReadState::Inactive;
    else if (state == "ACTIVE") result.state = NetworkReadState::Active;
    else if (state == "WITHDRAWN") result.state = NetworkReadState::Withdrawn;
    else if ((capture || rates) && state == "STARTING") result.state = NetworkReadState::Starting;
    else if (!capture && !rates && state == "COMPLETE") result.state = NetworkReadState::Complete;
    else if (!capture && !rates && state == "STOPPED") result.state = NetworkReadState::Stopped;
    else return {};
    payload.remove_prefix(end + 1);
    const std::size_t count = capture ? 9 : 7;
    for (std::size_t i = 0; i < count; ++i) {
        const auto next = payload.find(' ');
        if ((i + 1 == count) != (next == payload.npos) || !number(payload.substr(0, next), result.counts[i])) return {};
        if (next != payload.npos) payload.remove_prefix(next + 1);
    }
    const auto& c = result.counts;
    if (result.state == NetworkReadState::Inactive && std::ranges::any_of(c, [](auto n) { return n != 0; })) return {};
    if (rates) {
        if (result.state != NetworkReadState::Active) {
            if (std::ranges::any_of(c, [](auto n) { return n != 0; })) return {};
        } else {
            if (c[0] == 0 || c[0] > 60) return {};
            for (std::size_t i = 1; i < 7; i += 2) {
                if (c[i] > UINT64_MAX / 65575U || c[i + 1] < c[i] * 20U || c[i + 1] > c[i] * 65575U) return {};
            }
        }
    } else if (capture) {
        if (!bounded_sum(std::span(c).subspan(2, 3), c[1], true) || c[6] > c[5] || c[7] > c[2] || c[8] > c[7]) return {};
    } else if (kind == NetworkRead::Ports) {
        // One current attempt can be outstanding; denied checks are not TCP attempts.
        if (c[0] > 262144U || !bounded_sum(std::array{c[1], c[5]}, c[0], false) ||
            !bounded_sum(std::span(c).subspan(2, 3), c[1], false) ||
            c[6] > c[2] + c[3]) return {};
        // Confirmed can lag a result during fail-closed storage refusal; never
        // require all positive outcomes to have been persisted here.
    } else if (c[0] > 4096U || !bounded_sum(std::span(c).subspan(1, 4), c[0], true) || c[5] > 262144U || c[6] > 262144U) return {};
    return result;
}

std::optional<VolumeStatus> decode_volume_status(std::string_view payload, std::string_view id, bool rotation) noexcept {
    const std::string_view prefix = rotation ? "KSIPC/1 ROTATE " : "KSIPC/1 VOLUMES ";
    if (!valid_id(id) || payload.size() > 128 || !payload.starts_with(prefix) || !payload.ends_with('\n')) return {};
    payload.remove_prefix(prefix.size()); payload.remove_suffix(1);
    if (!payload.starts_with(id) || payload.size() <= id.size() || payload[id.size()] != ' ') return {};
    payload.remove_prefix(id.size() + 1);
    const auto first = payload.find(' ');
    if (first == payload.npos) return {};
    const auto result = payload.substr(0, first);
    if (result != "OK" && result != "REFUSED" && result != "PENDING" && result != "DEGRADED") return {};
    payload.remove_prefix(first + 1);
    const auto second = payload.find(' ');
    std::uint64_t raw{}, index{};
    if (second == payload.npos || !number(payload.substr(0, second), raw) ||
        !number(payload.substr(second + 1), index) || raw >= 128 || index >= 128) return {};
    VolumeStatus status{static_cast<int>(raw), static_cast<int>(index), result == "OK", result == "PENDING"};
    status.degraded = result == "DEGRADED";
    return status;
}

std::optional<VolumeStatus> decode_volume_log(std::string_view payload, std::string_view id, std::int64_t after) noexcept {
    constexpr std::string_view prefix = "KSIPC/1 VOLUMELOG ";
    if (!valid_id(id) || after < -1 || payload.size() > 128 ||
        !payload.starts_with(prefix) || !payload.ends_with('\n')) return {};
    payload.remove_prefix(prefix.size()); payload.remove_suffix(1);
    std::array<std::string_view, 8> fields{};
    unsigned retention_status{};
    for (std::size_t n = 0; n < fields.size(); ++n) {
        const auto end = payload.find(' ');
        if (n + 1 != fields.size() && end == payload.npos) return {};
        fields[n] = payload.substr(0, end);
        if (end != payload.npos) {
            payload.remove_prefix(end + 1);
            if (n + 1 == fields.size()) {
                std::uint64_t status{};
                if (!number(payload, status) || status == 0 || status > 5) return {};
                retention_status = static_cast<unsigned>(status);
            }
        }
    }
    if (fields[0] != id || (fields[1] != "OK" && fields[1] != "PENDING" && fields[1] != "REFUSED" && fields[1] != "DEGRADED")) return {};
    std::uint64_t raw{}, index{}, total{}, cursor{}, event_raw{}, event_index{};
    if (!number(fields[2], raw) || !number(fields[3], index) || !number(fields[4], total) ||
        !number(fields[5], cursor) || raw >= 128 || index >= 128 || total > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) || cursor > total) return {};
    VolumeStatus status{static_cast<int>(raw), static_cast<int>(index), fields[1] == "OK", fields[1] == "PENDING",
        static_cast<std::int64_t>(total), static_cast<std::int64_t>(cursor)};
    status.degraded = fields[1] == "DEGRADED";
    status.retention_status = retention_status;
    if (after < 0 || static_cast<std::uint64_t>(after) == total) {
        if (cursor != total || fields[6] != "-" || fields[7] != "-") return {};
    } else {
        if (static_cast<std::uint64_t>(after) >= total || cursor != static_cast<std::uint64_t>(after) + 1 ||
            !number(fields[6], event_raw) || !number(fields[7], event_index) || event_raw >= 128 || event_index >= 128 ||
            (cursor == total && (event_raw != raw || event_index != index))) return {};
        status.event_raw = static_cast<int>(event_raw); status.event_index = static_cast<int>(event_index);
    }
    return status;
}

HealthClient::~HealthClient() noexcept { cancel(); }
void HealthClient::finish(HealthQueryState state) noexcept {
    if (fd_ >= 0) { static_cast<void>(::close(fd_)); fd_ = -1; }
    state_ = state;
    if (state != HealthQueryState::Available) { snapshot_.reset(); roster_.reset(); events_.reset(); alerts_.reset(); operational_.reset(); volumes_.reset(); network_.reset(); }
}
void HealthClient::cancel() noexcept {
    finish(HealthQueryState::Idle);
    event_query_ = {}; alert_query_ = {};
    request_.fill(0);
    response_.fill(0);
}

void HealthClient::begin(std::string_view directory, std::string_view request_id) noexcept {
    begin_query(directory, request_id, false);
}
void HealthClient::begin_operational(std::string_view directory, std::string_view request_id) noexcept {
    begin_query(directory, request_id, false, nullptr, nullptr, true);
}
void HealthClient::begin_agents(std::string_view directory, std::string_view request_id) noexcept {
    begin_query(directory, request_id, true);
}
void HealthClient::begin_network(std::string_view directory, std::string_view id, NetworkRead kind) noexcept {
    if (network_prefix(kind).empty()) { cancel(); finish(HealthQueryState::Invalid); return; }
    begin_query(directory, id, false, nullptr, nullptr, false, nullptr, kind);
}
void HealthClient::begin_events(std::string_view directory, std::string_view request_id, const EventQuery& query) noexcept {
    begin_query(directory, request_id, false, &query);
}
void HealthClient::begin_alerts(std::string_view directory, std::string_view request_id, const AlertQuery& query) noexcept {
    begin_query(directory, request_id, false, nullptr, &query);
}
void HealthClient::begin_volumes(std::string_view directory, std::string_view id, const VolumeRequest& request) noexcept {
    begin_query(directory, id, false, nullptr, nullptr, false, &request);
}
void HealthClient::begin_query(std::string_view directory, std::string_view request_id, bool agents, const EventQuery* query, const AlertQuery* alert, bool operational, const VolumeRequest* volume, NetworkRead network) noexcept {
    cancel();
    network_request_ = network;
    volume_request_ = volume != nullptr;
    volume_target_ = volume ? *volume : VolumeRequest{};
    volume_rotation_ = volume && (volume->raw != -1 || volume->index != -1);
    if (volume && (volume->raw < -1 || volume->raw >= 128 || volume->index < -1 || volume->index >= 128 || volume->after < -2 ||
        (volume_rotation_ && volume->after != -2))) {
        finish(HealthQueryState::Invalid); return;
    }
    agents_ = agents;
    operational_request_ = operational;
    event_request_ = query != nullptr; alert_request_ = alert != nullptr;
    state_ = HealthQueryState::Unavailable;
    constexpr std::string_view suffix = "/manager.sock";
    sockaddr_un address{};
    if (!valid_id(request_id) || directory.size() < 2 || directory.front() != '/' ||
        directory.back() == '/' || directory.find('\0') != std::string_view::npos ||
        directory.size() >= sizeof(address.sun_path) - suffix.size()) { return; }
    std::size_t begin = 1;
    while (begin < directory.size()) {
        const auto end = directory.find('/', begin);
        const auto part = directory.substr(begin, end == std::string_view::npos ? end : end - begin);
        if (part.empty() || part == "." || part == "..") { return; }
        if (end == std::string_view::npos) { break; }
        begin = end + 1;
    }
    // The path checks are defense in depth. Peer credentials on the connected
    // descriptor, not the pathname, authorize the initial same-UID/GID peer.
    std::memcpy(address.sun_path, directory.data(), directory.size());
    struct stat info{};
    if (::lstat(address.sun_path, &info) != 0 || !S_ISDIR(info.st_mode) ||
        info.st_uid != ::geteuid() || (info.st_mode & 07777U) != 0700U) { return; }
    std::memcpy(address.sun_path + directory.size(), suffix.data(), suffix.size());
    if (::lstat(address.sun_path, &info) != 0 || !S_ISSOCK(info.st_mode) ||
        info.st_uid != ::geteuid() || (info.st_mode & 07777U) != 0600U) { return; }
    address.sun_family = AF_UNIX;
    fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd_ < 0) { return; }
    const auto connected = ::connect(fd_, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    if (connected != 0 && errno != EINPROGRESS) { finish(HealthQueryState::Unavailable); return; }
    std::ranges::copy(request_id, request_id_.begin());
    if (query || alert || volume) {
        try {
            if (query) { event_query_ = *query; }
            if (alert) { alert_query_ = *alert; }
            std::string payload;
            if (volume) {
                const auto slot = [](std::int64_t n) { return n == -1 ? std::string("-") : std::to_string(n); };
                payload = std::string(volume_rotation_ ? "KSIPC/1 ROTATE " : volume->after >= -1 ? "KSIPC/1 VOLUMELOG " : "KSIPC/1 VOLUMES ") + std::string(request_id);
                if (volume_rotation_) payload += " " + slot(volume->raw) + " " + slot(volume->index);
                if (volume->after >= -1) payload += " " + slot(volume->after);
                payload += '\n';
            } else payload = alert ? encode_alert_request(alert_query_,request_id) : encode_event_request(event_query_,request_id);
            if (payload.empty() || payload.size() > max_event_request) { finish(HealthQueryState::Invalid); return; }
            const auto size = payload.size();
            request_[0] = request_[1] = 0;
            request_[2] = static_cast<char>((size >> 8U) & 255U);
            request_[3] = static_cast<char>(size & 255U);
            std::ranges::copy(payload, request_.begin() + 4);
            request_size_ = size + 4;
        } catch (...) { finish(HealthQueryState::Invalid); return; }
    } else {
        const std::string_view prefix = network_request_ != NetworkRead::None ? network_prefix(network_request_) : operational_request_ ? "KSIPC/1 OPS " : agents_ ? "KSIPC/1 AGENTS " : "KSIPC/1 HEALTH ";
        const auto size = prefix.size() + 16U + 1U;
        request_[0] = request_[1] = request_[2] = 0;
        request_[3] = static_cast<char>(size);
        std::ranges::copy(prefix, request_.begin() + 4);
        std::ranges::copy(request_id_, request_.begin() + 4 + static_cast<std::ptrdiff_t>(prefix.size()));
        request_[size + 3U] = '\n';
        request_size_ = size + 4U;
    }
    sent_ = received_ = 0;
    phase_ = Phase::Connect;
    state_ = HealthQueryState::Pending;
    deadline_ = std::chrono::steady_clock::now() + std::chrono::seconds(2);
}

bool HealthClient::verify_peer() const noexcept {
    struct ucred peer{};
    socklen_t size = sizeof(peer);
    return ::getsockopt(fd_, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 &&
        size == sizeof(peer) && peer.pid > 0 && peer.uid == ::geteuid() && peer.gid == ::getegid();
}

void HealthClient::advance() noexcept {
    if (state_ != HealthQueryState::Pending) { return; }
    if (std::chrono::steady_clock::now() >= deadline_) { finish(HealthQueryState::Unavailable); return; }
    pollfd item{fd_, static_cast<short>(phase_ == Phase::Receive ? POLLIN : POLLOUT), 0};
    const int ready = ::poll(&item, 1, 0);
    if (ready < 0 && errno == EINTR) { return; }
    if (ready < 0 || (item.revents & POLLNVAL) != 0) { finish(HealthQueryState::Unavailable); return; }
    if (ready == 0) { return; }
    if (phase_ == Phase::Connect) {
        int error = 0;
        socklen_t size = sizeof(error);
        if (::getsockopt(fd_, SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error != 0 ||
            !verify_peer()) { finish(HealthQueryState::Unavailable); return; }
        phase_ = Phase::Send;
    }
    if (phase_ == Phase::Send) {
        const auto count = ::send(fd_, request_.data() + sent_, request_size_ - sent_, MSG_NOSIGNAL);
        if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) { return; }
        if (count <= 0) { finish(HealthQueryState::Unavailable); return; }
        sent_ += static_cast<std::size_t>(count);
        if (sent_ == request_size_) { phase_ = Phase::Receive; }
        return;
    }
    const auto count = ::recv(fd_, response_.data() + received_, response_.size() - received_, 0);
    if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) { return; }
    if (count < 0) { finish(HealthQueryState::Unavailable); return; }
    received_ += static_cast<std::size_t>(count);
    if (received_ >= 4) {
        const auto size = frame_size(response_.data());
        if (size == 0 || size > (network_request_ != NetworkRead::None ? 256U : volume_request_ ? 128U : operational_request_ ? 512U : alert_request_ ? max_alert_response : event_request_ ? max_event_response : (agents_ ? max_roster_response_size : max_health_response_size)) || received_ > size + 4) {
            finish(HealthQueryState::Invalid); return;
        }
        if (count == 0 && received_ == size + 4) {
            const std::string_view payload(response_.data() + 4, size);
            const std::string_view id(request_id_.data(), request_id_.size());
            if (volume_request_) {
                volumes_ = volume_target_.after >= -1 ? decode_volume_log(payload, id, volume_target_.after) :
                    decode_volume_status(payload, id, volume_rotation_);
                if (volumes_ && volumes_->accepted &&
                    ((volume_target_.raw >= 0 && volume_target_.raw != volumes_->raw) ||
                     (volume_target_.index >= 0 && volume_target_.index != volumes_->index))) volumes_.reset();
            }
            else if (network_request_ != NetworkRead::None) { network_ = decode_network_accounting(payload, id, network_request_); }
            else if (operational_request_) { operational_ = decode_operational(payload, id); }
            else if (alert_request_) {
                try { alerts_ = decode_alert_page(payload,id,alert_query_); }
                catch (...) { finish(HealthQueryState::Invalid); return; }
            } else if (event_request_) {
                try { events_ = decode_event_page(payload, id, event_query_); }
                catch (...) { finish(HealthQueryState::Invalid); return; }
            } else if (agents_) { roster_ = decode_roster(payload, id); }
            else { snapshot_ = decode_health(payload, id); }
            finish((snapshot_ || roster_ || events_ || alerts_ || operational_ || volumes_ || network_) ? HealthQueryState::Available : HealthQueryState::Invalid);
            return;
        }
    }
    if (count == 0) { finish(HealthQueryState::Invalid); }
}
} // namespace knetsentry::service
