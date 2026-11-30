// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/storage/live_evidence.hpp>

#include <algorithm>
#include <chrono>
#include <cerrno>
#include <fcntl.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <limits>
#include <openssl/evp.h>
#include <stdexcept>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <vector>

namespace knetsentry::storage::live {
namespace {
constexpr char filename[] = "observations-v1.bin";
constexpr char review_filename[] = "local-reviews-v1.bin";
using Words = std::array<std::uint64_t, 14>;
using Digest = std::array<unsigned char, 32>;
using Record = std::array<unsigned char, EvidenceStore::record_bytes>;
constexpr std::size_t payload_bytes = 112;
static_assert(payload_bytes + Digest{}.size() == EvidenceStore::record_bytes);
struct Descriptor {
    int value{-1};
    ~Descriptor() { if (value >= 0) { (void)::close(value); } }
    Descriptor() = default;
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
};
[[noreturn]] void refuse() { throw std::runtime_error("LIVE3 evidence unavailable"); }
int open_directory(const std::string& path) {
    if (path.empty() || path.front() != '/' || path.size() > 4096 || path.find('\0') != std::string::npos) { return -1; }
    struct open_how how{};
    how.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    how.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    return static_cast<int>(::syscall(SYS_openat2, AT_FDCWD, path.c_str(), &how, sizeof(how)));
}
bool directory_ok(const struct stat& st) {
    return S_ISDIR(st.st_mode) && st.st_uid == ::geteuid() && (st.st_mode & 07777) == 0700;
}
bool file_ok(const struct stat& st) {
    return S_ISREG(st.st_mode) && st.st_uid == ::geteuid() && (st.st_mode & 07777) == 0600 && st.st_nlink == 1;
}
bool same(const struct stat& left, const struct stat& right) {
    return left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}
bool filesystem_ok(int fd, bool test_overlay) {
    struct statfs fs{};
    return ::fstatfs(fd, &fs) == 0 && (fs.f_type == EXT4_SUPER_MAGIC || fs.f_type == XFS_SUPER_MAGIC ||
        fs.f_type == BTRFS_SUPER_MAGIC || fs.f_type == F2FS_SUPER_MAGIC ||
        (test_overlay && fs.f_type == OVERLAYFS_SUPER_MAGIC));
}
void encode(const Words& words, Record& record) {
    std::size_t cursor = 0;
    for (const auto word : words) {
        for (unsigned int shift = 64; shift != 0;) {
            shift -= 8;
            record.at(cursor++) = static_cast<unsigned char>((word >> shift) & 0xffU);
        }
    }
}
Words decode(const Record& record) {
    Words words{};
    std::size_t cursor = 0;
    for (auto& word : words) {
        for (unsigned int byte = 0; byte < 8; ++byte) { word = (word << 8U) | record.at(cursor++); }
    }
    return words;
}
bool digest(const Record& record, const Digest& previous, Digest& output) {
    // Domain separation: the version is the first encoded word. This is a
    // corruption check, NOT a signature or protection against a same-UID writer.
    std::array<unsigned char, payload_bytes + Digest{}.size()> input{};
    std::copy_n(record.begin(), payload_bytes, input.begin());
    std::copy(previous.begin(), previous.end(), input.begin() + payload_bytes);
    std::size_t length = 0;
    return EVP_Q_digest(nullptr, "SHA256", nullptr, input.data(), input.size(), output.data(), &length) == 1 &&
        length == output.size();
}
bool passive_valid(const std::array<std::uint64_t, 5>& values) {
    if (std::any_of(values.begin(), values.end(), [](auto value) { return value > 256; })) { return false; }
    const auto accepted = values[0] + values[1] + values[2];
    return accepted <= values[4] && values[3] <= accepted;
}
bool valid_words(const Words& words, std::size_t sequence) {
    if (words[0] != 1 || (words[1] == 0 && words[2] == 0) || words[3] != sequence || words[4] == 0 ||
        words[6] > std::numeric_limits<unsigned int>::max() || words[7] > std::numeric_limits<std::uint32_t>::max() ||
        words[8] > std::numeric_limits<std::uint32_t>::max()) { return false; }
    // Only the numeric scope is retained, not the interface name.
    if (!core::live_lan::valid({"scope", static_cast<unsigned int>(words[6]),
        static_cast<std::uint32_t>(words[7]), static_cast<std::uint32_t>(words[8])})) { return false; }
    if (words[5] == 1) { return words[11] <= 128 && words[12] <= 4096 && words[13] == 0; }
    return words[5] == 2 && passive_valid({words[9], words[10], words[11], words[12], words[13]});
}
} // namespace
struct EvidenceStore::Impl {
    struct Segment {
        Descriptor file;
        std::string name;
        std::size_t count{};
        Digest anchor{};
    };
    Descriptor directory;
    std::vector<std::unique_ptr<Segment>> segments;
    std::array<std::string, max_segments> names;
    std::string path;
    core::live_lan::Binding binding;
    std::array<std::uint64_t, 2> session{};
    Digest previous{};
    std::size_t count{}, limit{}, segment_limit{}, segment_ceiling{};
    bool failed{}, test_overlay{};
    Descriptor review_file;
    std::vector<ReviewRecord> reviews;
    Digest review_previous{};
    bool review_loaded{}, review_failed{};
    bool current() const {
        Descriptor reopened;
        reopened.value = open_directory(path);
        struct stat dir{}, now{};
        if (reopened.value < 0 || ::fstat(directory.value, &dir) != 0 ||
            ::fstat(reopened.value, &now) != 0 || !directory_ok(now) || !same(dir, now) ||
            !filesystem_ok(reopened.value, test_overlay)) { return false; }
        for (const auto& segment : segments) {
            struct stat opened{}, named{};
            if (::fstat(segment->file.value, &opened) != 0 || !file_ok(opened) ||
                ::fstatat(directory.value, segment->name.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0 ||
                !file_ok(named) || !same(opened, named) || opened.st_dev != dir.st_dev ||
                !filesystem_ok(segment->file.value, test_overlay) ||
                opened.st_size != static_cast<off_t>(segment->count * record_bytes)) { return false; }
        }
        // Unexpected numbered segments are not silently adopted by a live writer.
        for (std::size_t i = segments.size(); i < names.size(); ++i) {
            struct stat named{};
            if (::fstatat(directory.value, names.at(i).c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0 ||
                errno != ENOENT) { return false; }
        }
        return true;
    }
    void add_segment(bool create) {
        auto segment = std::make_unique<Segment>();
        segment->name = names.at(segments.size());
        segment->anchor = previous;
        constexpr int flags = O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
        if (!create) {
            struct stat existing{};
            if (::fstatat(directory.value, segment->name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) != 0 ||
                !file_ok(existing)) { refuse(); }
        }
        segment->file.value = ::openat(directory.value, segment->name.c_str(),
            create ? flags | O_CREAT | O_EXCL : flags, 0600);
        struct stat st{}, dir{}, named{};
        if (segment->file.value < 0 || ::fstat(segment->file.value, &st) != 0 || !file_ok(st) ||
            ::fstat(directory.value, &dir) != 0 || st.st_dev != dir.st_dev ||
            !filesystem_ok(segment->file.value, test_overlay) ||
            ::fstatat(directory.value, segment->name.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0 ||
            !file_ok(named) || !same(st, named) || st.st_size < 0 ||
            st.st_size > static_cast<off_t>(segment_limit * record_bytes) ||
            st.st_size % static_cast<off_t>(record_bytes) != 0 || (create && st.st_size != 0)) { refuse(); }
        segment->count = static_cast<std::size_t>(st.st_size) / record_bytes;
        for (std::size_t index = 0; index < segment->count; ++index) {
            Record record{};
            Digest expected{};
            if (::pread(segment->file.value, record.data(), record.size(), static_cast<off_t>(index * record_bytes)) !=
                static_cast<ssize_t>(record.size()) || !valid_words(decode(record), count + 1) ||
                !digest(record, previous, expected) || !std::equal(expected.begin(), expected.end(), record.begin() + payload_bytes)) { refuse(); }
            previous = expected;
            ++count;
        }
        // Persist the directory entry before acknowledging any record in a new segment.
        if (::fdatasync(segment->file.value) != 0 || ::fsync(directory.value) != 0) { refuse(); }
        segments.push_back(std::move(segment));
    }
    void open(const std::string& location, const core::live_lan::Binding& scope, bool approved,
              bool overlay, std::size_t ceiling, std::size_t segment_count) {
        if (!approved || !core::live_lan::valid(scope) || ceiling == 0 || ceiling > max_records ||
            segment_count == 0 || segment_count > max_segments) { refuse(); }
        path = location; binding = scope; segment_limit = ceiling; segment_ceiling = segment_count;
        limit = ceiling * segment_count; test_overlay = overlay;
        names.at(0) = filename;
        for (std::size_t i = 1; i < names.size(); ++i) {
            names.at(i) = "observations-v1-" + std::to_string(i) + ".bin";
        }
        segments.reserve(segment_count);
        directory.value = open_directory(path);
        struct stat dir{};
        if (directory.value < 0 || ::fstat(directory.value, &dir) != 0 || !directory_ok(dir) ||
            !filesystem_ok(directory.value, test_overlay) || ::flock(directory.value, LOCK_EX | LOCK_NB) != 0) { refuse(); }
        bool missing = false;
        std::size_t existing_count = 0;
        for (const auto& name : names) {
            struct stat existing{};
            if (::fstatat(directory.value, name.c_str(), &existing, AT_SYMLINK_NOFOLLOW) != 0) {
                if (errno != ENOENT) { refuse(); }
                missing = true;
                continue;
            }
            if (missing || !file_ok(existing) || existing_count == segment_ceiling) { refuse(); }
            ++existing_count;
        }
        for (std::size_t i = 0; i < existing_count; ++i) {
            if (!segments.empty() && segments.back()->count != segment_limit) { refuse(); }
            add_segment(false);
        }
        if (segments.empty()) { add_segment(true); }
        if (!current() || ::getrandom(session.data(), sizeof(session), GRND_NONBLOCK) !=
            static_cast<ssize_t>(sizeof(session)) || (session[0] == 0 && session[1] == 0)) { refuse(); }
    }
    std::optional<EvidenceRecord> read(std::size_t sequence) const {
        if (failed || review_failed || sequence == 0 || sequence > count || !current() ||
            (review_loaded && !review_current())) { return std::nullopt; }
        const auto& segment = *segments.at((sequence - 1) / segment_limit);
        const auto offset = (sequence - 1) % segment_limit;
        Record record{};
        Digest prior = segment.anchor, expected{};
        if (offset > 0 && ::pread(segment.file.value, prior.data(), prior.size(),
                static_cast<off_t>((offset - 1) * record_bytes + payload_bytes)) != static_cast<ssize_t>(prior.size())) {
            return std::nullopt;
        }
        if (::pread(segment.file.value, record.data(), record.size(), static_cast<off_t>(offset * record_bytes)) !=
            static_cast<ssize_t>(record.size()) || !digest(record, prior, expected) ||
            !std::equal(expected.begin(), expected.end(), record.begin() + payload_bytes) || !current()) { return std::nullopt; }
        const auto words = decode(record);
        if (!valid_words(words, sequence)) { return std::nullopt; }
        return EvidenceRecord{{words[1], words[2]}, words[3], words[4], static_cast<Kind>(words[5]),
            static_cast<unsigned int>(words[6]), static_cast<std::uint32_t>(words[7]), static_cast<std::uint32_t>(words[8]),
            {words[9], words[10], words[11], words[12], words[13]}};
    }
    bool review_current() const {
        if (!current()) { return false; }
        struct stat named{}, opened{}, dir{};
        const auto result = ::fstatat(directory.value, review_filename, &named, AT_SYMLINK_NOFOLLOW);
        if (review_file.value < 0) { return result != 0 && errno == ENOENT; }
        return result == 0 && ::fstat(review_file.value, &opened) == 0 && ::fstat(directory.value, &dir) == 0 &&
            file_ok(named) && file_ok(opened) && same(named, opened) && opened.st_dev == dir.st_dev &&
            filesystem_ok(review_file.value, test_overlay) &&
            opened.st_size == static_cast<off_t>(reviews.size() * record_bytes);
    }
    std::optional<ReviewRecord> review_candidate(const ReviewCommand& command, std::uint64_t now, bool historical) const {
        if (now == 0 || (command.kind != Kind::KernelSnapshot && command.kind != Kind::PassiveBatch) ||
            command.activation == 0 || command.activation > count) { return std::nullopt; }
        const auto previous_review = std::find_if(reviews.rbegin(), reviews.rend(), [&](const auto& item) {
            return item.activation == command.activation;
        });
        if (command.action == ReviewAction::Acknowledge) {
            if (previous_review == reviews.rend() || previous_review->kind != command.kind ||
                previous_review->action != ReviewAction::Activate || command.expected_revision != previous_review->revision ||
                command.last != previous_review->last) { return std::nullopt; }
            auto entry = *previous_review;
            entry.action = command.action; ++entry.revision; entry.time_ms = now;
            return entry;
        }
        const bool activation = command.action == ReviewAction::Activate;
        if ((!activation && command.action != ReviewAction::Recover) || command.last == 0 || command.last > count ||
            (activation && (command.activation != command.last || command.expected_revision != 0 ||
                previous_review != reviews.rend())) ||
            (!activation && (previous_review == reviews.rend() || previous_review->kind != command.kind ||
                previous_review->action == ReviewAction::Recover || command.expected_revision != 0 ||
                command.last <= previous_review->last))) { return std::nullopt; }
        const auto last = read(static_cast<std::size_t>(command.last));
        if (!last || last->kind != command.kind || (!historical && last->session != session) ||
            (!activation && last->session != previous_review->session)) { return std::nullopt; }
        // Three consecutive observations of the same kind, possibly interleaved with
        // the other kind. Never infer a recovery from Stop, a gap or source loss.
        unsigned int matches = 0;
        for (std::uint64_t offset = 0; offset < max_review_span && offset < command.last; ++offset) {
            const auto sequence = command.last - offset;
            const auto record = read(static_cast<std::size_t>(sequence));
            if (!record || record->session != last->session || record->interface_index != last->interface_index ||
                record->local_address != last->local_address || record->mask != last->mask ||
                (!activation && sequence <= command.activation)) { return std::nullopt; }
            if (record->kind != command.kind) { continue; }
            const auto value = record->values[command.kind == Kind::KernelSnapshot ? 3U : 4U];
            const bool qualifies = command.kind == Kind::KernelSnapshot
                ? (activation ? value >= 32U : value <= 24U) : (activation ? value == 256U : value <= 128U);
            if (!qualifies) { return std::nullopt; }
            if (++matches == 3U) {
                // The caller must not replay an older activation or reuse its proof.
                if (activation && std::any_of(reviews.begin(), reviews.end(), [&](const auto& item) {
                    return item.action == ReviewAction::Activate && item.kind == command.kind &&
                        item.activation >= sequence;
                })) { return std::nullopt; }
                return ReviewRecord{command.action, command.kind, command.activation,
                    activation ? 1U : previous_review->revision + 1U, sequence, command.last, now, last->session};
            }
        }
        return std::nullopt;
    }
    static Words review_words(const ReviewRecord& entry, std::size_t ordinal) {
        return {2, ordinal, entry.time_ms, static_cast<std::uint64_t>(entry.kind),
            static_cast<std::uint64_t>(entry.action), entry.activation, entry.revision, entry.first, entry.last,
            entry.session[0], entry.session[1], 0, 0, 0};
    }
    bool load_reviews() {
        if (review_failed || failed) { return false; }
        if (review_loaded) { return review_current(); }
        if (!current()) { return false; }
        struct stat named{}, opened{}, dir{};
        if (::fstatat(directory.value, review_filename, &named, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno != ENOENT) { return false; }
            review_loaded = true;
            return review_current();
        }
        if (!file_ok(named)) { return false; }
        review_file.value = ::openat(directory.value, review_filename, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (review_file.value < 0 || ::fstat(review_file.value, &opened) != 0 || ::fstat(directory.value, &dir) != 0 ||
            !file_ok(opened) || !same(opened, named) || opened.st_dev != dir.st_dev ||
            !filesystem_ok(review_file.value, test_overlay) || opened.st_size < 0 ||
            opened.st_size > static_cast<off_t>(max_review_transitions * record_bytes) ||
            opened.st_size % static_cast<off_t>(record_bytes) != 0) { return false; }
        const auto entries = static_cast<std::size_t>(opened.st_size) / record_bytes;
        reviews.reserve(max_review_transitions);
        for (std::size_t i = 0; i < entries; ++i) {
            Record record{};
            Digest expected{};
            if (::pread(review_file.value, record.data(), record.size(), static_cast<off_t>(i * record_bytes)) !=
                static_cast<ssize_t>(record.size()) || !digest(record, review_previous, expected) ||
                !std::equal(expected.begin(), expected.end(), record.begin() + payload_bytes)) { return false; }
            const auto words = decode(record);
            const auto action = static_cast<ReviewAction>(words[4]);
            if (action == ReviewAction::Acknowledge && words[6] == 0) { return false; }
            const ReviewCommand command{action, static_cast<Kind>(words[3]), words[5], words[8],
                action == ReviewAction::Acknowledge ? words[6] - 1U : 0U};
            const auto entry = review_candidate(command, words[2], true);
            if (!entry || review_words(*entry, i + 1U) != words) { return false; }
            reviews.push_back(*entry);
            review_previous = expected;
        }
        if (!review_current() || review_file.value < 0 || directory.value < 0 ||
            ::fdatasync(review_file.value) != 0 || ::fsync(directory.value) != 0) { return false; }
        review_loaded = true;
        return true;
    }
    std::optional<ReviewRecord> record_review(const ReviewCommand& command) {
        if (!load_reviews()) { review_failed = true; return std::nullopt; }
        if (reviews.size() == max_review_transitions) { return std::nullopt; }
        const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        if (now <= 0) { return std::nullopt; }
        const auto entry = review_candidate(command, static_cast<std::uint64_t>(now), false);
        if (!entry) { return std::nullopt; }
        if (review_file.value < 0) {
            reviews.reserve(max_review_transitions);
            review_file.value = ::openat(directory.value, review_filename,
                O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_CREAT | O_EXCL, 0600);
            if (review_file.value < 0 || !review_current() || ::fdatasync(review_file.value) != 0 ||
                ::fsync(directory.value) != 0) { review_failed = true; return std::nullopt; }
        }
        Record record{};
        Digest next{};
        encode(review_words(*entry, reviews.size() + 1U), record);
        if (!digest(record, review_previous, next)) { review_failed = true; return std::nullopt; }
        std::copy(next.begin(), next.end(), record.begin() + payload_bytes);
        const auto offset = static_cast<off_t>(reviews.size() * record_bytes);
        if (!review_current() || ::pwrite(review_file.value, record.data(), record.size(), offset) !=
            static_cast<ssize_t>(record.size()) || ::fdatasync(review_file.value) != 0) {
            review_failed = true; return std::nullopt;
        }
        reviews.push_back(*entry);
        review_previous = next;
        Record readback{};
        if (!review_current() || ::pread(review_file.value, readback.data(), readback.size(), offset) !=
            static_cast<ssize_t>(readback.size()) || readback != record || !review_current()) {
            review_failed = true; return std::nullopt;
        }
        return entry;
    }
    Outcome append(std::uint64_t kind, const std::array<std::uint64_t, 5>& values) {
        if (failed || review_failed || !current() || (review_loaded && !review_current())) {
            failed = true; return Outcome::Unavailable;
        }
        if (count == limit) { return Outcome::Full; }
        const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        if (now <= 0) { return Outcome::Invalid; }
        const Words words{1, session[0], session[1], count + 1, static_cast<std::uint64_t>(now), kind,
            binding.index, binding.address, binding.mask, values[0], values[1], values[2], values[3], values[4]};
        if (!valid_words(words, count + 1)) { return Outcome::Invalid; }
        Record record{};
        Digest next{};
        encode(words, record);
        if (!digest(record, previous, next)) { failed = true; return Outcome::Unavailable; }
        std::copy(next.begin(), next.end(), record.begin() + payload_bytes);
        if (segments.back()->count == segment_limit) {
            if (segments.size() >= segment_ceiling) { failed = true; return Outcome::Unavailable; }
            try { add_segment(true); }
            catch (...) { failed = true; return Outcome::Unavailable; }
            if (!current()) { failed = true; return Outcome::Unavailable; }
        }
        auto& segment = *segments.back();
        // An interrupted/short write or failed sync is ambiguous; preserve the
        // bytes, latch failure, and never silently truncate or claim success.
        if (::pwrite(segment.file.value, record.data(), record.size(), static_cast<off_t>(segment.count * record_bytes)) !=
            static_cast<ssize_t>(record.size()) || ::fdatasync(segment.file.value) != 0) {
            failed = true; return Outcome::Unavailable;
        }
        ++segment.count;
        ++count;
        previous = next;
        if (!current()) { failed = true; return Outcome::Unavailable; }
        return Outcome::Stored;
    }
};
EvidenceStore::EvidenceStore(const std::string& directory, const core::live_lan::Binding& binding,
    bool approved, bool test_overlay, std::size_t limit, std::size_t segments) : impl_(std::make_unique<Impl>()) {
    impl_->open(directory, binding, approved, test_overlay, limit, segments);
}
EvidenceStore::~EvidenceStore() = default;
Outcome EvidenceStore::append_snapshot(const core::live_lan::Snapshot& sample) {
    return append_kernel(sample.counters, sample.neighbors.size(), sample.local_tcp_connections);
}
Outcome EvidenceStore::append_kernel(const core::live_lan::Counters& counters, std::size_t neighbors, std::size_t tcp) {
    return impl_->append(1, {counters.received, counters.transmitted, neighbors, tcp, 0});
}
Outcome EvidenceStore::append_passive(const PassiveBatch& batch) {
    return impl_->append(2, {batch.tcp, batch.udp, batch.icmp, batch.outside, batch.examined});
}
std::optional<EvidenceRecord> EvidenceStore::read(std::size_t sequence) const { return impl_->read(sequence); }
std::size_t EvidenceStore::records() const noexcept { return impl_->count; }
std::optional<std::vector<ReviewRecord>> EvidenceStore::review_history(bool approved) {
    if (!approved) { return std::nullopt; }
    if (!impl_->load_reviews()) { impl_->review_failed = true; return std::nullopt; }
    return impl_->reviews;
}
std::optional<ReviewRecord> EvidenceStore::record_review(const ReviewCommand& command, bool approved) {
    return approved ? impl_->record_review(command) : std::nullopt;
}
} // namespace knetsentry::storage::live
