// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/storage/live_evidence.hpp>
#include <knetsentry/storage/live_evidence_worker.hpp>
#include <knetsentry/detection/live_detection.hpp>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <net/if.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;
using knetsentry::storage::live::EvidenceStore;
using knetsentry::storage::live::Outcome;
using knetsentry::storage::live::Kind;
namespace {
struct Fixture {
    std::string path;
    Fixture() {
        char name[] = "/var/tmp/ks-live3-XXXXXX";
        if (::mkdtemp(name) == nullptr) { throw std::runtime_error("fixture"); }
        path = name;
    }
    ~Fixture() { std::error_code error; fs::remove_all(path, error); }
};
void check(bool condition) { if (!condition) { throw std::runtime_error("contract"); } }
template<class Action> void rejected(Action action) {
    bool refused = false;
    try { action(); } catch (const std::runtime_error&) { refused = true; }
    check(refused);
}
void run() {
    Fixture fixture;
    const auto dir = fixture.path + "/evidence";
    const auto file = dir + "/observations-v1.bin";
    check(::mkdir(dir.c_str(), 0700) == 0);
    const knetsentry::core::live_lan::Binding scope{"test0", 2, 0xc0a80102U, 0xffffff00U};
    const knetsentry::core::live_lan::Snapshot sample{{17, 23}, {0xc0a80103U}, 4};
    rejected([&] { EvidenceStore denied(dir, scope, false, true); });
    rejected([&] { EvidenceStore denied(dir, {"test0", 2, 0x08080808U, 0xffffff00U}, true, true); });
    check(!fs::exists(file));
    {
        EvidenceStore store(dir, scope, true, true, 3);
        rejected([&] { EvidenceStore busy(dir, scope, true, true); });
        check(store.records() == 0);
        check(store.append_passive({256, 1, 0, 0, 256}) == Outcome::Invalid);
        check(store.append_passive({1, 0, 0, 2, 1}) == Outcome::Invalid);
        check(store.append_snapshot({{}, {}, 4097}) == Outcome::Invalid);
        check(store.append_snapshot(sample) == Outcome::Stored);
        check(store.append_passive({1, 2, 3, 4, 7}) == Outcome::Stored);
        check(store.records() == 2);
        const auto kernel = store.read(1);
        const auto passive = store.read(2);
        check(kernel && passive && kernel->kind == Kind::KernelSnapshot && passive->kind == Kind::PassiveBatch &&
            kernel->session == passive->session && kernel->sequence == 1 && passive->sequence == 2 &&
            kernel->received_ms > 0 && kernel->local_address == scope.address && kernel->mask == scope.mask &&
            kernel->values == std::array<std::uint64_t, 5>{17, 23, 1, 4, 0} &&
            passive->values == std::array<std::uint64_t, 5>{1, 2, 3, 4, 7} && !store.read(0) && !store.read(3));
    }
    struct stat st{};
    check(::stat(file.c_str(), &st) == 0 && (st.st_mode & 07777) == 0600 && st.st_nlink == 1);
    check(fs::file_size(file) == 2 * EvidenceStore::record_bytes);
    {
        EvidenceStore store(dir, scope, true, true, 3);
        check(store.records() == 2);
        check(store.append_snapshot(sample) == Outcome::Stored);
        const auto first = store.read(1);
        const auto latest = store.read(3);
        check(first && latest && first->session != latest->session && latest->sequence == 3);
        check(store.append_snapshot(sample) == Outcome::Full);
        check(store.records() == 3);
    }
    check(fs::file_size(file) == 3 * EvidenceStore::record_bytes);
    // Reject both directory and file substitution and unsafe permissions.
    const auto link = fixture.path + "/link";
    fs::create_directory_symlink(dir, link);
    rejected([&] { EvidenceStore denied(link, scope, true, true); });
    check(::chmod(dir.c_str(), 0755) == 0);
    rejected([&] { EvidenceStore denied(dir, scope, true, true); });
    check(::chmod(dir.c_str(), 0700) == 0);
    check(::chmod(file.c_str(), 0644) == 0);
    rejected([&] { EvidenceStore denied(dir, scope, true, true); });
    check(::chmod(file.c_str(), 0600) == 0);
    const auto alias = dir + "/alias";
    fs::create_hard_link(file, alias);
    rejected([&] { EvidenceStore denied(dir, scope, true, true); });
    fs::remove(alias);
    {
        EvidenceStore store(dir, scope, true, true);
        fs::rename(dir, fixture.path + "/moved");
        check(store.append_snapshot(sample) == Outcome::Unavailable);
        fs::rename(fixture.path + "/moved", dir);
        check(store.append_snapshot(sample) == Outcome::Unavailable);
    }
    // A partial tail is never auto-repaired; corruption is never silently accepted.
    { std::ofstream stream(file, std::ios::binary | std::ios::app); stream.put('x'); check(static_cast<bool>(stream)); }
    rejected([&] { EvidenceStore denied(dir, scope, true, true); });
    check(fs::file_size(file) == 3 * EvidenceStore::record_bytes + 1);
    fs::resize_file(file, 3 * EvidenceStore::record_bytes); // fixture only
    { std::fstream stream(file, std::ios::binary | std::ios::in | std::ios::out); stream.seekp(100); stream.put('x'); check(static_cast<bool>(stream)); }
    rejected([&] { EvidenceStore denied(dir, scope, true, true); });
    check(fs::file_size(file) == 3 * EvidenceStore::record_bytes);
    fs::rename(file, dir + "/old");
    fs::create_symlink(dir + "/old", file);
    rejected([&] { EvidenceStore denied(dir, scope, true, true); });
}
using Worker = knetsentry::storage::live::EvidenceWorker;
template<class Predicate> Worker::Update await_worker(Worker& worker, Predicate predicate) {
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(8);
    do {
        auto update = worker.poll();
        if (predicate(update)) { return update; }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } while (std::chrono::steady_clock::now() < end);
    throw std::runtime_error("worker deadline");
}
void worker_contract() {
    Fixture fixture;
    const auto dir = fixture.path + "/worker";
    check(::mkdir(dir.c_str(), 0700) == 0);
    const knetsentry::core::live_lan::Binding scope{"test0", 2, 0xc0a80102U, 0xffffff00U};
    const knetsentry::core::live_lan::Snapshot sample{{17, 23}, {0xc0a80103U}, 32};
    rejected([&] { Worker denied(dir, scope, false, true); });
    check(!fs::exists(dir + "/observations-v1.bin"));
    {
        Worker worker(dir, scope, true, true, 3);
        const auto ready = await_worker(worker, [](const auto& update) { return update.state != Worker::State::Opening; });
        check(ready.state == Worker::State::Ready && ready.prior_records == 0 && ready.pending == 0);
        knetsentry::detection::live::SessionDetector detector(scope, ready.prior_records, true);
        check(worker.submit_snapshot(sample));
        check(worker.submit_passive({1, 2, 3, 4, 7}));
        check(worker.submit_snapshot(sample));
        for (std::uint64_t sequence = 1; sequence <= 3; ++sequence) {
            const auto update = await_worker(worker, [](const auto& value) { return value.record.has_value() || value.state != Worker::State::Ready; });
            check(update.state == Worker::State::Ready && update.record && update.record->sequence == sequence);
            check(update.record->kind == (sequence == 2U ? Kind::PassiveBatch : Kind::KernelSnapshot));
            check(detector.consume(*update.record));
        }
        check(detector.connections().observed && !detector.connections().active && detector.sampling_limit().observed);
        check(worker.submit_snapshot(sample));
        const auto full = await_worker(worker, [](const auto& update) { return update.finished; });
        check(full.state == Worker::State::Full && full.pending == 0 && !full.record && !worker.submit_snapshot(sample));
    }
    {
        Worker worker(dir, scope, true, true);
        const auto ready = await_worker(worker, [](const auto& update) { return update.state != Worker::State::Opening; });
        check(ready.state == Worker::State::Ready && ready.prior_records == 3);
        // Pending includes completed but unread results, so overload is deterministic
        // regardless of storage speed. No additional submission is accepted.
        for (std::size_t count = 0; count < Worker::capacity; ++count) { check(worker.submit_snapshot(sample)); }
        check(!worker.submit_snapshot(sample));
        const auto failed = await_worker(worker, [](const auto& update) { return update.finished; });
        check(failed.state == Worker::State::Failed && failed.pending == 0 && !failed.record);
        check(!worker.submit_passive({}));
    }
    std::size_t prior = 0;
    {
        EvidenceStore reopened(dir, scope, true, true);
        prior = reopened.records();
        check(prior >= 3 && prior <= 3 + Worker::capacity);
    }
    {
        Worker worker(dir, scope, true, true);
        const auto ready = await_worker(worker, [](const auto& update) { return update.state != Worker::State::Opening; });
        check(ready.state == Worker::State::Ready && ready.prior_records == prior);
        check(worker.submit_snapshot(sample));
        worker.stop();
        check(!worker.submit_snapshot(sample));
        const auto stopped = await_worker(worker, [](const auto& update) { return update.finished; });
        check(stopped.state == Worker::State::Stopped && stopped.pending == 0 && !stopped.record);
    }
    {
        EvidenceStore reopened(dir, scope, true, true);
        check(reopened.records() >= prior && reopened.records() <= prior + 1);
    }
    {
        Worker worker(fixture.path + "/missing", scope, true, true);
        const auto failed = await_worker(worker, [](const auto& update) { return update.finished; });
        check(failed.state == Worker::State::Failed && !failed.record && !worker.submit_snapshot(sample));
    }
    {
        Worker worker(dir, scope, true, true);
        const auto ready = await_worker(worker, [](const auto& update) { return update.state != Worker::State::Opening; });
        check(ready.state == Worker::State::Ready);
        check(worker.submit_passive({256, 1, 0, 0, 256}));
        const auto failed = await_worker(worker, [](const auto& update) { return update.finished; });
        check(failed.state == Worker::State::Failed && !failed.record && failed.pending == 0);
    }
    std::cout << "LIVE6D.1 bounded background evidence, durable ordering and withdrawal: PASS\n";
}
void rotation_contract() {
    Fixture fixture;
    const auto& dir = fixture.path;
    const auto first = dir + "/observations-v1.bin";
    const auto second = dir + "/observations-v1-1.bin";
    const auto third = dir + "/observations-v1-2.bin";
    const knetsentry::core::live_lan::Binding scope{"test0", 2, 0xc0a80102U, 0xffffff00U};
    const knetsentry::core::live_lan::Snapshot sample{{17, 23}, {}, 32};
    // Existing single-file stream becomes the first segment without rewriting it.
    {
        EvidenceStore store(dir, scope, true, true, 2);
        check(store.append_snapshot(sample) == Outcome::Stored);
        check(store.append_snapshot(sample) == Outcome::Stored);
        check(store.append_snapshot(sample) == Outcome::Full);
        check(!fs::exists(second));
    }
    {
        EvidenceStore store(dir, scope, true, true, 2, 3);
        check(store.append_passive({256, 1, 0, 0, 256}) == Outcome::Invalid);
        check(!fs::exists(second));
    }
    // A valid empty final segment models restart after directory entry creation.
    { std::ofstream tail(second, std::ios::binary); check(static_cast<bool>(tail)); }
    check(::chmod(second.c_str(), 0600) == 0);
    {
        Worker worker(dir, scope, true, true, 2, 3);
        const auto ready = await_worker(worker, [](const auto& update) { return update.state != Worker::State::Opening; });
        check(ready.state == Worker::State::Ready && ready.prior_records == 2);
        knetsentry::detection::live::SessionDetector detector(scope, ready.prior_records, false);
        for (std::uint64_t seq = 3; seq <= 6; ++seq) {
            check(worker.submit_snapshot(sample));
            const auto update = await_worker(worker, [](const auto& value) { return value.record.has_value() || value.state != Worker::State::Ready; });
            check(update.record && update.record->sequence == seq && detector.consume(*update.record));
        }
        check(detector.connections().active && detector.connections().first_sequence == 3 && detector.connections().last_sequence == 6);
        check(worker.submit_snapshot(sample));
        const auto full = await_worker(worker, [](const auto& update) { return update.finished; });
        check(full.state == Worker::State::Full && !full.record);
    }
    for (const auto& path : {first, second, third}) {
        struct stat st{};
        check(::stat(path.c_str(), &st) == 0 && (st.st_mode & 07777) == 0600 && st.st_nlink == 1);
        check(fs::file_size(path) == 2 * EvidenceStore::record_bytes);
    }
    {
        EvidenceStore store(dir, scope, true, true, 2, 3);
        check(store.records() == 6 && !store.read(7));
        for (std::size_t seq = 1; seq <= 6; ++seq) {
            const auto record = store.read(seq);
            check(record && record->sequence == seq && record->values[3] == 32);
        }
        check(store.read(1)->session != store.read(3)->session && store.read(3)->session == store.read(6)->session);
        check(store.append_snapshot(sample) == Outcome::Full);
        fs::rename(second, dir + "/moved");
        check(store.append_snapshot(sample) == Outcome::Unavailable && !store.read(1));
        fs::rename(dir + "/moved", second);
        check(store.append_snapshot(sample) == Outcome::Unavailable);
    }
    rejected([&] { EvidenceStore denied(dir, scope, true, true, 2, 2); });
    rejected([&] { EvidenceStore denied(dir, scope, true, true, 3, 3); });
    fs::rename(second, dir + "/moved");
    rejected([&] { EvidenceStore denied(dir, scope, true, true, 2, 3); });
    check(!fs::exists(second));
    fs::rename(dir + "/moved", second);
    fs::rename(first, dir + "/moved-first");
    rejected([&] { EvidenceStore denied(dir, scope, true, true, 2, 3); });
    check(!fs::exists(first));
    fs::rename(dir + "/moved-first", first);
    fs::rename(second, dir + "/moved");
    fs::create_symlink(dir + "/moved", second);
    rejected([&] { EvidenceStore denied(dir, scope, true, true, 2, 3); });
    fs::remove(second);
    fs::rename(dir + "/moved", second);
    fs::create_hard_link(second, dir + "/alias");
    rejected([&] { EvidenceStore denied(dir, scope, true, true, 2, 3); });
    fs::remove(dir + "/alias");
    { std::ofstream stream(third, std::ios::binary | std::ios::app); stream.put('x'); check(static_cast<bool>(stream)); }
    rejected([&] { EvidenceStore denied(dir, scope, true, true, 2, 3); });
    check(fs::file_size(third) == 2 * EvidenceStore::record_bytes + 1);
    fs::resize_file(third, 2 * EvidenceStore::record_bytes); // fixture only
    // Break the cross-segment chain while preserving the record length.
    { std::fstream stream(second, std::ios::binary | std::ios::in | std::ios::out); stream.seekp(100); stream.put('x'); check(static_cast<bool>(stream)); }
    rejected([&] { EvidenceStore denied(dir, scope, true, true, 2, 3); });
    std::cout << "LIVE6D.2 segmented evidence, global sequence, bounded retention and recovery: PASS\n";
}
void review_contract() {
    namespace live = knetsentry::storage::live;
    using live::ReviewAction;
    Fixture fixture;
    const auto& dir = fixture.path;
    const auto ledger = dir + "/local-reviews-v1.bin";
    const knetsentry::core::live_lan::Binding scope{"test0", 2, 0xc0a80102U, 0xffffff00U};
    const knetsentry::core::live_lan::Snapshot high{{17, 23}, {}, 32}, low{{18, 24}, {}, 24};
    std::vector<live::ReviewRecord> committed;
    {
        // Denied command must not create a journal or publish a completion.
        Worker worker(dir, scope, true, true, 4, 4);
        const auto ready = await_worker(worker, [](const auto& update) { return update.state != Worker::State::Opening; });
        check(ready.state == Worker::State::Ready);
        check(worker.submit_review({ReviewAction::Activate, Kind::KernelSnapshot, 1, 1, 0}));
        const auto denied = await_worker(worker, [](const auto& update) { return update.finished; });
        check(denied.state == Worker::State::ReviewFailed && !denied.review && !denied.record);
        check(!worker.submit_review({ReviewAction::Activate, Kind::KernelSnapshot, 1, 1, 0}));
        check(!fs::exists(ledger));
    }
    {
        Worker worker(dir, scope, true, true, 4, 4);
        const auto ready = await_worker(worker, [](const auto& update) { return update.state != Worker::State::Opening; });
        check(ready.state == Worker::State::Ready && ready.prior_records == 0);
        knetsentry::detection::live::SessionDetector detector(scope, 0, true);
        const auto observe = [&](bool kernel, bool elevated) {
            check(kernel ? worker.submit_snapshot(elevated ? high : low) :
                worker.submit_passive({1, 0, 0, 0, elevated ? 256U : 128U}));
            const auto update = await_worker(worker, [](const auto& value) { return value.record.has_value() || value.state != Worker::State::Ready; });
            check(update.record && !update.review && detector.consume(*update.record));
        };
        const auto transition = [&](live::ReviewCommand command) {
            check(worker.submit_review(command));
            const auto update = await_worker(worker, [](const auto& value) { return value.review.has_value() || value.state != Worker::State::Ready; });
            check(update.review && !update.record && update.review->action == command.action);
            committed.push_back(*update.review);
        };
        for (int i = 0; i < 3; ++i) { observe(true, true); observe(false, true); }
        check(detector.connections().active && detector.sampling_limit().active);
        transition({ReviewAction::Activate, Kind::KernelSnapshot, 5, 5, 0});
        transition({ReviewAction::Activate, Kind::PassiveBatch, 6, 6, 0});
        check(committed.at(0).first == 1 && committed.at(1).first == 2);
        transition({ReviewAction::Acknowledge, Kind::KernelSnapshot, 5, 5, 1});
        check(committed.back().revision == 2 && detector.connections().active);
        for (int i = 0; i < 3; ++i) { observe(true, false); }
        check(!detector.connections().active && detector.sampling_limit().active);
        transition({ReviewAction::Recover, Kind::KernelSnapshot, 5, 9, 0});
        check(committed.back().revision == 3 && committed.back().first == 7);
        worker.stop();
        check(await_worker(worker, [](const auto& value) { return value.finished; }).state == Worker::State::Stopped);
    }
    {
        EvidenceStore store(dir, scope, true, true, 4, 4);
        check(!store.review_history(false));
        const auto history = store.review_history(true);
        check(history && *history == committed && store.records() == 9);
        check(!store.record_review({ReviewAction::Acknowledge, Kind::PassiveBatch, 6, 6, 1}, false));
        check(!store.record_review({ReviewAction::Acknowledge, Kind::PassiveBatch, 6, 6, 2}, true));
        check(!store.record_review({ReviewAction::Acknowledge, Kind::KernelSnapshot, 5, 5, 3}, true));
        check(!store.record_review({ReviewAction::Activate, Kind::PassiveBatch, 6, 6, 0}, true));
        check(!store.record_review({ReviewAction::Recover, Kind::PassiveBatch, 6, 9, 0}, true));
        check(!store.record_review({ReviewAction::Activate, Kind::KernelSnapshot, 9, 9, 0}, true));
        const auto acknowledged = store.record_review({ReviewAction::Acknowledge, Kind::PassiveBatch, 6, 6, 1}, true);
        check(acknowledged && acknowledged->revision == 2);
        committed.push_back(*acknowledged);
        check(!store.record_review({ReviewAction::Acknowledge, Kind::PassiveBatch, 6, 6, 2}, true));
        check(store.append_snapshot(high) == Outcome::Stored);
        check(!store.record_review({ReviewAction::Activate, Kind::KernelSnapshot, 10, 10, 0}, true));
        check(store.review_history(true) == committed);
        fs::rename(ledger, dir + "/moved-review");
        check(!store.review_history(true));
        check(store.append_snapshot(high) == Outcome::Unavailable);
        fs::rename(dir + "/moved-review", ledger);
        check(!store.review_history(true));
    }
    struct stat st{};
    check(::stat(ledger.c_str(), &st) == 0 && (st.st_mode & 07777) == 0600 && st.st_nlink == 1);
    check(fs::file_size(ledger) == committed.size() * EvidenceStore::record_bytes);
    const auto refused = [&] {
        EvidenceStore store(dir, scope, true, true, 4, 4);
        check(!store.review_history(true));
    };
    fs::create_hard_link(ledger, dir + "/alias"); refused(); fs::remove(dir + "/alias");
    fs::rename(ledger, dir + "/moved-review");
    fs::create_symlink(dir + "/moved-review", ledger); refused();
    fs::remove(ledger); fs::rename(dir + "/moved-review", ledger);
    { std::ofstream stream(ledger, std::ios::binary | std::ios::app); stream.put('x'); check(static_cast<bool>(stream)); }
    refused();
    check(fs::file_size(ledger) == committed.size() * EvidenceStore::record_bytes + 1U);
    fs::resize_file(ledger, committed.size() * EvidenceStore::record_bytes); // fixture only
    { std::fstream stream(ledger, std::ios::binary | std::ios::in | std::ios::out); stream.seekp(100); stream.put('x'); check(static_cast<bool>(stream)); }
    refused();
    // Refuse a file beyond the bounded transition inventory before replay.
    fs::resize_file(ledger, (EvidenceStore::max_review_transitions + 1U) * EvidenceStore::record_bytes);
    refused();
    check(fs::file_size(ledger) == (EvidenceStore::max_review_transitions + 1U) * EvidenceStore::record_bytes);
    {
        Worker worker(dir, scope, true, true, 4, 4);
        const auto failed = await_worker(worker, [](const auto& update) { return update.finished; });
        check(failed.state == Worker::State::ReviewFailed && !failed.review && !failed.record);
    }
    std::cout << "LIVE6D.3 local review journal, durable acknowledgement and recovery: PASS\n";
}
void kernel_fixture() {
    check(::geteuid() != 0);
    namespace lan = knetsentry::core::live_lan;
    const lan::Binding binding{"kslive0", ::if_nametoindex("kslive0"), 0xc0a8fb0aU, 0xffffff00U};
    const auto sample = lan::sample(binding, true);
    check(sample && sample->neighbors.size() == 1 && sample->local_tcp_connections == 1);
    Fixture fixture;
    {
        EvidenceStore store(fixture.path, binding, true, true);
        knetsentry::detection::live::SessionDetector detector(binding, store.records(), false);
        check(store.append_snapshot(*sample) == Outcome::Stored);
        const auto admitted = store.read(store.records());
        check(admitted && detector.consume(*admitted) && detector.connections().observed &&
            !detector.connections().active && detector.connections().last_sequence == 1);
    }
    {
        Worker worker(fixture.path, binding, true, true);
        const auto ready = await_worker(worker, [](const auto& update) { return update.state != Worker::State::Opening; });
        check(ready.state == Worker::State::Ready && ready.prior_records == 1);
        check(worker.submit_snapshot(*sample));
        const auto result = await_worker(worker, [](const auto& update) { return update.record.has_value() || update.state != Worker::State::Ready; });
        check(result.record && result.record->sequence == 2 && result.record->kind == Kind::KernelSnapshot);
    }
    EvidenceStore store(fixture.path, binding, true, true);
    check(store.records() == 2);
    const auto stored = store.read(1);
    const auto background = store.read(2);
    check(stored && background && stored->values == background->values && stored->session != background->session);
    check(stored && stored->kind == Kind::KernelSnapshot && stored->local_address == binding.address &&
        stored->values == std::array<std::uint64_t, 5>{sample->counters.received, sample->counters.transmitted, 1, 1, 0});
}
void passive_fixture(char** argv) {
    check(::geteuid() != 0);
    namespace lan = knetsentry::core::live_lan;
    const lan::Binding binding{"kslive2", ::if_nametoindex("kslive2"), 0xc0a8fc0aU, 0xffffff00U};
    check(lan::sample(binding, true).has_value());
    std::array<unsigned int, 5> values{};
    for (std::size_t index = 0; index < values.size(); ++index) {
        const std::string_view field(argv[index + 2]);
        const auto parsed = std::from_chars(field.data(), field.data() + field.size(), values[index]);
        check(parsed.ec == std::errc{} && parsed.ptr == field.data() + field.size());
    }
    check(values[1] > 0 && values[3] == 0);
    Fixture fixture;
    {
        EvidenceStore store(fixture.path, binding, true, true);
        knetsentry::detection::live::SessionDetector detector(binding, store.records(), true);
        check(store.append_passive({values[0], values[1], values[2], values[3], values[4]}) == Outcome::Stored);
        const auto admitted = store.read(store.records());
        check(admitted && detector.consume(*admitted) && detector.sampling_limit().observed &&
            !detector.sampling_limit().active && detector.sampling_limit().last_sequence == 1);
    }
    {
        Worker worker(fixture.path, binding, true, true);
        const auto ready = await_worker(worker, [](const auto& update) { return update.state != Worker::State::Opening; });
        check(ready.state == Worker::State::Ready && ready.prior_records == 1);
        check(worker.submit_passive({values[0], values[1], values[2], values[3], values[4]}));
        const auto result = await_worker(worker, [](const auto& update) { return update.record.has_value() || update.state != Worker::State::Ready; });
        check(result.record && result.record->sequence == 2 && result.record->kind == Kind::PassiveBatch);
    }
    EvidenceStore store(fixture.path, binding, true, true);
    check(store.records() == 2);
    const auto stored = store.read(1);
    const auto background = store.read(2);
    check(stored && background && stored->values == background->values && stored->session != background->session);
    check(stored && stored->kind == Kind::PassiveBatch && stored->local_address == binding.address &&
        stored->values == std::array<std::uint64_t, 5>{values[0], values[1], values[2], values[3], values[4]});
}
} // namespace
int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--kernel-fixture") {
            kernel_fixture();
            std::cout << "LIVE3 isolated genuine kernel sample durably admitted and reopened: PASS\n"
                         "LIVE4 isolated genuine kernel sample evaluated: PASS\n"
                         "LIVE6D.1 isolated kernel background admission and reopen: PASS\n";
            return 0;
        }
        if (argc == 7 && std::string_view(argv[1]) == "--passive-fixture") {
            passive_fixture(argv);
            std::cout << "LIVE3 isolated genuine passive aggregate durably admitted and reopened: PASS\n"
                         "LIVE4 isolated genuine passive aggregate evaluated: PASS\n"
                         "LIVE6D.1 isolated passive background admission and reopen: PASS\n";
            return 0;
        }
        if (argc != 1) { return 2; }
        run();
        worker_contract();
        rotation_contract();
        review_contract();
    } catch (const std::exception&) { std::cerr << "LIVE3 evidence contract: FAIL\n"; return 1; }
    std::cout << "LIVE3 consent, typed bounds, durable reopen, quota, path and integrity rejection: PASS\n";
    return 0;
}
