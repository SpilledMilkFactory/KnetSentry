// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/detection/live_detection.hpp>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <cstdlib>
#include <sys/stat.h>

namespace {
namespace live = knetsentry::storage::live;
namespace lan = knetsentry::core::live_lan;
using knetsentry::detection::live::SessionDetector;
void check(bool condition) { if (!condition) { throw std::runtime_error("contract"); } }
struct Fixture {
    std::string path;
    Fixture() {
        char name[] = "/var/tmp/ks-live4-XXXXXX";
        if (::mkdtemp(name) == nullptr) { throw std::runtime_error("fixture"); }
        path = name;
    }
    ~Fixture() { std::error_code error; std::filesystem::remove_all(path, error); }
};
void run() {
    const lan::Binding scope{"test0", 2, 0xc0a80102U, 0xffffff00U};
    Fixture fixture;
    { // Prior history must not activate the new session.
        live::EvidenceStore prior(fixture.path, scope, true, true);
        for (int i = 0; i < 3; ++i) { check(prior.append_snapshot({{}, {}, 40}) == live::Outcome::Stored); }
    }
    live::EvidenceStore store(fixture.path, scope, true, true);
    SessionDetector detector(scope, store.records(), true);
    check(detector.valid() && !detector.connections().observed && !detector.sampling_limit().active);
    const auto kernel = [&](std::size_t count) {
        check(store.append_snapshot({{}, {}, count}) == live::Outcome::Stored);
        const auto record = store.read(store.records());
        check(record && detector.consume(*record));
    };
    const auto passive = [&](unsigned int examined) {
        check(store.append_passive({1, 0, 0, 0, examined}) == live::Outcome::Stored);
        const auto record = store.read(store.records());
        check(record && detector.consume(*record));
    };
    kernel(32); passive(256); kernel(33); passive(256);
    check(!detector.connections().active && !detector.sampling_limit().active);
    kernel(32); passive(256);
    check(detector.connections().active && detector.connections().first_sequence == 4 && detector.connections().last_sequence == 8);
    check(detector.sampling_limit().active && detector.sampling_limit().first_sequence == 5 && detector.sampling_limit().last_sequence == 9);
    kernel(24); kernel(25); kernel(24); kernel(24);
    check(detector.connections().active);
    kernel(24); check(!detector.connections().active && detector.connections().first_sequence == 0);
    passive(128); passive(128); check(detector.sampling_limit().active);
    passive(128); check(!detector.sampling_limit().active);
    passive(256); passive(256); passive(256);
    detector.withdraw_passive();
    check(!detector.passive_available() && !detector.sampling_limit().active && !detector.sampling_limit().observed);
    kernel(32); kernel(32); detector.reset_connections(); kernel(32); check(!detector.connections().active);
    const auto latest = store.read(store.records());
    check(latest && !detector.consume(*latest) && !detector.valid() && !detector.connections().observed);
    // Negative typed-input tests, independent of the evidence store's own checks.
    const auto reject = [&](live::EvidenceRecord record, bool passive_enabled = true) {
        SessionDetector fresh(scope, 0, passive_enabled);
        check(!fresh.consume(record) && !fresh.valid() && !fresh.connections().active && !fresh.sampling_limit().active);
    };
    const live::EvidenceRecord baseline{{1, 2}, 1, 100, live::Kind::KernelSnapshot, scope.index, scope.address, scope.mask, {0, 0, 0, 32, 0}};
    auto bad = baseline; bad.sequence = 2; reject(bad);
    bad = baseline; bad.local_address ^= 1U; reject(bad);
    bad = baseline; bad.interface_index = 3; reject(bad);
    bad = baseline; bad.mask = 0; reject(bad);
    bad = baseline; bad.received_ms = 0; reject(bad);
    bad = baseline; bad.session = {}; reject(bad);
    bad = baseline; bad.values[3] = 4097; reject(bad);
    bad = baseline; bad.values[4] = 1; reject(bad);
    bad = baseline; bad.kind = live::Kind::PassiveBatch; bad.values = {1, 0, 0, 0, 1}; reject(bad, false);
    bad.values = {256, 256, 0, 0, 256}; reject(bad);
    bad.values = {1, 0, 0, 2, 1}; reject(bad);
    SessionDetector mixed(scope, 0, false);
    check(mixed.consume(baseline));
    bad = baseline; bad.sequence = 2; bad.session = {2, 3}; check(!mixed.consume(bad) && !mixed.valid());
    SessionDetector historical(scope, 3, false); check(!historical.consume(baseline));
    SessionDetector rotated(scope, live::EvidenceStore::max_records, false);
    auto boundary = baseline;
    boundary.sequence = live::EvidenceStore::max_records + 1U;
    check(rotated.consume(boundary) && rotated.connections().last_sequence == boundary.sequence);
    SessionDetector capacity(scope, live::EvidenceStore::max_total_records, false);
    boundary.sequence = live::EvidenceStore::max_total_records + 1U;
    check(!capacity.consume(boundary));
}
} // namespace
int main() {
    try { run(); }
    catch (const std::exception&) { std::cerr << "LIVE4 detection contract: FAIL\n"; return 1; }
    std::cout << "LIVE4 durable current-session detection, hysteresis, provenance and withdrawal: PASS\n";
    return 0;
}
