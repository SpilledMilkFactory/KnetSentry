// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include <knetsentry/storage/live_evidence.hpp>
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
    EvidenceStore store(fixture.path, binding, true, true);
    const auto stored = store.read(1);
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
    EvidenceStore store(fixture.path, binding, true, true);
    const auto stored = store.read(1);
    check(stored && stored->kind == Kind::PassiveBatch && stored->local_address == binding.address &&
        stored->values == std::array<std::uint64_t, 5>{values[0], values[1], values[2], values[3], values[4]});
}
} // namespace
int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--kernel-fixture") {
            kernel_fixture();
            std::cout << "LIVE3 isolated genuine kernel sample durably admitted and reopened: PASS\n"
                         "LIVE4 isolated genuine kernel sample evaluated: PASS\n";
            return 0;
        }
        if (argc == 7 && std::string_view(argv[1]) == "--passive-fixture") {
            passive_fixture(argv);
            std::cout << "LIVE3 isolated genuine passive aggregate durably admitted and reopened: PASS\n"
                         "LIVE4 isolated genuine passive aggregate evaluated: PASS\n";
            return 0;
        }
        if (argc != 1) { return 2; }
        run();
    } catch (const std::exception&) { std::cerr << "LIVE3 evidence contract: FAIL\n"; return 1; }
    std::cout << "LIVE3 consent, typed bounds, durable reopen, quota, path and integrity rejection: PASS\n";
    return 0;
}
