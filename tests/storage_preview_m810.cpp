// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage_preview.hpp"
#include <knetsentry/storage/location_policy.hpp>
#include <iostream>
#include <stdexcept>

namespace preview = knetsentry::desktop::storage_preview;
namespace {
void check(bool value) { if (!value) { throw std::runtime_error("M8.10 native preview contract failed"); } }
}
int main() try {
    check(preview::valid_path("/var/tmp/raw evidence"));
    check(preview::valid_path("/", true) && !preview::valid_path("/"));
    for (const auto* bad : {"relative", "/tmp/../raw", "/tmp//raw", "/tmp/raw/", "/tmp/./raw", "/tmp/<b>", "/tmp/a\nb"}) {
        check(!preview::valid_path(bad));
    }
    check(preview::independent("/raw", "/index"));
    check(preview::independent("/raw", "/raw2"));
    check(!preview::independent("/raw", "/raw"));
    check(!preview::independent("/raw", "/raw/index"));
    check(!preview::independent("/raw/index", "/raw"));
    const auto mounts = preview::parse_mounts(
        "11 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        "12 11 8:2 / /media/my\\040disk rw shared:1 - xfs /dev/sdb1 rw\n"
        "13 12 0:7 / /media/my\\040disk/network rw - nfs host:/share rw\n"
        "14 11 0:8 / /tmp rw - tmpfs tmpfs rw\n");
    check(mounts.size() == 4 && mounts.at(1).path == "/media/my disk" && mounts.at(1).id == 12);
    check(preview::supported(mounts.at(0).filesystem) && preview::supported(mounts.at(1).filesystem));
    check(!preview::supported(mounts.at(2).filesystem) && !preview::supported(mounts.at(3).filesystem));
    check(!preview::supported("overlay") && !preview::supported("autofs"));
    check(knetsentry::storage::allowed_storage_filesystem(BTRFS_SUPER_MAGIC) &&
        knetsentry::storage::allowed_storage_filesystem(F2FS_SUPER_MAGIC) &&
        !knetsentry::storage::allowed_storage_filesystem(TMPFS_MAGIC));
    for (const auto* bad : {"", "broken\n", "0 1 8:1 / / rw - ext4 /dev/sda1 rw\n", "11 1 8:1 / /bad\\999 rw - ext4 /dev/sda1 rw\n"}) {
        bool rejected = false;
        try { static_cast<void>(preview::parse_mounts(bad)); }
        catch (const std::runtime_error&) { rejected = true; }
        check(rejected);
    }
    bool rejected = false;
    try { static_cast<void>(preview::inspect("/tmp/../raw")); }
    catch (const std::runtime_error&) { rejected = true; }
    check(rejected);
    std::cout << "M8.10 bounded mount parsing, path and filesystem policy: PASS\n";
    return 0;
} catch (...) { std::cerr << "M8.10 native preview contract: FAIL\n"; return 1; }
