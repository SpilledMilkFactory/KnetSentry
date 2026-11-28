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
    check(preview::supported(mounts.at(2).filesystem) && !preview::supported(mounts.at(3).filesystem));
    check(preview::select_mount(mounts, "/media/my disk/network/share") == mounts.at(2));
    struct FilesystemCase { std::string_view name; long magic; };
    const FilesystemCase expanded[] = {
        {"ntfs", 0x5346544eL}, {"ntfs3", 0x7366746eL}, {"fuseblk", FUSE_SUPER_MAGIC},
        {"vfat", MSDOS_SUPER_MAGIC}, {"msdos", MSDOS_SUPER_MAGIC}, {"exfat", EXFAT_SUPER_MAGIC},
        {"nfs", NFS_SUPER_MAGIC}, {"nfs4", NFS_SUPER_MAGIC}, {"cifs", CIFS_SUPER_MAGIC},
        {"cifs", SMB2_SUPER_MAGIC}, {"smb3", SMB2_SUPER_MAGIC}, {"smbfs", SMB_SUPER_MAGIC}
    };
    for (const auto& entry : expanded) {
        check(preview::supported(entry.name) && preview::matches_filesystem(entry.name, entry.magic));
        check(!preview::matches_filesystem(entry.name, EXT4_SUPER_MAGIC));
        check(!preview::matches_filesystem("ext4", entry.magic));
        check(!knetsentry::storage::allowed_storage_filesystem(entry.name));
        check(!knetsentry::storage::allowed_storage_filesystem(entry.magic));
    }
    for (const auto* name : {"fuse", "fuse.sshfs", "fuse.gvfsd-fuse", "autofs", "overlay", "tmpfs", "samba"}) {
        check(!preview::supported(name) && !preview::matches_filesystem(name, FUSE_SUPER_MAGIC));
    }
    const auto removable = preview::parse_mounts(
        "21 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        "22 21 0:8 / /run rw - tmpfs tmpfs rw\n"
        "23 22 8:2 / /run/media/user/USB rw - vfat /dev/sdb1 rw\n"
        "24 21 0:9 / /auto rw - autofs systemd rw\n"
        "25 24 0:10 / /auto/share rw - nfs4 host:/share rw\n"
        "26 21 0:11 / /remote rw - cifs //host/share rw\n"
        "27 26 8:3 / /remote/nested rw - ext4 /dev/sdc1 rw\n"
        "28 21 0:12 / /stack rw - autofs systemd rw\n"
        "29 28 0:13 / /stack rw - nfs4 host:/share rw\n");
    check(preview::select_mount(removable, "/run/media/user/USB/raw") == removable.at(2));
    check(preview::select_mount(removable, "/remote/index") == removable.at(5));
    for (const auto* path : {"/run/raw", "/auto", "/auto/share/raw", "/remote/nested/raw", "/stack/raw"}) {
        bool refused = false;
        try { static_cast<void>(preview::select_mount(removable, path)); }
        catch (const std::runtime_error&) { refused = true; }
        check(refused);
    }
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
    std::cout << "M8.10 expanded preview policy and unchanged writer eligibility: PASS\n";
    std::cout << "M8.10 bounded mount parsing, path and filesystem policy: PASS\n";
    return 0;
} catch (...) { std::cerr << "M8.10 native preview contract: FAIL\n"; return 1; }
