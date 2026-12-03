// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage_preview.hpp"
#include "storage_locations.hpp"
#include <filesystem>
#include <algorithm>
#include <cstdlib>
#include <knetsentry/storage/location_policy.hpp>
#include <knetsentry/storage/network_mount_policy.hpp>
#include <iostream>
#include <stdexcept>

namespace preview = knetsentry::desktop::storage_preview;
namespace {
void check(bool value) { if (!value) { throw std::runtime_error("M8.10 native preview contract failed"); } }
}
int main() try {
    using Pressure = preview::CapacityPressure;
    const auto reading = preview::parse_capacity("OK\n100000000000\n12345678900\n");
    check(reading && reading->total == 100'000'000'000ULL && reading->available == 12'345'678'900ULL);
    check(preview::parse_capacity("OK\n18446744073709551615\n0\n").has_value());
    for (const auto* invalid : {"", "OK\n", "OK\n0\n0\n", "OK\n10\n11\n", "OK\n10\n-1\n",
             "OK\n10\n1\nextra\n", "OK\n10\n1", "OK\n18446744073709551616\n0\n", "OK\n10\n1a\n"}) {
        check(!preview::parse_capacity(invalid));
    }
    check(!preview::parse_capacity(std::string(65, '1')));
    check(preview::capacity_pressure({100'000'000'000ULL, 10'000'000'001ULL}) == Pressure::Normal);
    check(preview::capacity_pressure({100'000'000'000ULL, 10'000'000'000ULL}) == Pressure::Low);
    check(preview::capacity_pressure({100'000'000'000ULL, 1'000'000'000ULL}) == Pressure::Critical);
    check(preview::capacity_pressure({2'000'000'000ULL, 1'000'000'000ULL}) == Pressure::Low);
    check(preview::capacity_pressure({2'000'000'000ULL, 100'000'000ULL}) == Pressure::Critical);
    check(preview::capacity_pressure({100'000'000'000ULL, 0}) == Pressure::Full);
    check(preview::capacity_pressure({100'000'000'000ULL, 1}) == Pressure::Critical);
    std::cout << "UX15 bounded capacity response and pressure thresholds: PASS\n";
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
        check(knetsentry::storage::allowed_storage_filesystem(entry.name) == (entry.name == "ntfs3"));
        check(knetsentry::storage::allowed_storage_filesystem(entry.magic) == (entry.name == "ntfs3"));
    }
    // Linux 7.0 may expose the read-only NTFS3 compatibility alias as ntfs.
    check(preview::matches_filesystem("ntfs", knetsentry::storage::ntfs3_magic));
    check(!knetsentry::storage::allowed_storage_filesystem(std::string_view("ntfs")));
    check(!knetsentry::storage::allowed_storage_filesystem(0x5346544eL));
    check(!knetsentry::storage::allowed_storage_filesystem(FUSE_SUPER_MAGIC));
    std::cout << "UX19.1 legacy NTFS alias inspection and generic FUSE writer refusal: PASS\n";
    check(!knetsentry::storage::allowed_storage_filesystem(std::string_view("vfat")));
    check(!knetsentry::storage::allowed_storage_filesystem(std::string_view("exfat")));
    check(!knetsentry::storage::allowed_storage_filesystem(MSDOS_SUPER_MAGIC));
    check(!knetsentry::storage::allowed_storage_filesystem(EXFAT_SUPER_MAGIC));
    std::cout << "UX19.2 FAT32/exFAT direct writer boundary: PASS\n";
    check(preview::direct_writer_candidate("vfat", MSDOS_SUPER_MAGIC, true, false));
    check(preview::direct_writer_candidate("exfat", EXFAT_SUPER_MAGIC, true, false));
    check(preview::direct_writer_candidate("fuseblk", FUSE_SUPER_MAGIC, true, true));
    check(!preview::direct_writer_candidate("fuseblk", FUSE_SUPER_MAGIC, true, false));
    check(!preview::direct_writer_candidate("fuseblk", FUSE_SUPER_MAGIC, false, true));
    check(!preview::direct_writer_candidate("vfat", MSDOS_SUPER_MAGIC, false, true));
    check(!preview::direct_writer_candidate("exfat", MSDOS_SUPER_MAGIC, true, true));
    check(!preview::direct_writer_candidate("fuse.sshfs", FUSE_SUPER_MAGIC, true, true));
    check(!preview::direct_writer_candidate("ntfs", 0x7366746eL, true, true));
    check(!preview::direct_writer_candidate("nfs4", NFS_SUPER_MAGIC, true, true));
    std::cout << "UX19 configured direct desktop candidate and refusal policy: PASS\n";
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
    const auto native_auto = preview::parse_mounts(
        "31 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        "32 31 0:9 / /auto rw - autofs systemd rw\n"
        "33 32 8:2 / /auto/disk rw - xfs /dev/sdb1 rw\n"
        "34 31 0:10 / /stack rw - autofs systemd rw\n"
        "35 34 8:3 / /stack rw - btrfs /dev/sdc1 rw\n");
    check(preview::select_mount(native_auto, "/auto/disk/raw") == native_auto.at(2));
    check(preview::select_mount(native_auto, "/stack/index") == native_auto.at(4));
    auto reversed = native_auto;
    std::reverse(reversed.begin(), reversed.end());
    check(preview::select_mount(reversed, "/stack/index") == native_auto.at(4));
    const auto refuses = [](const std::vector<preview::Mount>& table, const char* path) {
        try { static_cast<void>(preview::select_mount(table, path)); }
        catch (const std::runtime_error&) { return true; }
        return false;
    };
    check(refuses(native_auto, "/auto/unmounted"));
    auto wrong_parent = native_auto;
    wrong_parent.at(2).parent_id = 31;
    check(refuses(wrong_parent, "/auto/disk/raw"));
    wrong_parent = native_auto;
    wrong_parent.at(4).parent_id = 31;
    check(refuses(wrong_parent, "/stack/index"));
    auto ambiguous = native_auto;
    ambiguous.push_back({36, 34, "/stack", "f2fs"});
    check(refuses(ambiguous, "/stack/index"));
    auto expired = native_auto;
    expired.pop_back();
    check(refuses(expired, "/stack/index"));
    std::cout << "UX19 mounted native automount topology and unresolved/ambiguous refusal: PASS\n";
    using knetsentry::storage::NetworkProfile;
    using knetsentry::storage::network_mount_profile;
    constexpr auto nfs3 = "rw,vers=3,hard,proto=tcp,sec=sys,local_lock=none";
    constexpr auto nfs4 = "rw,vers=4.2,hard,proto=tcp6,sec=krb5p,local_lock=none";
    constexpr auto smb3 = "rw,vers=3.1.1,sec=ntlmssp,cache=strict,serverino,seal";
    check(network_mount_profile("nfs", "rw,nosuid,nodev", nfs3) == NetworkProfile::Nfs3);
    check(network_mount_profile("nfs4", "rw", nfs4) == NetworkProfile::Nfs4);
    check(network_mount_profile("cifs", "rw", smb3) == NetworkProfile::Smb3);
    check(network_mount_profile("smb3", "rw", smb3) == NetworkProfile::Smb3);
    check(network_mount_profile("smbfs", "rw", smb3) == NetworkProfile::Unsupported);
    check(network_mount_profile("ext4", "rw", smb3) == NetworkProfile::NotNetwork);
    for (const auto* suffix : {",soft", ",softerr", ",softreval", ",nolock", ",ro", ",local_lock=all", ",vers=4.2", ",", ",=bad", ",bad=", ",bad\noption"}) {
        check(network_mount_profile("nfs", "rw", std::string(nfs3) + suffix) == NetworkProfile::Unsafe);
    }
    for (const auto* suffix : {",nobrl", ",noperm", ",locallease", ",noserverino", ",nonstrictsync", ",guest", ",multiuser", ",fsc", ",cache=loose"}) {
        check(network_mount_profile("cifs", "rw", std::string(smb3) + suffix) == NetworkProfile::Unsafe);
    }
    check(network_mount_profile("nfs4", "rw", nfs3) == NetworkProfile::Unsupported);
    check(network_mount_profile("nfs", "rw,vers=4.2", nfs3) == NetworkProfile::Unsafe);
    check(network_mount_profile("nfs", "ro", nfs3) == NetworkProfile::Unsafe);
    check(network_mount_profile("nfs", "rw", "rw,vers=3,hard,proto=tcp,sec=sys") == NetworkProfile::Unsafe);
    check(network_mount_profile("nfs", "rw", "rw,vers=3,hard,proto=udp,sec=sys,local_lock=none") == NetworkProfile::Unsafe);
    check(network_mount_profile("cifs", "rw", "rw,vers=2.1,sec=ntlmssp,cache=strict,serverino") == NetworkProfile::Unsupported);
    check(network_mount_profile("cifs", "rw", "rw,vers=3.1.1,sec=ntlmssp,cache=strict,serverino") == NetworkProfile::Unsafe);
    check(network_mount_profile("cifs", "rw", std::string(16385, 'x')) == NetworkProfile::Unsafe);
    std::string too_many(smb3);
    for (int i = 0; i < 257; ++i) too_many += ",opt" + std::to_string(i);
    check(network_mount_profile("cifs", "rw", too_many) == NetworkProfile::Unsafe);
    // Metadata-only mode can recognize an already mounted network leaf without
    // changing the existing writer/browse policy or activating an autofs trigger.
    check(preview::select_mount(removable, "/auto/share/raw", true) == removable.at(4));
    check(preview::select_mount(removable, "/stack/raw", true) == removable.at(8));
    check(preview::select_mount(removable, "/remote/index", true).super_options == "rw");
    const auto metadata_refuses = [](const std::vector<preview::Mount>& table, const char* path) {
        try { static_cast<void>(preview::select_mount(table, path, true)); }
        catch (const std::runtime_error&) { return true; }
        return false;
    };
    check(metadata_refuses(removable, "/auto/unmounted"));
    check(metadata_refuses(removable, "/remote/nested/raw"));
    auto wrong_remote = removable;
    wrong_remote.at(4).parent_id = 21;
    check(metadata_refuses(wrong_remote, "/auto/share/raw"));
    wrong_remote = removable;
    wrong_remote.push_back({30, 28, "/stack", "nfs4"});
    check(metadata_refuses(wrong_remote, "/stack/raw"));
    check(!preview::direct_writer_candidate("cifs", SMB2_SUPER_MAGIC, true, true));
    check(!knetsentry::storage::allowed_storage_filesystem(NFS_SUPER_MAGIC));
    check(!knetsentry::storage::allowed_storage_filesystem(SMB2_SUPER_MAGIC));
    std::cout << "UX19.3 bounded network mount profiles, mounted automount metadata and writer refusal: PASS\n";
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
    using namespace knetsentry::desktop;
    char temporary[] = "/var/tmp/ks-storage-locations-XXXXXX";
    check(::mkdtemp(temporary) != nullptr);
    struct Cleanup {
        std::filesystem::path path;
        ~Cleanup() { std::error_code error; std::filesystem::remove_all(path, error); }
    } cleanup{temporary};
    const auto config = cleanup.path / locations_directory / locations_file;
    const StorageLocations chosen{"/raw evidence", "/indexed evidence"};
    check(!load_locations(temporary));
    check(!decode_locations("KSP1\n/raw\n/raw/nested\n"));
    check(!decode_locations("KSP1\n/raw\n/index\nextra\n"));
    check(!decode_locations("KSP1\n/raw\n"));
    check(save_locations(temporary, {"/raw evidence", ""}));
    check(load_locations(temporary) == StorageLocations{"/raw evidence", ""});
    check(save_locations(temporary, {"", ""}));
    check(load_locations(temporary) == StorageLocations{"", ""});
    check(save_locations(temporary, chosen));
    check(load_locations(temporary) == chosen);
    check(!save_locations(temporary, {"/raw", "/raw/nested"}));
    check(load_locations(temporary) == chosen);
    check(::chmod(config.c_str(), 0644) == 0);
    check(!load_locations(temporary) && !save_locations(temporary, chosen));
    check(::chmod(config.c_str(), 0600) == 0);
    const StorageLocations changed{"/other raw", "/other index"};
    check(save_locations(temporary, changed) && load_locations(temporary) == changed);
    const StorageLocations pool{"/raw", "/index", {"/raw2", "", "/raw4"}, {"/index2"}};
    check(save_locations(temporary, pool) && load_locations(temporary) == pool);
    check(encode_locations(pool) == "KSP2\n4\n/raw\n/raw2\n\n/raw4\n2\n/index\n/index2\n0\n0\n");
    check(decode_locations(encode_locations(pool)) == pool);
    auto preferred = pool;
    preferred.raw_primary = 3;
    preferred.index_primary = 1;
    check(save_locations(temporary, preferred) && load_locations(temporary) == preferred);
    preferred.raw_primary = 2;
    check(!save_locations(temporary, preferred));
    preferred.raw_primary = 4;
    check(!save_locations(temporary, preferred));
    check(decode_locations("KSP1\n/raw\n/index\n") == StorageLocations{"/raw", "/index"});
    for (const auto* malformed : {"KSP2\n0\n1\n/index\n", "KSP2\n129\n", "KSP2\n01\n/raw\n1\n/index\n",
            "KSP2\n2\n/raw\n/raw\n1\n/index\n", "KSP2\n2\n/raw\n/index/child\n1\n/index\n",
            "KSP2\n1\n/raw\n1\n/index\nextra\n", "KSP2\n2\n/raw\n"}) {
        check(!decode_locations(malformed));
    }
    StorageLocations maximum{"/raw", "/index"};
    maximum.raw_overflow.resize(storage_slot_limit - 1);
    maximum.index_overflow.resize(storage_slot_limit - 1);
    check(save_locations(temporary, maximum) && load_locations(temporary) == maximum);
    maximum.raw_overflow.emplace_back();
    check(!save_locations(temporary, maximum));
    check(!save_locations(temporary, StorageLocations{"/raw", "/index", {"/index"}, {}}));
    std::cout << "UX16 ordered storage pools, legacy migration and bounds: PASS\n";
    check(std::filesystem::remove(config));
    std::filesystem::create_symlink("/dev/null", config);
    check(!load_locations(temporary) && !save_locations(temporary, chosen));
    check(std::filesystem::is_symlink(config));
    std::cout << "UX9 private storage preferences, atomic replacement and unsafe file refusal: PASS\n";
    std::cout << "M8.10 expanded preview policy and explicit writer eligibility: PASS\n";
    std::cout << "M8.10 bounded mount parsing, path and filesystem policy: PASS\n";
    return 0;
} catch (...) { std::cerr << "M8.10 native preview contract: FAIL\n"; return 1; }
