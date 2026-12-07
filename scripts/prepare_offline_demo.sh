#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
# Linux development convenience only. Does not launch, scan or capture.
set -Eeuo pipefail
umask 077
if (( $# != 1 )) || (( EUID == 0 )); then
    printf 'Usage (ordinary user): bash scripts/prepare_offline_demo.sh EXISTING_PORTABLE_DATA_DIR\n' >&2
    exit 2
fi
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
source_data=$(cd -- "$1" && pwd -P)
build="$repo/build/reboot-release"
for item in "$build/knetsentry" "$build/ks_offline_demo_test"; do
    [[ -f "$item" && -x "$item" ]] || { printf 'Build Release first: %s\n' "$item" >&2; exit 1; }
done
for name in cve.sqlite attack.sqlite; do
    db="$source_data/$name"
    [[ -f "$db" && ! -L "$db" && -r "$db" ]] || { printf 'Missing regular catalog: %s\n' "$db" >&2; exit 1; }
    for suffix in -journal -wal -shm; do
        [[ ! -e "$db$suffix" && ! -L "$db$suffix" ]] || { printf 'Close the source application and database tools; sidecar present: %s\n' "$db$suffix" >&2; exit 1; }
    done
done
# A new directory on every invocation; no settings, traffic, inventory or raw data copied.
lab=$(mktemp -d "$HOME/KnetSentry-offline-demo.XXXXXXXX")
printf 'Preparing isolated folder %s\n' "$lab" >&2
install -m 700 "$build/knetsentry" "$lab/knetsentry"
install -d -m 700 "$lab/KnetSentry-data"
"$build/ks_offline_demo_test" --write-fixtures "$lab/fixtures" "$source_data/cve.sqlite" >&2
mv -- "$lab/fixtures/cve.sqlite" "$lab/KnetSentry-data/cve.sqlite"
# Source app must be closed; this is a local independent copy, never a link.
cp --reflink=auto -- "$source_data/attack.sqlite" "$lab/KnetSentry-data/attack.sqlite"
chmod 600 "$lab/KnetSentry-data/attack.sqlite"
printf 'Prepared three staged PCAPs, one real CVE research record and a copy of the local ATT&CK catalog. No production settings or traffic copied.\n' >&2
printf '%s\n' "$lab"
