#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: MIT
# Explicit opt-in isolated namespace qualification. Never touches physical NICs.
set -Eeuo pipefail
if [[ $# != 1 || $EUID != 0 ]]; then
    echo 'Usage (reviewed build only): sudo bash scripts/qualify_inline_bridge.sh /absolute/path/to/ks_network_test' >&2
    exit 2
fi
binary=$(realpath -- "$1")
[[ -f $binary && -x $binary ]] || exit 2
for cmd in ip ping unshare mount timeout mktemp; do command -v "$cmd" >/dev/null; done
umask 077
work=$(mktemp -d /var/tmp/ks-inline-XXXXXX)
tag=${work##*-}
appliance=ks-ap-$tag; gateway=ks-gw-$tag; client=ks-cl-$tag
created=(); worker=''
cleanup() {
    if [[ -n $worker ]]; then kill "$worker" 2>/dev/null || :; wait "$worker" 2>/dev/null || :; fi
    for ns in "${created[@]}"; do ip netns del "$ns" 2>/dev/null || :; done
    rm -f -- "$work/capture.log"; rmdir -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for ns in "$appliance" "$gateway" "$client"; do
    ip netns add "$ns"; created+=("$ns"); ip -n "$ns" link set lo up
done
ip -n "$appliance" link add gwport type veth peer name gwpeer netns "$gateway"
ip -n "$appliance" link add lanport type veth peer name lanpeer netns "$client"
ip -n "$appliance" link add ksbr0 type bridge stp_state 0 vlan_filtering 0
for port in gwport lanport; do
    ip -n "$appliance" link set "$port" master ksbr0
    ip -n "$appliance" link set "$port" up
done
ip -n "$appliance" addr add 10.77.0.2/24 dev ksbr0
ip -n "$appliance" link set ksbr0 up
ip -n "$gateway" addr add 10.77.0.1/24 dev gwpeer
ip -n "$gateway" addr add 198.51.100.1/32 dev lo
ip -n "$gateway" link set gwpeer up
ip -n "$client" addr add 10.77.0.3/24 dev lanpeer
ip -n "$client" link set lanpeer up
ip -n "$client" route add 198.51.100.1/32 via 10.77.0.1
# Prime neighbor entries and verify the isolated path before observation.
ip netns exec "$client" ping -n -c 1 -W 2 198.51.100.1
start_fixture() {
    # A private mount namespace makes sysfs reflect this network namespace.
    timeout 15s ip netns exec "$appliance" unshare --mount --propagation private \
        sh -c 'mount -t sysfs sysfs /sys && exec "$@"' sh "$binary" "$1" >"$work/capture.log" 2>&1 &
    worker=$!
    for ((i=0;i<100;i++)); do
        if grep -qx READY "$work/capture.log"; then return; fi
        if ! kill -0 "$worker" 2>/dev/null; then break; fi
        sleep 0.05
    done
    cat "$work/capture.log"; echo 'Fixture did not become ready' >&2; exit 1
}
finish_fixture() {
    local rc=0
    wait "$worker" || rc=$?
    worker=''; cat "$work/capture.log"; return "$rc"
}
start_fixture --inline-fixture
ip netns exec "$client" ping -n -c 3 -i 0.2 -W 2 198.51.100.1
finish_fixture
ip netns exec "$client" ping -n -c 1 -W 2 198.51.100.1
echo 'Kernel forwarding after capture process exit: PASS'
start_fixture --inline-loss-fixture
ip -n "$appliance" link set lanport down
finish_fixture
ip -n "$appliance" link set lanport up
ip netns exec "$client" ping -n -c 1 -W 2 198.51.100.1
echo 'Isolated bridge topology and forwarding continuity: PASS'
