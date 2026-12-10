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
for cmd in ip ping timeout mktemp; do command -v "$cmd" >/dev/null; done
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
# RFC 5737 TEST-NET-2 address, owned by the simulated gateway only.
target=198.51.100.1
ip -n "$gateway" addr add "$target/32" dev lo
ip -n "$gateway" link set gwpeer up
ip -n "$client" addr add 10.77.0.3/24 dev lanpeer
ip -n "$client" link set lanpeer up
ip -n "$client" route add "$target/32" via 10.77.0.1 dev lanpeer
# IPv6 documentation address, gateway-local only; ULA for the virtual LAN.
target6=2001:db8::1
ip -n "$appliance" -6 addr add fd77:77::2/64 dev ksbr0 nodad
ip -n "$gateway" -6 addr add fd77:77::1/64 dev gwpeer nodad
ip -n "$gateway" -6 addr add "$target6/128" dev lo nodad
ip -n "$client" -6 addr add fd77:77::3/64 dev lanpeer nodad
ip -n "$client" -6 route add "$target6/128" via fd77:77::1 dev lanpeer
# ip netns exec supplies a private mount namespace and namespace-local sysfs.
# Refuse an unexpected sysfs view rather than mounting over /sys again.
if ! ip netns exec "$appliance" sh -c '
    test -d /sys/class/net/ksbr0/bridge &&
    test -e /sys/class/net/ksbr0/brif/gwport &&
    test -e /sys/class/net/ksbr0/brif/lanport
'; then
    echo 'Fixture cannot see the isolated bridge in namespace-local sysfs' >&2
    exit 1
fi
printf 'Namespace-local bridge sysfs: PASS\n'
# Confirm the synthetic destination has no Internet route; pin every ping to
# the isolated client veth. No host interface or default route is used.
for ns in "$appliance" "$gateway" "$client"; do
    defaults=$(ip -n "$ns" -4 route show default)
    defaults6=$(ip -n "$ns" -6 route show default)
    if [[ -n $defaults || -n $defaults6 ]]; then
        echo "Unexpected default IP route in $ns; refusing fixture traffic" >&2
        exit 1
    fi
done
gateway_route=$(ip -n "$gateway" -4 route get "$target")
if [[ $gateway_route != "local $target dev lo "* ]]; then
    printf 'Test address is not local to the simulated gateway: %s\n' "$gateway_route" >&2
    exit 1
fi
route=$(ip -n "$client" -4 route get "$target")
if [[ $route != "$target via 10.77.0.1 dev lanpeer "* ]]; then
    printf 'Unexpected isolated test route: %s\n' "$route" >&2
    exit 1
fi
printf 'Isolated TEST-NET-2 route (no default IPv4 routes): PASS\n%s\n' "$route"
gateway_route6=$(ip -n "$gateway" -6 route get "$target6")
route6=$(ip -n "$client" -6 route get "$target6")
if [[ $gateway_route6 != "local $target6 "*"dev lo "* || $route6 != "$target6 "*"via fd77:77::1 dev lanpeer "* ]]; then
    printf 'Unexpected isolated IPv6 routes: %s / %s\n' "$gateway_route6" "$route6" >&2; exit 1
fi
printf 'Isolated IPv6 documentation route (no default IPv6 routes): PASS\n%s\n' "$route6"
fixture_ping6() { ip netns exec "$client" ping -6 -n -I lanpeer "$@" "$target6"; }
fixture_ping() {
    ip netns exec "$client" ping -n -I lanpeer "$@" "$target"
}
# Prime neighbor entries and verify the isolated path before observation.
fixture_ping -c 1 -W 2
fixture_ping6 -c 1 -W 2
start_fixture() {
    # ip netns exec already mounts the namespace-specific /sys. A second
    # mount may fail with EBUSY and prevent the capture binary from starting.
    timeout 15s ip netns exec "$appliance" "$binary" "$1" >"$work/capture.log" 2>&1 &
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
fixture_ping -c 3 -i 0.2 -W 2
finish_fixture
fixture_ping -c 1 -W 2
echo 'Kernel forwarding after capture process exit: PASS'
start_fixture --inline-ipv6-fixture
fixture_ping6 -c 3 -i 0.2 -W 2
finish_fixture
fixture_ping6 -c 1 -W 2
start_fixture --inline-loss-fixture
ip -n "$appliance" link set lanport down
finish_fixture
ip -n "$appliance" link set lanport up
fixture_ping -c 1 -W 2
echo 'Isolated bridge topology and forwarding continuity: PASS'
