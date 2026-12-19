#!/usr/bin/env bash
# Runs the real `arsonist mesh run` on two simulated hosts joined by a
# 9000-byte veth, each in its own unprivileged network namespace with the
# real stack firewall and a unit namespace standing in for one member VM,
# and checks that the pair moves into kernel WireGuard on arswg0 and back
# to the iroh carriage when it should, what WireGuard and the firewall
# refuse, where the key is not, the same over a path that is IPv6 alone,
# and that nothing outlives the mesh.
# scripts/mesh-netns-test.sh runs it after its own checks; it also runs
# alone. Needs no root, only the wireguard module already loaded (it never
# loads one), and what that harness needs.
#
#   scripts/mesh-wireguard-netns-test.sh [path/to/arsonist]
#
# MESH_NETNS_LOGS prints the meshes' logs at the end even when every check
# passes. Like the other netns harnesses it runs as init of a PID namespace
# of its own, so that however it ends, every process it started dies with
# it, and the namespaces and devices with them.
#
#   hA arson-1 eth0 192.168.70.1 ==veth, MTU 9000== 192.168.70.2 eth0 hB arson-2
#   uA: unit of hA on arsvc1, 172.31.0.6, member uA.arson-1 10.77.0.2 of fdb
#   uB: unit of hB on arsvc0, 172.31.0.2, member uB.arson-2 10.77.0.18 of fdb
#   fdb 10.77.0.0/24 direct: arson-1 .0/28, arson-2 .16/28
#
# For a while the veth carries fd70::1 and fd70::2/64 and no IPv4, at
# 9000 bytes and then at 1500.
#
# hA and hB start with the reverse-path filter as Debian 13 sets a host
# up, with udev emulated: see debian_rp_filter.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin=$(realpath "${1:-$here/../target/release/arsonist}")
probe="$here/mesh-netns-probe.py"
wgtool="$here/mesh-netns-wg.py"
export PATH="/usr/sbin:/sbin:$PATH"

if [ "${MESH_WG_NETNS_INNER:-}" != 1 ]; then
    if [ ! -e /sys/module/wireguard ]; then
        echo "SKIP  the wireguard module is not loaded, and this never loads it"
        exit 0
    fi
    exec env MESH_WG_NETNS_INNER=1 unshare --user --map-root-user --net --pid --mount-proc \
        --kill-child=TERM -- "$0" "$bin"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

for c in all default; do echo 0 >"/proc/sys/net/ipv4/conf/$c/rp_filter"; done
newns() {
    unshare --net --mount sh -c 'mount -t sysfs sysfs /sys && exec sleep 1000000' \
        </dev/null >/dev/null 2>&1 &
    local pid=$!
    while [ "$(readlink "/proc/$pid/ns/net")" = "$(readlink /proc/self/ns/net)" ] ||
        ! grep -q ' /sys sysfs ' "/proc/$pid/mounts" 2>/dev/null; do
        sleep 0.01
    done
    in_ns "$pid" sh -c 'for c in all default; do echo 0 >/proc/sys/net/ipv4/conf/$c/rp_filter; done; ip link set lo up'
    eval "$1=$pid"
}
in_ns() {
    local pid=$1
    shift
    nsenter --target "$pid" --net --mount -- "$@"
}
# pair NS_A DEV_A CIDR_A NS_B DEV_B CIDR_B MTU
pair() {
    ip link add tmp-a type veth peer name tmp-b
    ip link set tmp-a netns "/proc/$1/ns/net"
    ip link set tmp-b netns "/proc/$4/ns/net"
    in_ns "$1" ip link set tmp-a name "$2" mtu "$7" up
    in_ns "$4" ip link set tmp-b name "$5" mtu "$7" up
    in_ns "$1" ip addr add "$3" dev "$2"
    in_ns "$4" ip addr add "$6" dev "$5"
}

say() { printf '%-5s %s\n' "$1" "$2"; }
passed=0
failed=0
check() {
    if "$@"; then passed=$((passed + 1)); else failed=$((failed + 1)); fi
}
expect() {
    local what=$1 pattern=$2 out
    shift 2
    out=$("$@" 2>&1) || true
    if grep -qE -- "$pattern" <<<"$out"; then
        say PASS "$what: $(tail -1 <<<"$out")"
    else
        say FAIL "$what: got $(tr '\n' ';' <<<"$out")" && return 1
    fi
}
wait_until() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.2
    done
}
# soon DESCRIPTION SECONDS COMMAND...: COMMAND succeeds within SECONDS,
# and how long it took, to a tenth of a second, is left in $took.
took=0
soon() {
    local what=$1 start
    start=$(date +%s.%N)
    shift
    if wait_until "$@"; then
        took=$(python3 -c "import sys; print(f'{float(sys.argv[2]) - float(sys.argv[1]):.1f}')" "$start" "$(date +%s.%N)")
        say PASS "$what (after $took s)"
    else
        say FAIL "$what: not within $1 s" && return 1
    fi
}

# debian_rp_filter NS LOG: the reverse-path filter in host namespace NS
# as on Debian 13. systemd's 50-default.conf sets rp_filter 2 on default,
# so on each device as the kernel makes it, and on every device there is
# but all, which stays 0; and udev's 99-systemd.rules runs systemd-sysctl
# on each new device, which writes 2 there again some time after it
# appears. Emulated: 0.2 s after, past the 0 the mesh writes as it brings
# its devices up, logging each device and when to LOG.
debian_rp_filter() {
    in_ns "$1" sh -c 'echo 2 >/proc/sys/net/ipv4/conf/default/rp_filter
        for f in /proc/sys/net/ipv4/conf/*/rp_filter; do
            case $f in */all/*) ;; *) echo 2 >"$f" ;; esac
        done'
    nsenter --target "$1" --net --mount -- bash -c '
        seen=" $(ip -o link | cut -d: -f1 | tr "\n" " ")"
        ip -o monitor link | while read -r index name _; do
            index=${index%:}
            case "$index $seen " in Deleted\ * | *" $index "*) continue ;; esac
            seen="$seen $index"
            name=${name%:}
            name=${name%%@*}
            (sleep 0.2
                echo 2 >"/proc/sys/net/ipv4/conf/$name/rp_filter" 2>/dev/null &&
                echo "$(date +%s.%N) $name" >>"$0") &
        done' "$2" </dev/null >/dev/null 2>&1 &
}

newns hA
newns hB
newns uA
newns uB
hosts=("" "$hA" "$hB")
units=("" "$uA" "$uB")
mkdir -p "$work/h1" "$work/h2"
debian_rp_filter "$hA" "$work/h1/udev.log"
debian_rp_filter "$hB" "$work/h2/udev.log"
pair "$hA" eth0 192.168.70.1/24 "$hB" eth0 192.168.70.2/24 9000
pair "$hA" arsvc1 172.31.0.5/30 "$uA" eth0 172.31.0.6/30 9000
pair "$hB" arsvc0 172.31.0.1/30 "$uB" eth0 172.31.0.2/30 9000
in_ns "$uA" ip route add default via 172.31.0.5
in_ns "$uB" ip route add default via 172.31.0.1
# The member addresses and routes a unit's guest carries, at the route MTU
# a 9000-byte uplink gives (network.guest).
in_ns "$uA" sh -c 'ip addr add 10.77.0.2/32 dev eth0 && ip route add 10.77.0.0/24 via 172.31.0.5 src 10.77.0.2 mtu 8914'
in_ns "$uB" sh -c 'ip addr add 10.77.0.18/32 dev eth0 && ip route add 10.77.0.0/24 via 172.31.0.1 src 10.77.0.18 mtu 8914'

digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
arsonist() {
    local n=$1
    shift
    in_ns "${hosts[n]}" "$bin" --config "$work/h$n.toml" "$@"
}
for n in 1 2; do
    mkdir -p "$work/h$n/state"
    printf 'state_dir = "%s"\n[stacks]\nkernel = "example.org/kernel@%s"\n[mesh]\nname = "arson-%s"\nkey_file = "%s"\n' \
        "$work/h$n/state" "$digest" "$n" "$work/h$n/mesh.key" >"$work/h$n.toml"
    arsonist "$n" mesh init >"$work/h$n/id"
done
for n in 1 2; do
    m=$((3 - n))
    cat >"$work/h$n.toml" <<EOF
state_dir = "$work/h$n/state"
[network]
subnet = "172.30.0.0/16"
uplink = "eth0"
[stacks]
kernel = "example.org/kernel@$digest"
subnet = "172.31.0.0/24"
[mesh]
name = "arson-$n"
key_file = "$work/h$n/mesh.key"
[mesh.hosts]
arson-$m = "$(cat "$work/h$m/id")"
[mesh.addresses]
$([ "$n" = 1 ] && echo 'arson-2 = ["192.168.70.2:7843"]')
[networks.fdb]
subnet = "10.77.0.0/24"
transport = "direct"
hosts = { arson-1 = "10.77.0.0/28", arson-2 = "10.77.0.16/28" }
EOF
done
# Registers unit uN of host N with its member address, as `stack up` would.
ports='["4500/tcp", "4500/udp", "5201/tcp"]'
for n in 1 2; do
    m=$((3 - n))
    dir=$work/h$n/state/stacks
    mkdir -p "$dir/s$n"
    address=$([ "$n" = 1 ] && echo 10.77.0.2 || echo 10.77.0.18)
    cat >"$dir/s$n/stack.json" <<EOF
{ "name": "s$n", "services": { "u$n": { "image": "example.org/u$n@$digest", "networks": { "fdb": { "serve": $ports, "links": { "u$m.arson-$m": $ports } } } } } }
EOF
    cat >"$dir/addresses.json" <<EOF
{ "stacks": { "s$n": { "u$n": $((2 - n)) } }, "members": { "fdb": { "u$n": { "address": "$address", "stack": "s$n", "unit": "u$n" } } } }
EOF
done
for n in 1 2; do
    nsenter --target "${units[n]}" --net --mount -- python3 -I "$probe" serve "u$n" tcp:4500 udp:4500 sink:5201 \
        >"$work/u$n.log" 2>&1 &
done
for n in 1 2; do wait_until 10 grep -q listening "$work/u$n.log"; done

mesh_pids=("" "" "")
start_mesh() {
    local n=$1
    nsenter --target "${hosts[n]}" --net --mount -- "$bin" --config "$work/h$n.toml" mesh run \
        >>"$work/h$n/mesh.log" 2>&1 &
    mesh_pids[n]=$!
}
stop_mesh() {
    local n=$1 signal=${2:-TERM}
    kill "-$signal" "${mesh_pids[n]}" 2>/dev/null || true
    wait "${mesh_pids[n]}" 2>/dev/null || true
}
status() { cat "$work/h$1/state/mesh/status.json" 2>/dev/null; }
# field N PATH: a field of host N's status, PATH a Python subscript of it
# with `peer` the one other host.
field() {
    status "$1" | python3 -c "import json,sys; s=json.load(sys.stdin); peer=s['peers'][0]; print(json.dumps($2))"
}
link_is() { [ "$(field "$1" "peer.get('link')")" = "\"$2\"" ]; }
not_wireguard() { ! link_is "$1" wireguard; }
connected() { [ "$(field "$1" "peer['state']")" = '"connected"' ]; }
wg() { in_ns "${hosts[$1]}" python3 -I "$wgtool" "${@:2}"; }
# wgpeer N EXPR: EXPR of host N's one WireGuard peer, `p`, or "none".
wgpeer() {
    wg "$1" show | python3 -c "import json,sys; d=json.load(sys.stdin); p=d['peers'][0] if d['peers'] else None; print('none' if p is None else $2)"
}
send() {
    local n=$1
    shift
    in_ns "${units[n]}" python3 -I "$probe" send "$@"
}
host_send() {
    local n=$1
    shift
    in_ns "${hosts[n]}" python3 -I "$probe" send "$@"
}
bulk() { in_ns "$uA" python3 -I "$probe" bulk 10.77.0.18 5201 --seconds 8 --streams "$1"; }
wg_tx() { in_ns "$hA" cat /sys/class/net/arswg0/statistics/tx_bytes; }
rx_errors() { in_ns "$hA" cat /sys/class/net/arswg0/statistics/rx_errors; }
wg_routes() { in_ns "$1" ip -4 route show dev arswg0 | tr '\n' ';'; }
mesh_running() { pgrep -f -- "--config $work/h$1.toml mesh run" >/dev/null; }

for n in 1 2; do
    arsonist "$n" network up >/dev/null
    arsonist "$n" stack network up >/dev/null
done
started=$SECONDS
for n in 1 2; do start_mesh "$n"; done

# [spec:ars:req:network.wireguard/test]
# [spec:ars:req:network.carriage+1/test]
# [spec:ars:req:network.mtu/test]
echo "== network.wireguard: the switch on a jumbo-frame direct path"
check soon "hA connected to hB" 20 connected 1
check soon "WireGuard carries the pair at hA" 30 link_is 1 wireguard
say INFO "the pair was in WireGuard within $((SECONDS - started)) s of the meshes starting"
check soon "and at hB" 5 link_is 2 wireguard
check expect "hA's status names arswg0, its port and MTU" '"device": "arswg0", "port": 7844, "mtu": 8920' \
    field 1 "s['wireguard']"
check expect "arswg0's MTU is the uplink's less 80" "^8920$" in_ns "$hA" cat /sys/class/net/arswg0/mtu
route_to() { in_ns "$hA" ip -4 route show 10.77.0.16/28 | grep "metric $1 "; }
check expect "hB's blocks are routed to arswg0, ahead of arsmesh0" \
    "^10.77.0.16/28 dev arswg0 .*metric 10 mtu 8920" route_to 10
check expect "the carriage's route stays beneath" "^10.77.0.16/28 dev arsmesh0 .*metric 20" route_to 20
check expect "a member's packet for hB leaves by arswg0" "^10.77.0.18 dev arswg0 " \
    sh -c "nsenter --target $hA --net --mount ip -4 route get 10.77.0.18 | head -1"
hB_key=$(wg 2 show | python3 -c "import json,sys; print(json.load(sys.stdin)['public_key'])")
check expect "hA's one WireGuard peer is hB's key at its path address and port" \
    "^$hB_key 192.168.70.2:7844$" wgpeer 1 "p['public_key'] + ' ' + p['endpoint']"
check expect "allowed only hB's block in fdb, with a keepalive each second" "^\['10.77.0.16/28'\] 1$" \
    wgpeer 1 "str(p['allowed']) + ' ' + str(p['keepalive'])"
check expect "and a handshake completed" "^yes$" wgpeer 1 "'yes' if p['last_handshake'] > 0 else 'no'"
tx_before=$(wg_tx)
sent_before=$(field 1 "peer['sent']")
check expect "uA -> uB over TCP" "^u2 saw 10.77.0.2$" send 1 tcp 10.77.0.18 4500 --tag wg
check expect "uB -> uA over UDP" "^u1 saw 10.77.0.18$" send 2 udp 10.77.0.2 4500 --tag wg
check expect "a 8000-byte datagram crosses whole" "^u2 saw 10.77.0.2$" send 1 udp 10.77.0.18 4500 --size 8000 --df --tag big
check expect "u2 got all 8000 bytes in one datagram" "from 10.77.0.2 len 8000 tag big" cat "$work/u2.log"
check expect "they went through arswg0" "^yes$" sh -c "[ \$(nsenter --target $hA --net --mount cat /sys/class/net/arswg0/statistics/tx_bytes) -gt $((tx_before + 8000)) ] && echo yes"
check expect "not through the carriage" "^yes$" sh -c "[ \"\$(cat '$work/h1/state/mesh/status.json' | python3 -c \"import json,sys; print(json.load(sys.stdin)['peers'][0]['sent'])\")\" -le $((sent_before + 2)) ] && echo yes"
check expect "stack network down refuses while arswg0 exists" "mesh's devices still exist \(.*arswg0" \
    arsonist 1 stack network down

# [spec:ars:req:network.wireguard/test]
echo "== the kernel's reverse-path filter on the mesh's devices"
# rp_filters N DEVICE...: host N's rp_filter on each DEVICE.
rp_filters() {
    local n=$1 dev out=()
    shift
    for dev in "$@"; do out+=("$(in_ns "${hosts[n]}" cat "/proc/sys/net/ipv4/conf/$dev/rp_filter")"); done
    echo "${out[*]}"
}
check expect "hA is set up as Debian sets a host up: 2 on default and eth0, all left at 0" "^2 2 0$" \
    rp_filters 1 default eth0 all
for n in 1 2; do
    check expect "udev, emulated, wrote 2 on h$n's arsmesh0 and arswg0 after the mesh made them" \
        "^arsmesh0 arswg0 $" sh -c "cut -d' ' -f2 '$work/h$n/udev.log' | grep '^ars[mw]' | sort | tr '\n' ' '"
    check expect "the mesh runs both with rp_filter 0" "^0 0$" rp_filters "$n" arsmesh0 arswg0
    check expect "having put udev's 2 back to 0 on both" "^2$" \
        grep -cE "mesh: ars(mesh|wg)0's rp_filter was 2, set back to 0" "$work/h$n/mesh.log"
done
# Written again at moments spread over the second between status writes,
# as `sysctl --system` or a late udev would, 2 lasts until the next.
restored() {
    in_ns "$hA" python3 -I -c '
import random, time
path = "/proc/sys/net/ipv4/conf/arswg0/rp_filter"
took = []
for _ in range(10):
    time.sleep(random.uniform(0, 1))
    with open(path, "w") as f:
        f.write("2")
    start = time.monotonic()
    while open(path).read().strip() != "0" and time.monotonic() - start < 3:
        time.sleep(0.002)
    took.append((time.monotonic() - start) * 1000)
took.sort()
print("ok" if took[-1] < 1100 else "slow",
      f"{len(took)} times: {took[0]:.0f} ms at least, {took[len(took) // 2]:.0f} median, {took[-1]:.0f} at most")
'
}
check expect "2 written on hA's arswg0 again is back to 0 within a second" "^ok " restored

# [spec:ars:req:network.wireguard/test]
# [spec:ars:req:network.isolation/test]
echo "== a peer's packets on either device, as while the pair switches"
# Each host moves its routes when it sees the switch. Take hB's back, as
# before it has seen it: what hA sends arrives at hB on arswg0, where hB's
# best route back is arsmesh0, and hB's answer arrives at hA on arsmesh0,
# where hA's is arswg0.
in_ns "$hB" ip route del 10.77.0.0/28 dev arswg0 metric 10
check expect "hA routes uB to arswg0" "^10.77.0.18 dev arswg0 " \
    sh -c "nsenter --target $hA --net --mount ip -4 route get 10.77.0.18 | head -1"
check expect "hB routes uA to arsmesh0" "^10.77.0.2 dev arsmesh0 " \
    sh -c "nsenter --target $hB --net --mount ip -4 route get 10.77.0.2 | head -1"
sent_before=$(field 2 "peer['sent']")
check expect "uA -> uB over WireGuard, and back over the carriage" "^u2 saw 10.77.0.2$" \
    send 1 udp 10.77.0.18 4500 --tag mixed
check expect "uB -> uA over the carriage, and back over WireGuard" "^u1 saw 10.77.0.18$" \
    send 2 udp 10.77.0.2 4500 --tag mixed
carriage_sent() { [ "$(field 2 "peer['sent']")" -ge "$1" ]; }
check soon "hB's carriage carried both" 3 carriage_sent $((sent_before + 2))
# The host's all.rp_filter, which the mesh leaves alone, overrides the
# devices' 0.
in_ns "$hB" sh -c 'echo 1 >/proc/sys/net/ipv4/conf/all/rp_filter'
warned() { field 2 "s.get('warnings', [])" | grep -q "net.ipv4.conf.all.rp_filter is 1, "; }
check soon "with all.rp_filter 1 at hB, hB's status warns of it" 3 warned
status_warning() { arsonist 2 mesh status | sed -n 2p; }
check expect "as mesh status does" "^warning: net.ipv4.conf.all.rp_filter is 1, .*while the pair moves" \
    status_warning
check expect "and its log" "mesh: net.ipv4.conf.all.rp_filter is 1, which overrides the 0" cat "$work/h2/mesh.log"
check expect "rightly: uA -> uB over WireGuard, where hB routes uA to arsmesh0, is lost" "^silent$" \
    send 1 udp 10.77.0.18 4500 --tag strict --timeout 1
check expect "the mesh left all at 1" "^1$" rp_filters 2 all
in_ns "$hB" sh -c 'echo 0 >/proc/sys/net/ipv4/conf/all/rp_filter'
unwarned() { ! warned; }
check soon "at 0 again, the warning goes" 3 unwarned
check expect "and uA -> uB gets through" "^u2 saw 10.77.0.2$" send 1 udp 10.77.0.18 4500 --tag loose
in_ns "$hB" ip route add 10.77.0.0/28 dev arswg0 metric 10 mtu 8920

# [spec:ars:req:network.wireguard/test]
# [spec:ars:req:network.isolation/test]
echo "== what WireGuard and the firewall refuse from a peer"
# hB's host sends into arswg0 itself, as a peer that does not play by the
# rules could: from an address of its own block that no member holds, and
# from one outside it.
in_ns "$hB" sh -c 'ip addr add 10.77.0.29/32 dev lo && ip addr add 10.77.0.200/32 dev lo'
check expect "from hB's block, it reaches uA's served port" "^(silent|u1 saw .*)$" \
    host_send 2 udp 10.77.0.2 4500 --from 10.77.0.29 --tag inblock --timeout 1
check expect "and uA saw it: nothing but WireGuard and the firewall stood between" \
    "from 10.77.0.29 len [0-9]+ tag inblock" cat "$work/u1.log"
errors_before=$(rx_errors)
check expect "from outside hB's block" "^silent$" \
    host_send 2 udp 10.77.0.2 4500 --from 10.77.0.200 --tag outside --timeout 1
check expect "WireGuard's cryptokey routing dropped it at hA" "^yes$" \
    sh -c "[ \$(nsenter --target $hA --net --mount cat /sys/class/net/arswg0/statistics/rx_errors) -gt $errors_before ] && echo yes"
check expect "and uA never saw it" "^0$" sh -c "grep -c 'tag outside' '$work/u1.log' || true"
# Let hB's WireGuard send hA what is not in hA's blocks: uA's own address
# on its tap, and an address of hA itself.
in_ns "$hA" sh -c 'ip addr add 192.168.99.1/32 dev lo'
nsenter --target "$hA" --net --mount -- python3 -I "$probe" serve hA udp:4600 >"$work/hA-host.log" 2>&1 &
wait_until 10 grep -q listening "$work/hA-host.log"
hA_key=$(wg 1 show | python3 -c "import json,sys; print(json.load(sys.stdin)['public_key'])")
for target in 172.31.0.6 192.168.99.1; do
    wg 2 allow arswg0 "$hA_key" "$target/32"
    in_ns "$hB" ip route add "$target/32" dev arswg0
done
in_ns "$hA" nft -f - <<'EOF'
table ip seen {
  chain forward { type filter hook forward priority -300; iifname "arswg0" ip daddr 172.31.0.6 counter; }
  chain input { type filter hook input priority -300; iifname "arswg0" ip daddr 192.168.99.1 counter; }
}
EOF
seen() { in_ns "$hA" nft list chain ip seen "$1" | grep -oE 'packets [0-9]+' | cut -d' ' -f2; }
host_send 2 udp 172.31.0.6 4500 --from 10.77.0.29 --tag router --timeout 1 >/dev/null
host_send 2 udp 192.168.99.1 4600 --from 10.77.0.29 --tag host --timeout 1 >/dev/null
check expect "a packet for uA's tap address arrived on hA's arswg0" "^[1-9]" seen forward
check expect "and hA's firewall dropped it: outside hA's blocks" "^0$" \
    sh -c "grep -c 'tag router' '$work/u1.log' || true"
check expect "a packet for hA itself arrived on arswg0" "^[1-9]" seen input
check expect "and never reached it" "^0$" sh -c "grep -c 'tag host' '$work/hA-host.log' || true"
in_ns "$hA" nft delete table ip seen
for target in 172.31.0.6 192.168.99.1; do in_ns "$hB" ip route del "$target/32" dev arswg0; done
in_ns "$hB" sh -c 'ip addr del 10.77.0.29/32 dev lo && ip addr del 10.77.0.200/32 dev lo'

# [spec:ars:req:network.wireguard/test]
echo "== bulk TCP uA -> uB, over WireGuard and over the carriage on the same path"
# measure LABEL: the best of two 8 s runs with 1 and with 4 streams.
measure() {
    local streams run gbit
    for streams in 1 4; do
        for run in 1 2; do
            gbit=$(bulk "$streams") || gbit=0
            echo "$1 $streams $gbit" >>"$work/goodput"
            say INFO "$1, $streams stream(s), run $run: $gbit Gbit/s"
        done
    done
}
# busy_cpus: how many CPUs' worth of the machine were busy over the next
# 2 s, from /proc/stat, which no namespace narrows: while the pair is idle,
# what other work keeps busy.
busy_cpus() {
    python3 -I -c '
import os, time
def read():
    times = [int(t) for t in open("/proc/stat").readline().split()[1:]]
    return sum(times), times[3] + times[4]
total, idle = read()
time.sleep(2)
total2, idle2 = read()
print(f"{(1 - (idle2 - idle) / (total2 - total)) * os.cpu_count():.1f}")'
}
busy_before=$(busy_cpus)
measure wireguard
# Block WireGuard's port both ways: the iroh path stays direct and jumbo.
for h in "$hA" "$hB"; do
    in_ns "$h" nft -f - <<'EOF'
table inet wgblock {
  chain input { type filter hook input priority -300; udp dport 7844 drop; }
}
EOF
done
blocked=$SECONDS
# Each asks the other over iroh for a keepalive once it has heard nothing
# for a while (200 ms, the bulk runs having just ended, or 3 s at rest);
# the first to see two in a row not arrive leaves, and tells the other,
# which leaves too.
check soon "with WireGuard's port blocked, hA returns to the carriage within 6 s, a tick and a status write" 10 not_wireguard 1
check soon "and so does hB, as soon after the block" $((blocked + 10 - SECONDS)) not_wireguard 2
check expect "saying why" "is back on the iroh carriage: nothing came over WireGuard when it was asked to send, 2 times in a row" \
    cat "$work/h1/mesh.log" "$work/h2/mesh.log"
check expect "hB's blocks are routed to arsmesh0 alone again" "^;?$" wg_routes "$hA"
check expect "and hA has no WireGuard peer" "^none$" wgpeer 1 "p['public_key']"
check expect "traffic carries on over the carriage" "^u2 saw 10.77.0.2$" send 1 tcp 10.77.0.18 4500 --tag after
busy_between=$(busy_cpus)
measure carriage
busy_after=$(busy_cpus)
# With the iroh and noq forks the carriage reaches 60-70% of WireGuard on
# 9000-byte frames (bench/mesh-carriage/RESULTS.md, `-patched`), not the
# third that stock iroh did. One connection's protocol work runs on one
# core, while WireGuard spreads its crypto over all of them, so the margin
# shows with several streams. Both need CPUs to spare, and other work on
# the machine takes them from each unevenly. On 30 CPUs otherwise near
# idle (load average 1-3), 12 runs gave 1.2-1.3 times with 1 stream and
# 1.6-1.8 with 4; with about 15 CPUs' worth of other work, 4 streams gave
# 1.15 times, and with 90, 1 stream gave 0.9, while with 20 the carriage
# fell further and both passed. So the margin is checked only while other
# work kept at most GOODPUT_BUSY_CPUS busy, an eighth of the CPUs by
# default, sampled while the pair was idle before, between and after the
# runs; otherwise it is skipped, saying how busy the machine was and what
# was measured. A run that measured nothing fails it either way.
ratio=$(python3 - "$work/goodput" "${GOODPUT_BUSY_CPUS:-}" "$busy_before" "$busy_between" "$busy_after" <<'EOF'
import os, sys
limit = float(sys.argv[2]) if sys.argv[2] else os.cpu_count() / 8
best = {}
for label, streams, gbit in (l.split() for l in open(sys.argv[1]) if l.strip()):
    best[label, streams] = max(best.get((label, streams), 0), float(gbit))
busy = max(float(b) for b in sys.argv[3:])
measured = ", ".join(
    f"{s} stream(s): {best['wireguard', s]:.1f} against {best['carriage', s]:.1f} Gbit/s, "
    f"{best['wireguard', s] / max(best['carriage', s], 1e-9):.2f}x" for s in ("1", "4"))
if not all(best.values()):
    print(f"no, a run measured nothing: {measured}")
elif busy > limit:
    print(f"busy: {busy:.1f} CPUs' worth were busy with other work around the runs, "
          f"more than the {limit:.1f} that leave the margin meaningful; measured {measured}")
else:
    r1, r4 = (best["wireguard", s] / best["carriage", s] for s in ("1", "4"))
    print(("ok " if r1 > 1 and r4 >= 1.2 else "no ") + f"{measured}; other work kept {busy:.1f} CPUs busy")
EOF
)
case $ratio in
busy:*) say SKIP "the margin of WireGuard's bulk TCP over the carriage's: ${ratio#busy: }" ;;
*) check expect "WireGuard carried bulk TCP faster than the carriage on the same path, 1.2 times with 4 streams" \
    "^ok" echo "$ratio" ;;
esac
# The host that set the pair up first gives up first, and tells the other.
check soon "a retry that cannot get through is logged once and moves nothing" 45 \
    grep -qE "arson-[12] stays on the iroh carriage: no WireGuard handshake completed within 10 s" \
    "$work/h1/mesh.log" "$work/h2/mesh.log"
# hB retries on a clock of its own, and one datagram may be lost: wait for
# one that gets an answer.
carried() { [ "$(send 1 udp 10.77.0.18 4500 --tag held)" = "u2 saw 10.77.0.2" ]; }
check soon "the carriage carried on meanwhile" 10 carried
for h in "$hA" "$hB"; do in_ns "$h" nft delete table inet wgblock; done
check soon "unblocked, the pair moves back into WireGuard" 45 link_is 1 wireguard
check expect "the failed retries were logged once" "^[12]$" \
    sh -c "cat '$work/h1/mesh.log' '$work/h2/mesh.log' | grep -c 'stays on the iroh carriage: no WireGuard handshake'"

# [spec:ars:req:network.wireguard/test]
echo "== WireGuard blocked one way, under traffic"
# uA sends uB bulk TCP. hB hears nothing more from hA, asks it over iroh
# for a keepalive 200 ms later, and again once none follows the answer
# within 300 ms; leaves, and tells hA, which still hears hB, and leaves at
# once. A busy pair leaves within about a second.
in_ns "$uA" python3 -I "$probe" bulk 10.77.0.18 5201 --seconds 12 --streams 1 >"$work/oneway.bulk" 2>&1 &
sleep 2
in_ns "$hB" nft -f - <<'EOF'
table inet wgblock {
  chain input { type filter hook input priority -300; udp dport 7844 drop; }
}
EOF
check soon "with uA sending and WireGuard from hA to hB blocked, hB returns to the carriage within 2 s, a tick and a status write" 4 \
    not_wireguard 2
check soon "and hA follows, by its next status write" 3 not_wireguard 1
check expect "hB says why" \
    "arson-1 is back on the iroh carriage: nothing came over WireGuard when it was asked to send, 2 times in a row" \
    cat "$work/h2/mesh.log"
check expect "and hA that hB told it" "arson-2 is back on the iroh carriage: it left WireGuard" cat "$work/h1/mesh.log"
check soon "the carriage carries uA -> uB" 10 carried
in_ns "$hB" nft delete table inet wgblock
unblocked=$(date +%s.%N)
# A status hA wrote before it left still says wireguard, for a second or
# more: only one written since counts.
moved_back() {
    python3 -c 'import os, sys; sys.exit(os.stat(sys.argv[1]).st_mtime <= float(sys.argv[2]))' \
        "$work/h1/state/mesh/status.json" "$unblocked" && link_is 1 wireguard
}
check soon "unblocked, the pair moves back into WireGuard" 45 moved_back

# [spec:ars:req:network.wireguard/test]
# [spec:ars:req:network.failure.reset/test]
echo "== the path goes away"
# A TCP connection from uA to uB's sink, opened over WireGuard and held
# idle across the loss of hB. nsenter runs the probe in its own process,
# so $! is the probe's, for the signal below.
nsenter --target "$uA" --net --mount -- python3 -I "$probe" hold 10.77.0.18 5201 --timeout 3 \
    >"$work/held.log" 2>&1 &
held=$!
wait_until 10 grep -q held "$work/held.log"
in_ns "$hA" ip link set eth0 down
down=$SECONDS
check soon "hA leaves WireGuard as its connection to hB times out" 10 not_wireguard 1
check soon "and hB too" 10 not_wireguard 2
check expect "no route to arswg0 is left at hA" "^;?$" wg_routes "$hA"
# The path goes once nothing has come on it for the idle timeout, 6 s, and
# the connection, left without one, 6 s after that: counted from the link
# going down, not from when hA left WireGuard, which it may have already.
check soon "the iroh connection goes too, within 16 s of the link" $((down + 16 - SECONDS)) \
    sh -c "! grep -q '\"state\": \"connected\"' '$work/h1/state/mesh/status.json'"
check expect "then a new connection to uB fails at once" "^(unreachable [0-9.]+ from 10.77.0.16 code 1|error EHOSTUNREACH .*)$" \
    send 1 tcp 10.77.0.18 4500 --tag gone
kill -USR1 "$held"
wait "$held" || true
check expect "and the connection opened over WireGuard is reset at its next send" \
    "^reset [0-9]{1,3}\.[0-9]+$" tail -n1 "$work/held.log"
in_ns "$hA" ip link set eth0 up
check soon "the path back, the pair returns to WireGuard" 60 link_is 1 wireguard
check expect "and carries uA -> uB" "^u2 saw 10.77.0.2$" send 1 tcp 10.77.0.18 4500 --tag back

# [spec:ars:req:network.wireguard/test]
echo "== the key"
key=$(wg 1 private-key)
check expect "hA's kernel holds a private key" "^[0-9a-f]{64}$" echo "$key"
check expect "no file in the state directories, configurations or logs holds it, in any form" "^none$" \
    sh -c "found=\$(python3 -I '$wgtool' files '$key' '$work'); echo \"\${found:-none}\""
check expect "nor the mesh's environment or command line" "^0$" \
    sh -c "cat /proc/${mesh_pids[1]}/environ /proc/${mesh_pids[1]}/cmdline | python3 -c \"import sys; print(sys.stdin.buffer.read().count(bytes.fromhex('$key')))\""
check expect "nor anywhere in the mesh process's memory" "^0$" python3 -I "$wgtool" scan "${mesh_pids[1]}" "$key"
check expect "nor its log, in hex" "^0$" sh -c "grep -ci '$key' '$work/h1/mesh.log' || true"
hB_old=$hB_key
stop_mesh 2
check soon "hB stopped: hA leaves WireGuard at once" 2 not_wireguard 1
check expect "hB's arswg0 went with its mesh" "does not exist" in_ns "$hB" ip link show arswg0
start_mesh 2
check soon "hB is back, in WireGuard again" 30 link_is 1 wireguard
hB_key=$(wg 2 show | python3 -c "import json,sys; print(json.load(sys.stdin)['public_key'])")
check expect "under a key of its new run" "^new$" sh -c "[ '$hB_key' != '$hB_old' ] && echo new"
check expect "which hA now has as its peer" "^$hB_key$" wgpeer 1 "p['public_key']"

# [spec:ars:req:network.wireguard/test]
echo "== a host without kernel WireGuard"
stop_mesh 2
# hB's own view of /sys/module, where the module is not loaded.
in_ns "$hB" mount -t tmpfs none /sys/module
start_mesh 2
check soon "hB connects" 20 connected 2
check expect "and says it has no kernel WireGuard" "no kernel WireGuard \(the wireguard kernel module is not loaded\)" \
    grep "no kernel WireGuard" "$work/h2/mesh.log"
check expect "in its status too" '"unavailable": "the wireguard kernel module is not loaded"' field 2 "s['wireguard']"
check expect "it made no arswg0" "does not exist" in_ns "$hB" ip link show arswg0
check soon "hA sees it connected" 20 connected 1
sleep 3
check expect "the pair stays on the carriage" '^"carriage"$' field 1 "peer.get('link')"
check expect "and carries uA -> uB" "^u2 saw 10.77.0.2$" send 1 tcp 10.77.0.18 4500 --tag nowg
check expect "hB said so once" "^1$" grep -c "no kernel WireGuard" "$work/h2/mesh.log"
stop_mesh 2
in_ns "$hB" umount /sys/module
start_mesh 2
check soon "with the module back, WireGuard again" 30 link_is 1 wireguard

# The two hosts with IPv6 addresses alone on their uplinks, so that the one
# path between them is IPv6, and hA dialling hB at an IPv6 address.
# [spec:ars:def:mesh.addresses/test]
# [spec:ars:req:network.wireguard/test]
# [spec:ars:req:network.carriage+1/test]
# [spec:ars:req:network.datagrams/test]
echo "== IPv6: the only path between the hosts"
for n in 1 2; do
    stop_mesh "$n"
    cp "$work/h$n.toml" "$work/h$n.toml.v4"
done
sed -i 's|^arson-2 = \["192.168.70.2:7843"\]$|arson-2 = ["[fd70::2]:7843"]|' "$work/h1.toml"
in_ns "$hA" sh -c 'ip -4 addr flush dev eth0 && ip addr add fd70::1/64 dev eth0 nodad'
in_ns "$hB" sh -c 'ip -4 addr flush dev eth0 && ip addr add fd70::2/64 dev eth0 nodad'
pings() { in_ns "$hA" ping "$@" -c1 -W2 >/dev/null 2>&1 && echo yes || echo no; }
check expect "hA has no IPv4 path to hB" "^no$" pings -4 192.168.70.2
check expect "but an IPv6 one" "^yes$" pings -6 fd70::2
for n in 1 2; do start_mesh "$n"; done
check soon "hA connected to hB" 20 connected 1
check expect "on a direct path" '^"direct"$' field 1 "peer['path']"
check expect "at the IPv6 address hA lists for it" '^"\[fd70::2\]:7843"$' field 1 "peer['remote']"
check soon "WireGuard carries the pair at hA, over the IPv6 path" 30 link_is 1 wireguard
check soon "and at hB" 5 link_is 2 wireguard
check expect "hA's WireGuard peer is hB at its IPv6 address, port 7844" "^\[fd70::2\]:7844$" \
    wgpeer 1 "p['endpoint']"
check expect "and a handshake completed" "^yes$" wgpeer 1 "'yes' if p['last_handshake'] > 0 else 'no'"
check soon "hB's blocks are routed to arswg0 at the IPv6 path's payload, 8952, less WireGuard's 32" 10 \
    sh -c "nsenter --target $hA --net --mount ip -4 route show 10.77.0.16/28 | grep -q 'dev arswg0 .*metric 10 mtu 8920'"
v6_status() { arsonist 1 mesh status | grep '^arson-2 '; }
check expect "and mesh status shows the IPv6 path" "^arson-2 [0-9a-f]{10}: connected, direct \[fd70::2\]:7843, rtt" v6_status
tx_before=$(wg_tx)
check expect "uA -> uB over TCP" "^u2 saw 10.77.0.2$" send 1 tcp 10.77.0.18 4500 --tag v6wg
check expect "uB -> uA over UDP" "^u1 saw 10.77.0.18$" send 2 udp 10.77.0.2 4500 --tag v6wg
check expect "an 8000-byte datagram crosses whole" "^u2 saw 10.77.0.2$" \
    send 1 udp 10.77.0.18 4500 --size 8000 --df --tag v6big
check expect "through arswg0" "^yes$" \
    sh -c "[ \$(nsenter --target $hA --net --mount cat /sys/class/net/arswg0/statistics/tx_bytes) -gt $((tx_before + 8000)) ] && echo yes"
for h in "$hA" "$hB"; do
    in_ns "$h" nft -f - <<'EOF'
table inet wgblock {
  chain input { type filter hook input priority -300; udp dport 7844 drop; }
}
EOF
done
check soon "with WireGuard's port blocked, the pair returns to the carriage" 10 not_wireguard 1
check soon "at both ends" 10 not_wireguard 2
sent_before=$(field 1 "peer['sent']")
check expect "which carries uA -> uB over the IPv6 path" "^u2 saw 10.77.0.2$" send 1 tcp 10.77.0.18 4500 --tag v6carried
check expect "and uB -> uA" "^u1 saw 10.77.0.18$" send 2 udp 10.77.0.2 4500 --tag v6carried
v6_carried() { [ "$(field 1 "peer['sent']")" -gt "$sent_before" ]; }
check soon "as hA's carriage counts" 3 v6_carried
for h in "$hA" "$hB"; do in_ns "$h" nft delete table inet wgblock; done
check soon "unblocked, the pair moves back into WireGuard" 45 link_is 1 wireguard
# A 1500-byte IPv6 path carries 1452 bytes of UDP payload, not more than
# 1472, so the pair stays on the carriage; its datagrams carry what the
# route MTU of a 1500-byte uplink, 1414, leaves room for.
for n in 1 2; do stop_mesh "$n"; done
in_ns "$hA" ip link set eth0 mtu 1500
in_ns "$hB" ip link set eth0 mtu 1500
for n in 1 2; do start_mesh "$n"; done
check soon "at 1500 bytes, hA connected to hB over IPv6 again" 20 connected 1
wide6() { [ "$(field 1 "peer['max_packet']")" = 1414 ] 2>/dev/null; }
check soon "MTU discovery over the IPv6 path reached 1414-byte packets" 20 wide6
sleep 3
check expect "the pair stays on the carriage" '^"carriage"$' field 1 "peer.get('link')"
check expect "which carries a 1414-byte packet uA -> uB" "^u2 saw 10.77.0.2$" \
    send 1 udp 10.77.0.18 4500 --size 1386 --df --tag v6narrow
for n in 1 2; do stop_mesh "$n"; done
for n in 1 2; do mv "$work/h$n.toml.v4" "$work/h$n.toml"; done
in_ns "$hA" sh -c 'ip addr del fd70::1/64 dev eth0 && ip link set eth0 mtu 9000 && ip addr add 192.168.70.1/24 dev eth0'
in_ns "$hB" sh -c 'ip addr del fd70::2/64 dev eth0 && ip link set eth0 mtu 9000 && ip addr add 192.168.70.2/24 dev eth0'
for n in 1 2; do start_mesh "$n"; done
check soon "back on IPv4 at 9000 bytes, WireGuard carries the pair again" 30 link_is 1 wireguard

# [spec:ars:req:network.wireguard/test]
echo "== teardown"
stop_mesh 1 KILL
check expect "a killed mesh leaves arswg0 behind" "arswg0" in_ns "$hA" ip -o link show arswg0
check expect "and stack network down refuses while it does" "mesh's devices still exist \(.*arswg0" \
    arsonist 1 stack network down
old=$(wg 1 show | python3 -c "import json,sys; print(json.load(sys.stdin)['public_key'])")
# The killed run's status file stays behind too, saying what it last saw.
replaced() {
    wg 1 show | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(d['public_key'] == '$old' or not d['peers'] or not d['peers'][0].get('last_handshake'))"
}
start_mesh 1
check soon "the next run replaces it with a key of its own, and WireGuard carries the pair again" 30 replaced
# A mesh that fails takes its devices with it: arsmesh0 deleted under it
# ends its sender.
in_ns "$hA" ip link del arsmesh0
exited() { [ "$(cut -d' ' -f3 "/proc/$1/stat" 2>/dev/null || echo Z)" = Z ]; }
check soon "a mesh that fails exits" 10 exited "${mesh_pids[1]}"
wait "${mesh_pids[1]}" 2>/dev/null && code=0 || code=$?
check expect "with an error" "^[1-9]" echo "$code"
check expect "and arswg0 went with it" "does not exist" in_ns "$hA" ip link show arswg0
stop_mesh 2
check expect "the other mesh stopped: its arswg0 went too" "does not exist" in_ns "$hB" ip link show arswg0
check expect "no mesh is left running" "^none$" sh -c "pgrep -af 'mesh ru[n]' || echo none"
in_ns "$hA" ip link del arsvc1
in_ns "$hB" ip link del arsvc0
for n in 1 2; do arsonist "$n" stack network down >/dev/null; done
check expect "with the units' taps gone too, stack network down goes through" "^0$" \
    sh -c "nsenter --target $hA --net --mount nft list tables | grep -c arsonist_stacks || true"

echo "$passed passed, $failed failed"
if [ "$failed" != 0 ] || [ -n "${MESH_NETNS_LOGS:-}" ]; then
    for n in 1 2; do
        echo "--- h$n mesh log"
        tail -60 "$work/h$n/mesh.log"
    done
fi
[ "$failed" = 0 ]
